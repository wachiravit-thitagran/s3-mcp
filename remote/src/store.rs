use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, sync::Mutex, time::{SystemTime, UNIX_EPOCH}};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug)]
pub struct S3Connection {
    pub id: i64,
    pub endpoint: Option<String>,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Debug)]
pub struct PendingAuth {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub resource: String,
}

pub struct Store {
    db: Mutex<Connection>,
    cipher: XChaCha20Poly1305,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn random_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("OS random generator failed: {error}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

impl Store {
    pub fn open(path: &Path, key_path: &Path) -> Result<Self> {
        let key = fs::read(key_path).with_context(|| format!("cannot read master key {}", key_path.display()))?;
        ensure!(key.len() == 32, "master key must be exactly 32 raw random bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(fs::metadata(key_path)?.permissions().mode() & 0o077 == 0, "master key must have permissions 0600");
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS s3_connections (
               id INTEGER PRIMARY KEY,
               endpoint TEXT, region TEXT NOT NULL, access_key TEXT NOT NULL,
               secret_encrypted BLOB NOT NULL, created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pending_auth (
               ticket_hash BLOB PRIMARY KEY, client_id TEXT NOT NULL,
               redirect_uri TEXT NOT NULL, state TEXT,
               challenge TEXT NOT NULL, resource TEXT NOT NULL,
               expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS auth_codes (
               code_hash BLOB PRIMARY KEY, connection_id INTEGER NOT NULL REFERENCES s3_connections(id),
               client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
               challenge TEXT NOT NULL, resource TEXT NOT NULL,
               expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS oauth_tokens (
               token_hash BLOB PRIMARY KEY, connection_id INTEGER NOT NULL REFERENCES s3_connections(id),
               client_id TEXT NOT NULL, resource TEXT NOT NULL,
               kind TEXT NOT NULL CHECK(kind IN ('access','refresh')),
               family_id TEXT NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS token_family ON oauth_tokens(family_id);"
        )?;
        Ok(Self {
            db: Mutex::new(db),
            cipher: XChaCha20Poly1305::new_from_slice(&key)?,
        })
    }

    fn encrypt(&self, plain: &str) -> Result<Vec<u8>> {
        let mut nonce = [0_u8; 24];
        getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("OS random generator failed: {error}"))?;
        let encrypted = self.cipher.encrypt(XNonce::from_slice(&nonce), Payload {
            msg: plain.as_bytes(),
            aad: b"rustfs-mcp:s3-secret:v1",
        }).map_err(|_| anyhow::anyhow!("credential encryption failed"))?;
        let mut result = nonce.to_vec();
        result.extend(encrypted);
        Ok(result)
    }

    fn decrypt(&self, encrypted: &[u8]) -> Result<String> {
        ensure!(encrypted.len() >= 40, "invalid encrypted credential");
        let decrypted = self.cipher.decrypt(
            XNonce::from_slice(&encrypted[..24]),
            Payload { msg: &encrypted[24..], aad: b"rustfs-mcp:s3-secret:v1" },
        ).map_err(|_| anyhow::anyhow!("credential decryption failed"))?;
        Ok(String::from_utf8(decrypted)?)
    }

    pub fn create_pending(&self, input: &PendingAuth) -> Result<String> {
        let ticket = random_token()?;
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO pending_auth(ticket_hash,client_id,redirect_uri,state,challenge,resource,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![hash(&ticket),input.client_id,input.redirect_uri,input.state,input.code_challenge,input.resource,now()+300],
        )?;
        Ok(ticket)
    }

    pub fn get_pending(&self, ticket: &str) -> Result<Option<PendingAuth>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row(
            "SELECT client_id,redirect_uri,state,challenge,resource FROM pending_auth
             WHERE ticket_hash=?1 AND expires_at>?2",
            params![hash(ticket),now()],
            |row| Ok(PendingAuth {
                client_id: row.get(0)?, redirect_uri: row.get(1)?, state: row.get(2)?,
                code_challenge: row.get(3)?, resource: row.get(4)?,
            }),
        ).optional()?)
    }

    pub fn authorize(&self, ticket: &str, endpoint: Option<&str>, region: &str,
                     access_key: &str, secret_key: &str) -> Result<(String,String,Option<String>)> {
        let input = self.get_pending(ticket)?.context("authorization request has expired")?;
        let encrypted = self.encrypt(secret_key)?;
        let code = random_token()?;
        let mut db = self.db.lock().unwrap();
        let transaction = db.transaction()?;
        let deleted = transaction.execute("DELETE FROM pending_auth WHERE ticket_hash=?1 AND expires_at>?2",params![hash(ticket),now()])?;
        ensure!(deleted == 1, "authorization request already used or expired");
        transaction.execute(
            "INSERT INTO s3_connections(endpoint,region,access_key,secret_encrypted,created_at) VALUES (?1,?2,?3,?4,?5)",
            params![endpoint,region,access_key,encrypted,now()],
        )?;
        let connection = transaction.last_insert_rowid();
        transaction.execute(
            "INSERT INTO auth_codes(code_hash,connection_id,client_id,redirect_uri,challenge,resource,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![hash(&code),connection,input.client_id,input.redirect_uri,input.code_challenge,input.resource,now()+60],
        )?;
        transaction.commit()?;
        Ok((code,input.redirect_uri,input.state))
    }

    pub fn exchange_code(&self, code: &str, client_id: &str, redirect_uri: &str,
                         verifier: &str) -> Result<Option<TokenPair>> {
        let mut db = self.db.lock().unwrap();
        let transaction = db.transaction()?;
        let row: Option<(i64,String,String,String,String)> = transaction.query_row(
            "SELECT connection_id,client_id,redirect_uri,challenge,resource FROM auth_codes
             WHERE code_hash=?1 AND expires_at>?2",
            params![hash(code),now()],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
        ).optional()?;
        let Some((connection,expected_client,expected_redirect,challenge,resource)) = row else {
            return Ok(None);
        };
        if client_id != expected_client || redirect_uri != expected_redirect || !verify_pkce(verifier, &challenge) {
            return Ok(None);
        }
        let deleted = transaction.execute("DELETE FROM auth_codes WHERE code_hash=?1",params![hash(code)])?;
        ensure!(deleted == 1, "authorization code already consumed");
        let issued = Self::issue_pair(&transaction, connection, client_id, &resource, None)?;
        transaction.commit()?;
        Ok(Some(issued))
    }

    fn issue_pair(db: &Connection, connection: i64, client: &str, resource: &str,
                  family: Option<String>) -> Result<TokenPair> {
        let access = random_token()?;
        let refresh = random_token()?;
        let family = match family { Some(v) => v, None => random_token()? };
        db.execute(
            "INSERT INTO oauth_tokens(token_hash,connection_id,client_id,resource,kind,family_id,expires_at)
             VALUES (?1,?2,?3,?4,'access',?5,?6)",
            params![hash(&access),connection,client,resource,family,now()+3600],
        )?;
        db.execute(
            "INSERT INTO oauth_tokens(token_hash,connection_id,client_id,resource,kind,family_id,expires_at)
             VALUES (?1,?2,?3,?4,'refresh',?5,?6)",
            params![hash(&refresh),connection,client,resource,family,now()+30*86400],
        )?;
        Ok(TokenPair { access, refresh, expires_in: 3600 })
    }

    pub fn refresh(&self, token: &str, client_id: &str) -> Result<Option<TokenPair>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let row: Option<(i64,String,String)> = tx.query_row(
            "SELECT connection_id,resource,family_id FROM oauth_tokens
             WHERE token_hash=?1 AND client_id=?2 AND kind='refresh' AND expires_at>?3 AND revoked=0",
            params![hash(token),client_id,now()],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).optional()?;
        let Some((connection,resource,family)) = row else { return Ok(None) };
        tx.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?1",params![hash(token)])?;
        let issued = Self::issue_pair(&tx,connection,client_id,&resource,Some(family))?;
        tx.commit()?;
        Ok(Some(issued))
    }

    pub fn revoke(&self, token: &str, client_id: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?1 AND client_id=?2",
            params![hash(token),client_id],
        )?;
        Ok(())
    }

    pub fn lookup_access(&self, token: &str, expected_resource: &str) -> Result<Option<S3Connection>> {
        let row = {
            let db = self.db.lock().unwrap();
            db.query_row(
                "SELECT c.id,c.endpoint,c.region,c.access_key,c.secret_encrypted
                 FROM oauth_tokens AS t JOIN s3_connections AS c ON c.id=t.connection_id
                 WHERE t.token_hash=?1 AND t.kind='access' AND t.resource=?2
                   AND t.expires_at>?3 AND t.revoked=0",
                params![hash(token),expected_resource,now()],
                |row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<String>>(1)?,
                          row.get::<_,String>(2)?,row.get::<_,String>(3)?,row.get::<_,Vec<u8>>(4)?)),
            ).optional()?
        };
        row.map(|(id,endpoint,region,access_key,encrypted)| {
            Ok(S3Connection { id,endpoint,region,access_key,secret_key:self.decrypt(&encrypted)? })
        }).transpose()
    }
}

pub struct TokenPair {
    pub access: String,
    pub refresh: String,
    pub expires_in: u64,
}

fn verify_pkce(verifier: &str, expected: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128
       || !verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
        return false;
    }
    let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    actual.as_bytes().ct_eq(expected.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_known_vector() {
        assert!(verify_pkce(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        ));
        assert!(!verify_pkce("short", "anything"));
    }

    #[test]
    fn one_time_code_and_isolated_connections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key_path = dir.path().join("key");
        fs::write(&key_path, [7_u8;32])?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path,fs::Permissions::from_mode(0o600))?;
        }
        let store = Store::open(&dir.path().join("state.db"),&key_path)?;
        let req = PendingAuth {
            client_id:"chatgpt".into(), redirect_uri:"https://chatgpt.com/redirect".into(),
            state:Some("nonce".into()),code_challenge:"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            resource:"https://s3.example.com/mcp".into(),
        };
        let t = store.create_pending(&req)?;
        let (code,_,_) = store.authorize(&t,None,"us-east-1","account-A","secret-A")?;
        assert!(store.get_pending(&t)?.is_none());
        assert!(store.exchange_code(&code,"chatgpt","https://other/redirect","dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")?.is_none());
        let pair = store.exchange_code(&code,"chatgpt","https://chatgpt.com/redirect","dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")?.unwrap();
        assert!(store.exchange_code(&code,"chatgpt","https://chatgpt.com/redirect","dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")?.is_none());
        assert_eq!(store.lookup_access(&pair.access,"https://s3.example.com/mcp")?.unwrap().access_key,"account-A");
        assert!(store.lookup_access(&pair.access,"https://other.example/mcp")?.is_none());
        let rotated = store.refresh(&pair.refresh,"chatgpt")?.unwrap();
        assert!(store.refresh(&pair.refresh,"chatgpt")?.is_none());
        assert_eq!(store.lookup_access(&rotated.access,"https://s3.example.com/mcp")?.unwrap().secret_key,"secret-A");
        store.revoke(&rotated.access,"chatgpt")?;
        assert!(store.lookup_access(&rotated.access,"https://s3.example.com/mcp")?.is_none());
        Ok(())
    }
}
