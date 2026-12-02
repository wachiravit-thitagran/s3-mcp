//! Small, stateful OAuth store for a self-hosted MCP server.
//!
//! Short-lived login tickets and authorization codes are in memory.
//! S3 connections and token hashes are saved as one encrypted, atomic snapshot.
//! No database, tables, environment variables or background worker are required.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const LOGIN_TTL: i64 = 300;
const CODE_TTL: i64 = 60;
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86400;
const SNAPSHOT_MAGIC: &[u8] = b"S3MCP-OAUTH-STATE\x01";
const NONCE_SIZE: usize = 24;

#[derive(Clone, Serialize, Deserialize)]
pub struct S3Connection {
    pub id: u64,
    pub endpoint: Option<String>,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Clone)]
pub struct PendingAuth {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub resource: String,
}

#[derive(Clone)]
struct Pending {
    request: PendingAuth,
    expires_at: i64,
}

#[derive(Clone)]
struct Code {
    connection_id: u64,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    resource: String,
    expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
enum TokenKind {
    Access,
    Refresh,
}

#[derive(Clone, Serialize, Deserialize)]
struct Token {
    connection_id: u64,
    client_id: String,
    resource: String,
    kind: TokenKind,
    family: [u8; 32],
    expires_at: i64,
    revoked: bool,
}

#[derive(Default, Clone)]
struct State {
    last_connection_id: u64,
    connections: HashMap<u64, S3Connection>,
    pending: HashMap<[u8; 32], Pending>,
    codes: HashMap<[u8; 32], Code>,
    tokens: HashMap<[u8; 32], Token>,
}

impl State {
    fn prune_expired(&mut self) {
        let time = now();
        self.pending.retain(|_, value| value.expires_at > time);
        self.codes.retain(|_, value| value.expires_at > time);
        self.tokens.retain(|_, value| value.expires_at > time);

        // Keep credentials only as long as an OAuth code or token references them.
        let in_use: HashSet<_> = self.codes.values().map(|value| value.connection_id)
            .chain(self.tokens.values().map(|value| value.connection_id))
            .collect();
        self.connections.retain(|id, _| in_use.contains(id));
    }

    fn revoke_family(&mut self, family: [u8; 32]) {
        for token in self.tokens.values_mut() {
            if token.family == family {
                token.revoked = true;
            }
        }
    }

    fn issue_pair(
        &mut self,
        connection_id: u64,
        client_id: &str,
        resource: &str,
        family: [u8; 32],
    ) -> Result<TokenPair> {
        let access = random_token()?;
        let refresh = random_token()?;
        self.tokens.insert(hash(&access), Token {
            connection_id,
            client_id: client_id.to_owned(),
            resource: resource.to_owned(),
            kind: TokenKind::Access,
            family,
            expires_at: now() + ACCESS_TTL,
            revoked: false,
        });
        self.tokens.insert(hash(&refresh), Token {
            connection_id,
            client_id: client_id.to_owned(),
            resource: resource.to_owned(),
            kind: TokenKind::Refresh,
            family,
            expires_at: now() + REFRESH_TTL,
            revoked: false,
        });
        Ok(TokenPair { access, refresh, expires_in: ACCESS_TTL as u64 })
    }
}

// The only durable fields. Login tickets and one-use OAuth codes never touch disk.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    last_connection_id: u64,
    connections: HashMap<u64, S3Connection>,
    tokens: Vec<([u8; 32], Token)>,
}

impl From<&State> for Snapshot {
    fn from(state: &State) -> Self {
        Self {
            last_connection_id: state.last_connection_id,
            connections: state.connections.clone(),
            tokens: state.tokens.iter().map(|(hash, token)| (*hash, token.clone())).collect(),
        }
    }
}

pub struct Store {
    state: Mutex<State>,
    state_path: PathBuf,
    cipher: XChaCha20Poly1305,
    // Derive a separate MAC key from the existing master key. DCR client IDs
    // embed authenticated redirect metadata, so no extra database is needed.
    dcr_signing_key: [u8; 32],
}

impl Store {
    pub fn open(state_path: &Path, key_path: &Path) -> Result<Self> {
        ensure!(state_path != key_path, "state and encryption-key files must differ");
        secure_file(key_path)?;
        let key = fs::read(key_path).with_context(|| format!("cannot read encryption key {}", key_path.display()))?;
        ensure!(key.len() == 32, "encryption key must be exactly 32 random bytes");
        let cipher = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| anyhow::anyhow!("invalid encryption key"))?;
        let dcr_signing_key: [u8; 32] =
            Sha256::digest([b"s3-mcp-dcr-signing-key-v1:".as_slice(), key.as_slice()].concat()).into();

        let state = match fs::symlink_metadata(state_path) {
            Ok(_) => {
                secure_file(state_path)?;
                let encoded = fs::read(state_path)?;
                ensure!(
                    encoded.starts_with(SNAPSHOT_MAGIC) && encoded.len() >= SNAPSHOT_MAGIC.len() + NONCE_SIZE + 16,
                    "invalid or unsupported encrypted OAuth state"
                );
                let nonce_start = SNAPSHOT_MAGIC.len();
                let ciphertext = &encoded[nonce_start + NONCE_SIZE..];
                let plain = cipher.decrypt(
                    XNonce::from_slice(&encoded[nonce_start..nonce_start + NONCE_SIZE]),
                    Payload { msg: ciphertext, aad: SNAPSHOT_MAGIC },
                ).map_err(|_| anyhow::anyhow!("cannot decrypt OAuth state: wrong key or tampered file"))?;
                let persisted: Snapshot = serde_json::from_slice(&plain)
                    .context("invalid encrypted OAuth state payload")?;
                let mut state = State {
                    last_connection_id: persisted.last_connection_id,
                    connections: persisted.connections,
                    tokens: persisted.tokens.into_iter().collect(),
                    ..State::default()
                };
                state.prune_expired();
                state
            }
            Err(error) if error.kind() == ErrorKind::NotFound => State::default(),
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            state: Mutex::new(state),
            state_path: state_path.to_owned(),
            cipher,
            dcr_signing_key,
        })
    }

    // A signed DCR client ID binds the OAuth client to its registered redirect
    // URI(s) across restarts. Uses the same persistent key, domain-separated
    // from snapshot encryption; no registration table or new state format.
    pub fn register_public_client(&self, redirect_uris: &[String]) -> Result<String> {
        ensure!(!redirect_uris.is_empty() && redirect_uris.len() <= 4,
            "DCR requires 1-4 redirect URIs");
        let body = serde_json::to_vec(redirect_uris)?;
        ensure!(body.len() <= 4096, "DCR metadata too large");
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.dcr_signing_key)
            .map_err(|_| anyhow::anyhow!("cannot initialize DCR MAC"))?;
        mac.update(b"s3-mcp-dcr-client-id-v1:");
        mac.update(&body);
        Ok(format!("dcr1.{}.{}",
            URL_SAFE_NO_PAD.encode(&body),
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())))
    }

    pub fn dcr_redirect_uris(&self, client_id: &str) -> Option<Vec<String>> {
        if client_id.len() > 6000 {
            return None;
        }
        let mut fields = client_id.split('.');
        if fields.next()? != "dcr1" {
            return None;
        }
        let encoded = fields.next()?;
        let signature = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        let body = URL_SAFE_NO_PAD.decode(encoded).ok()?;
        if body.len() > 4096 {
            return None;
        }
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.dcr_signing_key).ok()?;
        mac.update(b"s3-mcp-dcr-client-id-v1:");
        mac.update(&body);
        mac.verify_slice(&signature).ok()?;
        let redirects: Vec<String> = serde_json::from_slice(&body).ok()?;
        if redirects.is_empty() || redirects.len() > 4 {
            return None;
        }
        Some(redirects)
    }

    // CIMD clients are validated from their HTTPS metadata document during
    // authorization. Once an authorization code or token exists, that
    // server-side grant state is the durable proof needed by token, refresh,
    // and revocation endpoints; do not require the CIMD URL to be pre-registered.
    pub fn has_client_grant(&self, client_id: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        state.codes.values().any(|entry| entry.client_id == client_id)
            || state.tokens.values().any(|entry| entry.client_id == client_id)
    }

    // Write a complete encrypted snapshot to a new 0600 file, then atomically rename it.
    // Fail closed if persistence fails: callers do not receive a token/grant.
    fn persist(&self, state: &State) -> Result<()> {
        let payload = serde_json::to_vec(&Snapshot::from(state))?;
        let mut nonce = [0_u8; NONCE_SIZE];
        fill_random(&mut nonce)?;
        let encrypted = self.cipher.encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: &payload, aad: SNAPSHOT_MAGIC },
        ).map_err(|_| anyhow::anyhow!("failed to encrypt OAuth state"))?;

        let parent = self.state_path.parent().filter(|path| !path.as_os_str().is_empty())
            .context("state_path must include an existing parent directory")?;
        ensure!(parent.is_dir(), "state directory does not exist: {}", parent.display());
        let basename = self.state_path.file_name().context("invalid state filename")?;
        let temp = parent.join(format!(
            ".{}.{}.tmp",
            basename.to_string_lossy(),
            random_token()?,
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp)?;
        let result = (|| -> Result<()> {
            file.write_all(SNAPSHOT_MAGIC)?;
            file.write_all(&nonce)?;
            file.write_all(&encrypted)?;
            file.sync_all()?;
            fs::rename(&temp, &self.state_path)?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    // Copy-on-write avoids reporting a successful token issue/rotation/revocation
    // when writing durable state fails.
    fn commit<T>(&self, state: &mut State, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let mut proposed = state.clone();
        let output = change(&mut proposed)?;
        self.persist(&proposed)?;
        *state = proposed;
        Ok(output)
    }

    pub fn create_pending(&self, input: &PendingAuth) -> Result<String> {
        let ticket = random_token()?;
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        state.pending.insert(hash(&ticket), Pending {
            request: input.clone(),
            expires_at: now() + LOGIN_TTL,
        });
        Ok(ticket)
    }

    pub fn get_pending(&self, ticket: &str) -> Option<PendingAuth> {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        state.pending.get(&hash(ticket)).map(|value| value.request.clone())
    }

    pub fn authorize(
        &self,
        ticket: &str,
        endpoint: Option<&str>,
        region: &str,
        access_key: &str,
        secret_key: &str,
    ) -> Result<(String, String, Option<String>)> {
        let code = random_token()?;
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        let request = state.pending.remove(&hash(ticket))
            .context("authorization request was already used or expired")?.request;

        state.last_connection_id += 1;
        let connection_id = state.last_connection_id;
        state.connections.insert(connection_id, S3Connection {
            id: connection_id,
            endpoint: endpoint.map(str::to_owned),
            region: region.to_owned(),
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        });
        state.codes.insert(hash(&code), Code {
            connection_id,
            client_id: request.client_id,
            redirect_uri: request.redirect_uri.clone(),
            challenge: request.code_challenge,
            resource: request.resource,
            expires_at: now() + CODE_TTL,
        });
        Ok((code, request.redirect_uri, request.state))
    }

    pub fn exchange_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<Option<TokenPair>> {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        let Some(entry) = state.codes.get(&hash(code)) else { return Ok(None) };
        if entry.client_id != client_id
            || entry.redirect_uri != redirect_uri
            || !verify_pkce(verifier, &entry.challenge)
        {
            return Ok(None);
        }

        let connection_id = entry.connection_id;
        let resource = entry.resource.clone();
        let family = hash(&random_token()?);
        self.commit(&mut state, |next| {
            let issued = next.issue_pair(connection_id, client_id, &resource, family)?;
            next.codes.remove(&hash(code));
            Ok(Some(issued))
        })
    }

    pub fn refresh(&self, refresh: &str, client_id: &str) -> Result<Option<TokenPair>> {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        let Some(entry) = state.tokens.get(&hash(refresh)) else { return Ok(None) };
        if entry.kind != TokenKind::Refresh || entry.client_id != client_id {
            return Ok(None);
        }
        let (connection_id, resource, family, revoked) =
            (entry.connection_id, entry.resource.clone(), entry.family, entry.revoked);
        if revoked {
            // Detect refresh-token replay and revoke the entire grant family.
            self.commit(&mut state, |next| {
                next.revoke_family(family);
                Ok(())
            })?;
            return Ok(None);
        }
        self.commit(&mut state, |next| {
            let issued = next.issue_pair(connection_id, client_id, &resource, family)?;
            if let Some(old) = next.tokens.get_mut(&hash(refresh)) {
                old.revoked = true;
            }
            Ok(Some(issued))
        })
    }

    pub fn revoke(&self, token: &str, client_id: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        if let Some(entry) = state.tokens.get(&hash(token))
            && entry.client_id == client_id
        {
            let family = entry.family;
            self.commit(&mut state, |next| {
                next.revoke_family(family);
                Ok(())
            })?;
        }
        Ok(())
    }

    pub fn lookup_access(&self, token: &str, resource: &str) -> Option<S3Connection> {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        let entry = state.tokens.get(&hash(token))?;
        if entry.kind != TokenKind::Access || entry.revoked || entry.resource != resource {
            return None;
        }
        state.connections.get(&entry.connection_id).cloned()
    }
}

fn secure_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect {}", path.display()))?;
    ensure!(metadata.file_type().is_file(), "refusing non-regular file: {}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "private file must not be accessible to group/others: {}",
            path.display()
        );
    }
    Ok(())
}

fn fill_random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes)
        .map_err(|error| anyhow::anyhow!("OS random generator failed: {error}"))
}

pub struct TokenPair {
    pub access: String,
    pub refresh: String,
    pub expires_in: u64,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn random_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    fill_random(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn verify_pkce(verifier: &str, expected: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128
        || !verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return false;
    }
    let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    actual.as_bytes().ct_eq(expected.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const RESOURCE: &str = "https://s3.example.com/mcp";

    fn fixture(root: &Path) -> Result<Store> {
        let key = root.join("master.key");
        if !key.exists() {
            fs::write(&key, [42_u8; 32])?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
            }
        }
        Store::open(&root.join("oauth-state.enc"), &key)
    }

    fn pending() -> PendingAuth {
        PendingAuth {
            client_id: "chatgpt".into(),
            redirect_uri: "https://chatgpt.com/redirect".into(),
            state: Some("nonce".into()),
            code_challenge: CHALLENGE.into(),
            resource: RESOURCE.into(),
        }
    }

    fn link(store: &Store, access_key: &str) -> Result<TokenPair> {
        let ticket = store.create_pending(&pending())?;
        let (code, redirect_uri, state) =
            store.authorize(&ticket, None, "us-east-1", access_key, "s3-secret")?;
        assert_eq!(redirect_uri, pending().redirect_uri);
        assert_eq!(state.as_deref(), Some("nonce"));
        assert!(store.get_pending(&ticket).is_none());
        Ok(store.exchange_code(&code, "chatgpt", &redirect_uri, VERIFIER)?.unwrap())
    }

    #[test]
    fn pkce_matches_rfc7636_vector() {
        assert!(verify_pkce(VERIFIER, CHALLENGE));
        assert!(!verify_pkce("short", CHALLENGE));
        assert!(!verify_pkce(&"a".repeat(129), CHALLENGE));
    }

    #[test]
    fn dcr_client_id_is_signed_exact_and_survives_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let redirect = vec!["https://chatgpt.com/connector_platform_oauth_redirect".to_owned()];
        let id = store.register_public_client(&redirect)?;
        assert_eq!(store.dcr_redirect_uris(&id), Some(redirect.clone()));
        assert_eq!(store.register_public_client(&redirect)?, id);
        assert!(store.dcr_redirect_uris("dcr1.bogus.invalid").is_none());
        assert!(store.register_public_client(&[]).is_err());
        assert!(store.register_public_client(&vec!["x".to_owned(); 5]).is_err());
        let mut tampered = id.clone();
        tampered.push('a');
        assert!(store.dcr_redirect_uris(&tampered).is_none());
        drop(store);
        assert_eq!(fixture(dir.path())?.dcr_redirect_uris(&id), Some(redirect));
        Ok(())
    }

    #[test]
    fn cimd_client_is_recognized_after_authorization_creates_a_grant() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let client_id = "https://chatgpt.com/oauth/client.json";
        let mut request = pending();
        request.client_id = client_id.into();
        request.redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect".into();

        assert!(!store.has_client_grant(client_id));
        let ticket = store.create_pending(&request)?;
        // A pending login alone is not enough: CIMD validation still happens
        // at the authorization endpoint before credentials are accepted.
        assert!(!store.has_client_grant(client_id));

        let (code, redirect, _) =
            store.authorize(&ticket, None, "us-east-1", "A", "secret")?;
        assert!(store.has_client_grant(client_id));

        let tokens = store
            .exchange_code(&code, client_id, &redirect, VERIFIER)?
            .expect("CIMD authorization code should exchange");
        assert!(store.has_client_grant(client_id));
        assert!(store.refresh(&tokens.refresh, client_id)?.is_some());
        Ok(())
    }

    #[test]
    fn one_time_ticket_and_authorization_code() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let ticket = store.create_pending(&pending())?;
        let (code, redirect, _) = store.authorize(&ticket, None, "us-east-1", "A", "secret")?;
        assert!(store.authorize(&ticket, None, "us-east-1", "A", "secret").is_err());
        assert!(store.exchange_code(&code, "chatgpt", "https://wrong/callback", VERIFIER)?.is_none());
        assert!(store.exchange_code(&code, "chatgpt", &redirect, "wrong-verifier")?.is_none());
        assert!(store.exchange_code(&code, "chatgpt", &redirect, VERIFIER)?.is_some());
        assert!(store.exchange_code(&code, "chatgpt", &redirect, VERIFIER)?.is_none());
        Ok(())
    }

    #[test]
    fn account_connections_survive_restart_without_crossing_credentials() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let account_a = link(&store, "account-A")?;
        let account_b = link(&store, "account-B")?;
        let id_a = store.lookup_access(&account_a.access, RESOURCE).unwrap().id;
        let id_b = store.lookup_access(&account_b.access, RESOURCE).unwrap().id;
        assert_ne!(id_a, id_b);
        drop(store);

        let restored = fixture(dir.path())?;
        let a = restored.lookup_access(&account_a.access, RESOURCE).unwrap();
        let b = restored.lookup_access(&account_b.access, RESOURCE).unwrap();
        assert_eq!(a.access_key, "account-A");
        assert_eq!(b.access_key, "account-B");
        assert_ne!(a.id, b.id);
        assert!(restored.lookup_access(&account_a.refresh, RESOURCE).is_none());
        assert!(restored.lookup_access(&account_a.access, "https://other.example/mcp").is_none());
        let account_c = link(&restored, "account-C")?;
        assert_ne!(restored.lookup_access(&account_c.access, RESOURCE).unwrap().id, id_b);
        Ok(())
    }

    #[test]
    fn refresh_token_works_after_restart_and_rotation_remains_durable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let initial = link(&store, "account-A")?;
        drop(store);

        let restored = fixture(dir.path())?;
        assert!(restored.refresh(&initial.refresh, "wrong-client")?.is_none());
        let rotated = restored.refresh(&initial.refresh, "chatgpt")?.unwrap();
        assert_eq!(restored.lookup_access(&rotated.access, RESOURCE).unwrap().access_key, "account-A");
        drop(restored);

        let restarted = fixture(dir.path())?;
        assert!(restarted.lookup_access(&rotated.access, RESOURCE).is_some());
        assert!(restarted.refresh(&initial.refresh, "chatgpt")?.is_none());
        assert!(restarted.lookup_access(&rotated.access, RESOURCE).is_none());
        assert!(restarted.refresh(&rotated.refresh, "chatgpt")?.is_none());
        drop(restarted);
        assert!(fixture(dir.path())?.lookup_access(&rotated.access, RESOURCE).is_none());
        Ok(())
    }

    #[test]
    fn revocation_is_durable_and_does_not_affect_other_accounts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let first = link(&store, "account-A")?;
        let other = link(&store, "account-B")?;
        store.revoke(&first.access, "wrong-client")?;
        assert!(store.lookup_access(&first.access, RESOURCE).is_some());
        store.revoke(&first.access, "chatgpt")?;
        drop(store);

        let restored = fixture(dir.path())?;
        assert!(restored.lookup_access(&first.access, RESOURCE).is_none());
        assert!(restored.refresh(&first.refresh, "chatgpt")?.is_none());
        assert!(restored.lookup_access(&other.access, RESOURCE).is_some());
        Ok(())
    }

    #[test]
    fn pending_logins_and_codes_are_ephemeral_but_tokens_are_durable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let login_ticket = store.create_pending(&pending())?;
        let code_ticket = store.create_pending(&pending())?;
        let (code, redirect, _) = store.authorize(&code_ticket, None, "us-east-1", "A", "secret")?;
        assert!(store.get_pending(&login_ticket).is_some());
        drop(store);

        let restored = fixture(dir.path())?;
        assert!(restored.get_pending(&login_ticket).is_none());
        assert!(restored.exchange_code(&code, "chatgpt", &redirect, VERIFIER)?.is_none());
        let durable = link(&restored, "B")?;
        drop(restored);
        assert!(fixture(dir.path())?.lookup_access(&durable.access, RESOURCE).is_some());
        Ok(())
    }

    #[test]
    fn pending_and_codes_expire_in_memory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let ticket = store.create_pending(&pending())?;
        {
            let mut state = store.state.lock().unwrap();
            state.pending.get_mut(&hash(&ticket)).unwrap().expires_at = now() - 1;
        }
        assert!(store.get_pending(&ticket).is_none());

        let ticket = store.create_pending(&pending())?;
        let (code, redirect, _) = store.authorize(&ticket, None, "us-east-1", "A", "secret")?;
        {
            let mut state = store.state.lock().unwrap();
            state.codes.get_mut(&hash(&code)).unwrap().expires_at = now() - 1;
        }
        assert!(store.exchange_code(&code, "chatgpt", &redirect, VERIFIER)?.is_none());
        Ok(())
    }

    #[test]
    fn encrypted_state_file_hides_credentials_and_tokens() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let issued = link(&store, "access-key-marker")?;
        let ciphertext = fs::read(dir.path().join("oauth-state.enc"))?;
        assert!(ciphertext.starts_with(SNAPSHOT_MAGIC));
        assert!(!ciphertext.windows(b"access-key-marker".len()).any(|w| w == b"access-key-marker"));
        assert!(!ciphertext.windows(b"s3-secret".len()).any(|w| w == b"s3-secret"));
        assert!(!ciphertext.windows(issued.access.len()).any(|w| w == issued.access.as_bytes()));
        assert!(!ciphertext.windows(issued.refresh.len()).any(|w| w == issued.refresh.as_bytes()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dir.path().join("oauth-state.enc"))?.permissions().mode() & 0o077, 0);
        }
        Ok(())
    }

    #[test]
    fn wrong_key_and_tampering_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        link(&store, "account-A")?;
        drop(store);

        let key = dir.path().join("master.key");
        fs::write(&key, [11_u8;32])?;
        assert!(Store::open(&dir.path().join("oauth-state.enc"), &key).is_err());
        fs::write(&key, [42_u8;32])?;
        let path = dir.path().join("oauth-state.enc");
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes)?;
        assert!(Store::open(&path, &key).is_err());
        Ok(())
    }

    #[test]
    fn failed_persistence_does_not_consume_code_or_issue_token() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("master.key");
        fs::write(&key, [42_u8;32])?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        }
        let parent = dir.path().join("not-yet-created");
        let store = Store::open(&parent.join("state.enc"), &key)?;
        let ticket = store.create_pending(&pending())?;
        let (code, redirect, _) = store.authorize(&ticket, None, "us-east-1", "A", "secret")?;
        assert!(store.exchange_code(&code, "chatgpt", &redirect, VERIFIER).is_err());
        fs::create_dir(&parent)?;
        assert!(store.exchange_code(&code, "chatgpt", &redirect, VERIFIER)?.is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_key_is_rejected() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let _ = fixture(dir.path())?;
        let key = dir.path().join("master.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644))?;
        assert!(Store::open(&dir.path().join("oauth-state.enc"), &key).is_err());
        Ok(())
    }
}
