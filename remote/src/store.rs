//! Ephemeral OAuth state for a self-hosted, single-process MCP server.
//!
//! No database, credential file, encryption key or background worker is needed.
//! Restarting the process invalidates all grants and requires users to reconnect.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const LOGIN_TTL: i64 = 300;
const CODE_TTL: i64 = 60;
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86400;

#[derive(Clone)]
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

struct Pending {
    request: PendingAuth,
    expires_at: i64,
}

struct Code {
    connection_id: u64,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    resource: String,
    expires_at: i64,
}

#[derive(PartialEq, Eq)]
enum TokenKind {
    Access,
    Refresh,
}

struct Token {
    connection_id: u64,
    client_id: String,
    resource: String,
    kind: TokenKind,
    family: [u8; 32],
    expires_at: i64,
    revoked: bool,
}

#[derive(Default)]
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

pub struct Store {
    state: Mutex<State>,
}

impl Store {
    pub fn new() -> Self {
        Self { state: Mutex::new(State::default()) }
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
        let issued = state.issue_pair(connection_id, client_id, &resource, family)?;
        state.codes.remove(&hash(code));
        Ok(Some(issued))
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
            state.revoke_family(family);
            return Ok(None);
        }
        let issued = state.issue_pair(connection_id, client_id, &resource, family)?;
        if let Some(old) = state.tokens.get_mut(&hash(refresh)) {
            old.revoked = true;
        }
        Ok(Some(issued))
    }

    pub fn revoke(&self, token: &str, client_id: &str) {
        let mut state = self.state.lock().unwrap();
        state.prune_expired();
        if let Some(entry) = state.tokens.get(&hash(token)) {
            if entry.client_id == client_id {
                let family = entry.family;
                state.revoke_family(family);
            }
        }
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
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("OS random generator failed: {error}"))?;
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
    fn one_time_ticket_and_authorization_code() -> Result<()> {
        let store = Store::new();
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
    fn one_connection_per_credential() -> Result<()> {
        let store = Store::new();
        let account_a = link(&store, "account-A")?;
        let account_b = link(&store, "account-B")?;
        let a = store.lookup_access(&account_a.access, RESOURCE).unwrap();
        let b = store.lookup_access(&account_b.access, RESOURCE).unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(a.access_key, "account-A");
        assert_eq!(b.access_key, "account-B");
        assert!(store.lookup_access(&account_a.refresh, RESOURCE).is_none());
        assert!(store.lookup_access(&account_a.access, "https://other.example/mcp").is_none());
        Ok(())
    }

    #[test]
    fn refresh_rotation_and_replay_detection() -> Result<()> {
        let store = Store::new();
        let first = link(&store, "account-A")?;
        assert!(store.refresh(&first.refresh, "wrong-client")?.is_none());
        let rotated = store.refresh(&first.refresh, "chatgpt")?.unwrap();
        assert!(store.lookup_access(&rotated.access, RESOURCE).is_some());
        assert!(store.refresh(&first.refresh, "chatgpt")?.is_none());
        assert!(store.lookup_access(&rotated.access, RESOURCE).is_none());
        assert!(store.refresh(&rotated.refresh, "chatgpt")?.is_none());
        Ok(())
    }

    #[test]
    fn revocation_invalidates_access_and_refresh() -> Result<()> {
        let store = Store::new();
        let first = link(&store, "account-A")?;
        let other = link(&store, "account-B")?;
        store.revoke(&first.access, "wrong-client");
        assert!(store.lookup_access(&first.access, RESOURCE).is_some());
        store.revoke(&first.access, "chatgpt");
        assert!(store.lookup_access(&first.access, RESOURCE).is_none());
        assert!(store.refresh(&first.refresh, "chatgpt")?.is_none());
        assert!(store.lookup_access(&other.access, RESOURCE).is_some());
        Ok(())
    }

    #[test]
    fn pending_and_codes_expire_without_disk_state() -> Result<()> {
        let store = Store::new();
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
    fn restart_invalidates_credentials_and_tokens() -> Result<()> {
        let previous_process = Store::new();
        let issued = link(&previous_process, "account-A")?;
        assert!(previous_process.lookup_access(&issued.access, RESOURCE).is_some());
        let new_process = Store::new();
        assert!(new_process.lookup_access(&issued.access, RESOURCE).is_none());
        assert!(new_process.refresh(&issued.refresh, "chatgpt")?.is_none());
        Ok(())
    }
}
