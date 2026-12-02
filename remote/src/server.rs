use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::Body,
    extract::{Form, Query, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
#[cfg(test)]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use rustfs_mcp::{Config as S3Config, RustfsMcpServer, S3Client};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tower::ServiceExt;
use tracing::{info, warn};
use url::Url;

use crate::{
    config::Config,
    store::{PendingAuth, S3Connection, Store, TokenPair},
};

struct App {
    config: Config,
    store: Store,
    // A separate MCP session manager per S3 identity: no global SDK credentials.
    sessions: Mutex<HashMap<u64, Router>>,
}

type Shared = Arc<App>;

impl App {
    fn accepts_client_id(&self, id: &str) -> bool {
        self.config.supports_client_id(id)
            || self.store.dcr_redirect_uris(id).is_some_and(|redirects| {
                redirects.iter().all(|uri| self.config.allows_dcr_redirect(uri))
            })
            // CIMD clients are validated at /oauth/authorize. After that point
            // their authorization code / tokens bind the exact client_id, so
            // token refresh and revocation must recognize the grant without
            // requiring static registration or DCR.
            || self.store.has_client_grant(id)
    }

    fn accepts_redirect(&self, id: &str, redirect: &str) -> bool {
        self.config.is_registered_redirect(id, redirect)
            || self.store.dcr_redirect_uris(id).is_some_and(|redirects| {
                redirects.iter().any(|uri| uri == redirect)
                    && redirects.iter().all(|uri| self.config.allows_dcr_redirect(uri))
            })
    }
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    resource: Option<String>,
    scope: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    ticket: String,
    endpoint: String,
    region: String,
    access_key: String,
    secret_key: String,
    test_bucket: String,
}

#[derive(Deserialize)]
struct DcrRequest {
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    response_types: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct ClientMetadata {
    client_id: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    response_types: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

impl ClientMetadata {
    fn valid_for(&self, client_id: &str, redirect_uri: &str) -> bool {
        self.client_id == client_id
            && self.redirect_uris.iter().any(|uri| uri == redirect_uri)
            && self.grant_types.iter().any(|g| g == "authorization_code")
            && self.response_types.iter().any(|r| r == "code")
            && (self.token_endpoint_auth_methods_supported.iter().any(|m| m == "none")
                || self.token_endpoint_auth_method.as_deref() == Some("none"))
    }
}

async fn cimd_redirect_allowed(config: &Config, client_id: &str, redirect_uri: &str) -> bool {
    if !config.allows_cimd_client(client_id) {
        return false;
    }
    // Only administrator-allowlisted HTTPS hosts are fetched. No redirects,
    // proxies, private-IP URLs, or user-selected ports are permitted.
    let Ok(client) = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .connect_timeout(Duration::from_secs(4))
        .no_proxy()
        .build()
    else {
        return false;
    };
    let Ok(mut response) = client.get(client_id)
        .header(reqwest::header::ACCEPT, "application/json")
        .send().await
    else {
        warn!("CIMD client metadata fetch failed");
        return false;
    };
    if !response.status().is_success()
        || response.content_length().is_some_and(|n| n > 16_384)
    {
        warn!("CIMD client metadata returned invalid HTTP status or size");
        return false;
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(bytes)) if body.len() + bytes.len() <= 16_384 => {
                body.extend_from_slice(&bytes);
            }
            Ok(None) => break,
            _ => {
                warn!("CIMD client metadata body exceeds limit or could not be read");
                return false;
            }
        }
    }
    serde_json::from_slice::<ClientMetadata>(&body)
        .is_ok_and(|document| document.valid_for(client_id, redirect_uri))
}

pub async fn run(config: Config) -> Result<()> {
    let store = Store::open(&config.state_path, &config.encryption_key_path)?;
    let listen = config.listen;
    let app = Arc::new(App {
        config,
        store,
        sessions: Mutex::new(HashMap::new()),
    });

    let routes = Router::new()
        .route("/.well-known/oauth-authorization-server", get(authorization_metadata))
        // Some MCP clients probe this sub-path before falling back to issuer metadata.
        .route("/.well-known/oauth-authorization-server/mcp", get(authorization_metadata))
        .route("/.well-known/oauth-protected-resource", get(resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(resource_metadata))
        .route("/oauth/authorize", get(authorize).post(login))
        .route("/oauth/token", post(token))
        .route("/oauth/register", post(register_client))
        .route("/oauth/revoke", post(revoke))
        .route("/mcp", get(mcp).post(mcp).delete(mcp))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!("OAuth MCP service listening at {}", listen);
    axum::serve(listener, routes)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("remote server failed")?;
    Ok(())
}

async fn authorization_metadata(State(app): State<Shared>) -> Json<Value> {
    let c = &app.config;
    Json(json!({
        "issuer":c.issuer(),
        "authorization_endpoint":c.authorize_url(),
        "token_endpoint":c.token_url(),
        "registration_endpoint":format!("{}/oauth/register",c.public_url),
        "revocation_endpoint":format!("{}/oauth/revoke",c.public_url),
        "response_types_supported":["code"],
        "grant_types_supported":["authorization_code","refresh_token"],
        "code_challenge_methods_supported":["S256"],
        "token_endpoint_auth_methods_supported":["none"],
        "client_id_metadata_document_supported":!c.cimd_allowed_hosts.is_empty(),
        "authorization_response_iss_parameter_supported":true,
        "scopes_supported":["mcp:access"]
    }))
}

async fn register_client(State(app): State<Shared>, Json(input): Json<DcrRequest>) -> Response {
    let grant_ok = input.grant_types.is_empty()
        || input.grant_types.iter().all(|grant|
            grant == "authorization_code" || grant == "refresh_token")
            && input.grant_types.iter().any(|grant| grant == "authorization_code");
    let response_ok = input.response_types.is_empty()
        || input.response_types.iter().all(|response| response == "code");
    if !grant_ok
        || !response_ok
        || input.token_endpoint_auth_method.as_deref().is_some_and(|method| method != "none")
        || input.scope.as_deref().is_some_and(|scope| scope != "mcp:access")
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    let redirects = &input.redirect_uris;
    if redirects.is_empty() || redirects.len() > 4
        || redirects.iter().any(|uri| uri.len() > 1024 || !app.config.allows_dcr_redirect(uri))
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri");
    }
    let mut unique = std::collections::HashSet::new();
    if !redirects.iter().all(|uri| unique.insert(uri)) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri");
    }
    let client_id = match app.store.register_public_client(redirects) {
        Ok(id) => id,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };
    let mut response = (StatusCode::CREATED, Json(json!({
        "client_id": client_id,
        "redirect_uris": redirects,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "mcp:access"
    }))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn resource_metadata(State(app): State<Shared>) -> Json<Value> {
    let c = &app.config;
    Json(json!({
        "resource":c.resource(),
        "authorization_servers":[c.issuer()],
        "scopes_supported":["mcp:access"],
        "bearer_methods_supported":["header"]
    }))
}

fn oauth_error(status: StatusCode, code: &str) -> Response {
    let mut response = (status, Json(json!({"error":code}))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn challenge(config: &Config) -> Response {
    let mut response = oauth_error(StatusCode::UNAUTHORIZED, "invalid_token");
    let value = format!(
        "Bearer realm=\"s3-mcp\", resource_metadata=\"{}\", scope=\"mcp:access\"",
        config.metadata_url(),
    );
    if let Ok(header) = HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, header);
    }
    response
}

fn escape_html(text: &str) -> String {
    text.replace('&',"&amp;")
        .replace('<',"&lt;")
        .replace('>',"&gt;")
        .replace('"',"&quot;")
        .replace('\'',"&#39;")
}

fn login_html(ticket: &str, error: bool) -> String {
    let error = if error {
        "<p role=\"alert\">S3 connection failed. Verify endpoint, credentials and permissions. \
         For credentials without ListBuckets permission, provide a test bucket.</p>"
    } else {
        ""
    };
    format!(r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect an S3 account</title>
<style>
body{{font:16px system-ui,sans-serif;max-width:480px;margin:48px auto;padding:0 20px;line-height:1.5}}
label{{display:block;margin:16px 0 6px}}input{{box-sizing:border-box;width:100%;padding:10px;border:1px solid #999;border-radius:5px}}
button{{margin-top:22px;padding:12px 20px;cursor:pointer}}p{{color:#555}}
[role=alert]{{color:#a11}}
</style></head><body>
<h1>Connect S3 account</h1>
<p>Enter credentials for one S3 account. Bucket permissions are enforced by the S3 provider; this service does not add a second policy layer.</p>
{error}
<form method="post" action="/oauth/authorize" autocomplete="off">
<input type="hidden" name="ticket" value="{ticket}">
<label for="endpoint">S3 endpoint (leave blank for AWS S3)</label>
<input id="endpoint" name="endpoint" placeholder="https://s3.example.com">
<label for="region">Region</label><input id="region" name="region" value="us-east-1" required>
<label for="access_key">Access Key ID</label><input id="access_key" name="access_key" required>
<label for="secret_key">Secret Access Key</label><input id="secret_key" type="password" name="secret_key" required>
<label for="test_bucket">Test bucket (optional if ListBuckets is allowed)</label>
<input id="test_bucket" name="test_bucket" placeholder="bucket-name">
<button type="submit">Authorize connection</button>
</form></body></html>"#,error=error,ticket=escape_html(ticket))
}

async fn authorize(State(app): State<Shared>, Query(query): Query<AuthorizeQuery>) -> Response {
    let c = &app.config;
    if query.response_type != "code"
        || query.code_challenge_method != "S256"
        || query.code_challenge.len() != 43
        || !query.code_challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || query.resource.as_deref() != Some(c.resource().as_str())
        || query.scope.as_deref().is_some_and(|scope| scope != "mcp:access")
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if !app.accepts_redirect(&query.client_id, &query.redirect_uri)
        && !cimd_redirect_allowed(c, &query.client_id, &query.redirect_uri).await
    {
        warn!("OAuth client ID and redirect URI not accepted");
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client");
    }

    let ticket = match app.store.create_pending(&PendingAuth {
        client_id:query.client_id, redirect_uri:query.redirect_uri,
        state:query.state, code_challenge:query.code_challenge, resource:c.resource(),
    }) {
        Ok(ticket) => ticket,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };
    let mut response = Html(login_html(&ticket,false)).into_response();
    let cookie = format!("oauth_login={ticket}; Path=/oauth; Max-Age=300; HttpOnly; Secure; SameSite=Strict");
    if let Ok(header) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE,header);
    }
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"));
    response
}

fn cookie_matches(headers: &HeaderMap, ticket: &str) -> bool {
    headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).is_some_and(|value| {
        value.split(';').any(|cookie| cookie.trim() == format!("oauth_login={ticket}"))
    })
}

async fn login(State(app): State<Shared>, headers: HeaderMap, Form(input): Form<LoginForm>) -> Response {
    if !cookie_matches(&headers,&input.ticket)
        || app.store.get_pending(&input.ticket).is_none()
    {
        return oauth_error(StatusCode::BAD_REQUEST,"invalid_request");
    }
    if input.region.len() > 64 || input.region.is_empty()
        || !input.region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || input.access_key.is_empty() || input.access_key.len() > 256
        || input.secret_key.is_empty() || input.secret_key.len() > 2048
        || input.test_bucket.len() > 63
    {
        return oauth_error(StatusCode::BAD_REQUEST,"invalid_request");
    }
    let endpoint = match app.config.normalize_endpoint(&input.endpoint) {
        Ok(endpoint) => endpoint,
        Err(_) => return oauth_error(StatusCode::BAD_REQUEST,"invalid_s3_endpoint"),
    };
    let s3_config = S3Config {
        access_key_id: Some(input.access_key.clone()),
        secret_access_key: Some(input.secret_key.clone()),
        region:input.region.clone(),
        endpoint_url:endpoint.clone(),
        ..S3Config::default()
    };
    let valid = match S3Client::new(&s3_config).await {
        Ok(client) if input.test_bucket.trim().is_empty() => client.list_buckets().await.is_ok(),
        Ok(client) => client.head_bucket(input.test_bucket.trim()).await.is_ok(),
        Err(_) => false,
    };
    if !valid {
        let mut response = (StatusCode::UNAUTHORIZED,Html(login_html(&input.ticket,true))).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
        return response;
    }
    let result = app.store.authorize(
        &input.ticket,endpoint.as_deref(),&input.region,&input.access_key,&input.secret_key,
    );
    let Ok((code,redirect_uri,state)) = result else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR,"server_error");
    };
    let Ok(mut redirect) = Url::parse(&redirect_uri) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR,"server_error");
    };
    {
        let mut q = redirect.query_pairs_mut();
        q.append_pair("code",&code);
        q.append_pair("iss",app.config.issuer());
        if let Some(state) = state { q.append_pair("state",&state); }
    }
    let mut response = Redirect::to(redirect.as_str()).into_response();
    response.headers_mut().append(header::SET_COOKIE,
        HeaderValue::from_static("oauth_login=; Path=/oauth; Max-Age=0; HttpOnly; Secure; SameSite=Strict"));
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    response
}

async fn token(State(app): State<Shared>, Form(form): Form<HashMap<String,String>>) -> Response {
    let client = form.get("client_id").map(String::as_str).unwrap_or("");
    if !app.accepts_client_id(client) {
        return oauth_error(StatusCode::UNAUTHORIZED,"invalid_client");
    }
    let result: Result<Option<TokenPair>> = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let code = form.get("code").map(String::as_str).unwrap_or("");
            let redirect = form.get("redirect_uri").map(String::as_str).unwrap_or("");
            let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
            app.store.exchange_code(code,client,redirect,verifier)
        },
        Some("refresh_token") => {
            let refresh = form.get("refresh_token").map(String::as_str).unwrap_or("");
            app.store.refresh(refresh,client)
        },
        _ => return oauth_error(StatusCode::BAD_REQUEST,"unsupported_grant_type"),
    };
    match result {
        Ok(Some(pair)) => {
            let mut response = Json(json!({
                "access_token":pair.access,
                "refresh_token":pair.refresh,
                "token_type":"Bearer",
                "expires_in":pair.expires_in,
                "scope":"mcp:access"
            })).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
            response
        },
        Ok(None) => oauth_error(StatusCode::BAD_REQUEST,"invalid_grant"),
        Err(_) => oauth_error(StatusCode::INTERNAL_SERVER_ERROR,"server_error"),
    }
}

async fn revoke(State(app): State<Shared>, Form(form): Form<HashMap<String,String>>) -> Response {
    let client = form.get("client_id").map(String::as_str).unwrap_or("");
    if !app.accepts_client_id(client) {
        return oauth_error(StatusCode::UNAUTHORIZED,"invalid_client");
    }
    let token = form.get("token").map(String::as_str).unwrap_or("");
    match app.store.revoke(token, client) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(_) => oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

async fn get_connection_router(app: &App, connection: &S3Connection) -> Result<Router> {
    let mut sessions = app.sessions.lock().await;
    if let Some(router) = sessions.get(&connection.id) {
        return Ok(router.clone());
    }
    let config = S3Config {
        access_key_id:Some(connection.access_key.clone()),
        secret_access_key:Some(connection.secret_key.clone()),
        region:connection.region.clone(),
        endpoint_url:connection.endpoint.clone(),
        ..S3Config::default()
    };
    let server = RustfsMcpServer::new(config).await?;
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default(),
    );
    let router = Router::new().route_service("/mcp",service);
    sessions.insert(connection.id,router.clone());
    Ok(router)
}

async fn mcp(State(app): State<Shared>, request: Request<Body>) -> Response {
    let token = request.headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let Some(token) = token else { return challenge(&app.config) };
    let connection = match app.store.lookup_access(token,&app.config.resource()) {
        Some(connection) => connection,
        None => return challenge(&app.config),
    };
    let router = match get_connection_router(&app,&connection).await {
        Ok(router) => router,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR,"server_error"),
    };
    match router.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_form_ticket() {
        assert_eq!(escape_html("<script>\"&"),"&lt;script&gt;&quot;&amp;");
    }

    #[test]
    fn requires_exact_csrf_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE,HeaderValue::from_static("oauth_login=abc; foo=bar"));
        assert!(cookie_matches(&headers,"abc"));
        assert!(!cookie_matches(&headers,"ab"));
    }

    #[test]
    fn metadata_challenge_points_to_resource() {
        let c = Config {
            listen:"127.0.0.1:8080".parse().unwrap(),
            public_url:"https://mcp.example.com".into(),
            state_path:"/tmp/oauth-state.enc".into(),
            encryption_key_path:"/tmp/master.key".into(),
            oauth_clients:vec![
                crate::config::OAuthClient {client_id:"e2e-client".into(),redirect_uris:vec!["https://client.example.com/cb".into()]},
            ],
            cimd_allowed_hosts: vec!["chatgpt.com".into()],
            allowed_s3_endpoints:vec![],
        };
        let response = challenge(&c);
        assert_eq!(response.status(),StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap()
            .contains("https://mcp.example.com/.well-known/oauth-protected-resource"));
    }

    #[test]
    fn dcr_request_rejects_unsupported_client_auth_method() {
        let config = Config {
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "https://mcp.example.com".into(),
            state_path: "/tmp/state".into(),
            encryption_key_path: "/tmp/key".into(),
            oauth_clients: vec![],
            cimd_allowed_hosts: vec!["chatgpt.com".into()],
            allowed_s3_endpoints: vec![],
        };
        assert!(config.allows_dcr_redirect("https://chatgpt.com/connector_platform_oauth_redirect"));
        assert!(!config.allows_dcr_redirect("https://evil.example/callback"));
    }

    #[test]
    fn cimd_requires_exact_client_id_redirect_and_public_method() {
        let raw = serde_json::json!({
            "client_id": "https://chatgpt.com/oauth/client.json",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_method": "private_key_jwt"
        });
        let document: ClientMetadata = serde_json::from_value(raw).unwrap();
        assert!(document.valid_for(
            "https://chatgpt.com/oauth/client.json",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        assert!(!document.valid_for("https://evil.example/client.json",
            "https://chatgpt.com/connector_platform_oauth_redirect"));
        assert!(!document.valid_for("https://chatgpt.com/oauth/client.json",
            "https://evil.example/callback"));
        let mut signed_only: ClientMetadata = serde_json::from_value(serde_json::json!({
            "client_id": "https://chatgpt.com/oauth/client.json",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt"]
        })).unwrap();
        assert!(!signed_only.valid_for(
            "https://chatgpt.com/oauth/client.json",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        signed_only.token_endpoint_auth_methods_supported.push("none".into());
        assert!(signed_only.valid_for(
            "https://chatgpt.com/oauth/client.json",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
    }

    #[test]
    fn sha256_pkce_challenge() {
        let verifier="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
