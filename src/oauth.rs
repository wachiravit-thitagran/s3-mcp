// Copyright 2024 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Streamable HTTP + OAuth transport (`oauth` feature).
//!
//! `rustfs-mcp` switches to this mode when `--public-url` / `--oauth-access-key` are given (options live in
//! [`Config`](crate::Config)); otherwise it serves stdio as before. The S3 identity is configured exactly as for stdio (AWS_* env / CLI). OAuth only decides who may
//! use it: the consent page asks for the key the operator configured in advance, `RUSTFS_MCP_OAUTH_ACCESS_KEY`.
//! The key is typed into the consent page once; clients then hold an OAuth token, never the key.

use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::{Config as S3Config, RustfsMcpServer};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use axum::{
    Router,
    http::{StatusCode, request::Parts},
    middleware,
    response::{Html, IntoResponse, Response},
};
use oauth_provider::{Client, Provider, ResourceVerifier, Verify};
use oauth_provider_axum::{AuthorizeApp, ConsentPage, Decision, Viewer};
use oauth_provider_sqlite::SqliteStorage;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tracing::{info, warn};
use url::Url;

/// Serve MCP over Streamable HTTP at `/mcp`, behind OAuth, until Ctrl-C.
pub async fn serve(config: S3Config) -> Result<()> {
    let listen = config.listen;
    let app = build_app(config).await?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!("RustFS MCP OAuth server listening on {listen}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("HTTP server failed")
}

async fn build_app(config: S3Config) -> Result<Router> {
    config.validate()?; // checks the OAuth options too
    let (Some(public_url), Some(access_key)) =
        (&config.public_url, config.oauth_access_key.clone())
    else {
        bail!("OAuth mode needs --public-url and --oauth-access-key");
    };
    let public_url = public_url.trim_end_matches('/').to_string();
    let public = Url::parse(&public_url)?;

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&config.oauth_db)
                .create_if_missing(true),
        )
        .await
        .with_context(|| format!("cannot open OAuth database {}", config.oauth_db.display()))?;
    let storage = SqliteStorage::new(pool);
    storage
        .migrate()
        .await
        .context("OAuth database migration failed")?;

    let authorize_url = format!("{public_url}/oauth/authorize");
    let oauth =
        oauth_provider_mcp::mcp_config(&public_url, &authorize_url).with_service_name("RustFS MCP");
    let provider = Arc::new(
        Provider::new(oauth, storage)
            .context("OAuth configuration rejected")?
            .with_documents(
                oauth_provider_mcp::HttpDocuments::new().context("OAuth HTTP client failed")?,
            ),
    );
    let verifier: Arc<dyn Verify> = Arc::new(ResourceVerifier::new(
        provider.clone(),
        &oauth_provider_mcp::resource(&public_url),
    ));

    // One S3 identity per process, built once by the upstream core (read-only / allowed-buckets apply as usual).
    let server = RustfsMcpServer::new(config).await?;
    let mut hosts = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    hosts.extend(public.host_str().map(str::to_string));
    let mcp = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_allowed_hosts(hosts),
    );

    Ok(oauth_provider_axum::endpoints(provider.clone())
        .merge(oauth_provider_axum::authorize(
            provider,
            Arc::new(KeyConsent { access_key }),
        ))
        .merge(
            Router::new()
                .route_service("/mcp", mcp)
                .layer(middleware::from_fn_with_state(
                    verifier,
                    oauth_provider_axum::require_bearer,
                )),
        ))
}

/// Consent page: the person proves they hold the pre-configured key; nothing else is asked or stored.
struct KeyConsent {
    access_key: String,
}

#[async_trait]
impl AuthorizeApp for KeyConsent {
    async fn viewer(&self, _parts: &mut Parts) -> Option<Viewer> {
        // ponytail: no user accounts; the key on the consent form is the sign-in. Every grant acts as one subject.
        Some(Viewer {
            subject: "operator".into(),
            just_signed_up: false,
        })
    }

    async fn sign_in(&self, _parts: &mut Parts, _return_to: String, _client: &Client) -> Response {
        StatusCode::INTERNAL_SERVER_ERROR.into_response() // unreachable: `viewer` always returns Some
    }

    async fn consent_page(&self, _parts: &mut Parts, page: ConsentPage) -> Response {
        consent_html(&page)
    }

    async fn error_page(&self, _parts: &mut Parts, status: StatusCode, message: &str) -> Response {
        (
            status,
            Html(format!(
                "<!doctype html><meta charset=utf-8><title>RustFS MCP</title><h1>Authorization error</h1><p>{}</p>",
                escape(message)
            )),
        )
            .into_response()
    }

    async fn decision(&self, _parts: &mut Parts, form: &HashMap<String, String>) -> Decision {
        if form.get("decision").map(String::as_str) != Some("approve") {
            return Decision::Deny;
        }
        // No CSRF token needed: a forged post can't carry the key, so it is refused here like any wrong key.
        let typed = form.get("access_key").map_or("", String::as_str);
        if constant_time_eq(typed, &self.access_key) {
            return Decision::Approve {
                subject: "operator".into(),
                scopes: None,
            };
        }
        warn!("OAuth consent refused: wrong access key");
        // ponytail: fixed delay slows online guessing; add per-IP limits if the page is exposed to the internet at scale.
        tokio::time::sleep(Duration::from_secs(1)).await;
        Decision::Respond(
            (
                StatusCode::UNAUTHORIZED,
                Html(
                    "<!doctype html><meta charset=utf-8><title>RustFS MCP</title><h1>Wrong access key</h1>\
                     <p>The key did not match. Go back and try again, or ask the server operator for the key.</p>",
                ),
            )
                .into_response(),
        )
    }
}

fn consent_html(page: &ConsentPage) -> Response {
    let hidden: String = page
        .hidden
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}">"#,
                escape(k),
                escape(v)
            )
        })
        .collect();
    let warning = page
        .warning
        .as_deref()
        .map(|w| format!(r#"<p role="alert">{}</p>"#, escape(w)))
        .unwrap_or_default();
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect {client} to RustFS MCP</title>
<style>body{{font:16px system-ui,sans-serif;max-width:480px;margin:48px auto;padding:0 20px;line-height:1.5}}
label{{display:block;margin:14px 0 4px}}input{{box-sizing:border-box;width:100%;padding:10px}}
button{{margin:20px 8px 0 0;padding:10px 18px}}[role=alert]{{color:#a11}}</style></head><body>
<h1>Connect {client}</h1><p>{about}</p>{warning}
<p>Enter the access key the server operator gave you.</p>
<form method="post">{hidden}
<label for="access_key">Access Key</label><input id="access_key" name="access_key" type="password" required autocomplete="off">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny" formnovalidate>Cancel</button>
</form></body></html>"#,
        client = escape(&page.client.name),
        about = escape(&page.about),
    ))
    .into_response()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    const ORIGIN: &str = "http://localhost:8080";
    const REDIRECT: &str = "http://127.0.0.1:9999/callback";
    const VERIFIER: &str = "a-pkce-code-verifier-that-is-at-least-43-characters-long";

    const KEY: &str = "operator-chosen-key-123";

    fn config(oauth_key: &str, dir: &tempfile::TempDir) -> S3Config {
        S3Config {
            access_key_id: Some("AKIDEXAMPLE".into()),
            secret_access_key: Some("s3-secret".into()),
            endpoint_url: Some("http://127.0.0.1:9".into()),
            public_url: Some(ORIGIN.into()),
            oauth_access_key: Some(oauth_key.to_string()),
            oauth_db: dir.path().join("oauth.sqlite3"),
            ..S3Config::default()
        }
    }

    async fn app(dir: &tempfile::TempDir) -> Router {
        build_app(config(KEY, dir)).await.unwrap()
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn form(uri: &str, body: String) -> Request<Body> {
        Request::post(uri)
            .header("host", "localhost:8080")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    fn enc(s: &str) -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }

    /// Registers a client and returns the authorize query string (minus the key fields).
    async fn authorize_params(app: &Router) -> String {
        let reg = Request::post("/oauth/register")
            .header("host", "localhost:8080")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"client_name":"Test client","redirect_uris":[REDIRECT],"token_endpoint_auth_method":"none"})
                    .to_string(),
            ))
            .unwrap();
        let (status, _, body) = send(app, reg).await;
        assert!(status.is_success(), "register: {status} {body}");
        let client_id = serde_json::from_str::<Value>(&body).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER));
        format!(
            "response_type=code&client_id={}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz&resource={}",
            enc(&client_id),
            enc(REDIRECT),
            enc(&format!("{ORIGIN}/mcp"))
        )
    }

    async fn token(app: &Router, params: &str, code: &str) -> String {
        let client_id = params
            .split('&')
            .find_map(|kv| kv.strip_prefix("client_id="))
            .unwrap();
        let body = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={VERIFIER}&client_id={client_id}&resource={}",
            enc(code),
            enc(REDIRECT),
            enc(&format!("{ORIGIN}/mcp"))
        );
        let (status, _, body) = send(app, form("/oauth/token", body)).await;
        assert_eq!(status, StatusCode::OK, "token: {body}");
        serde_json::from_str::<Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn mcp_init(token: Option<&str>) -> Request<Body> {
        let mut req = Request::post("/mcp")
            .header("host", "localhost:8080")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        req.body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"test","version":"1"}}})
            .to_string(),
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn configured_key_unlocks_oauth_and_mcp() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;

        // MCP refuses without a token and points at the OAuth metadata.
        let (status, headers, _) = send(&app, mcp_init(None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            headers["www-authenticate"]
                .to_str()
                .unwrap()
                .contains("resource_metadata=")
        );

        let params = authorize_params(&app).await;

        // Consent page asks for the access key only, never S3 credentials.
        let get = Request::get(format!("/oauth/authorize?{params}"))
            .header("host", "localhost:8080")
            .body(Body::empty())
            .unwrap();
        let (status, _, page) = send(&app, get).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains(r#"name="access_key""#));
        assert!(!page.contains("secret_access_key") && !page.contains(KEY));

        // Wrong key: refused, no code.
        let (status, headers, _) = send(
            &app,
            form(
                "/oauth/authorize",
                format!("{params}&decision=approve&access_key=wrong"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.get("location").is_none());

        // Right key: redirect with a code, exchanged (PKCE) for a token that opens /mcp.
        let (status, headers, _) = send(
            &app,
            form(
                "/oauth/authorize",
                format!("{params}&decision=approve&access_key={KEY}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = Url::parse(headers["location"].to_str().unwrap()).unwrap();
        let code = location
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let token = token(&app, &params, &code).await;

        let (status, _, body) = send(&app, mcp_init(Some(&token))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("serverInfo"));
    }

    #[tokio::test]
    async fn s3_credentials_do_not_unlock_and_short_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let (status, _, _) = send(
            &app,
            form(
                "/oauth/authorize",
                format!("{params}&decision=approve&access_key=s3-secret"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        assert!(build_app(config("too-short", &dir)).await.is_err());
    }

    // ---- security ----

    /// Posts the consent form; returns the status and the redirect (if any).
    async fn approve(app: &Router, params: &str, extra: &str) -> (StatusCode, Option<Url>, String) {
        let (status, headers, body) = send(
            app,
            form(
                "/oauth/authorize",
                format!("{params}&decision=approve{extra}"),
            ),
        )
        .await;
        let location = headers
            .get("location")
            .map(|l| Url::parse(l.to_str().unwrap()).unwrap());
        (status, location, body)
    }

    fn code_of(location: &Url) -> String {
        location
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned()
    }

    async fn exchange(app: &Router, params: &str, code: &str, verifier: &str) -> StatusCode {
        let client_id = params
            .split('&')
            .find_map(|kv| kv.strip_prefix("client_id="))
            .unwrap();
        let body = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={verifier}&client_id={client_id}&resource={}",
            enc(code),
            enc(REDIRECT),
            enc(&format!("{ORIGIN}/mcp"))
        );
        send(app, form("/oauth/token", body)).await.0
    }

    fn mcp_with_auth(authorization: Option<&str>, host: &str) -> Request<Body> {
        let mut req = mcp_init(None);
        req.headers_mut().insert("host", host.parse().unwrap());
        if let Some(a) = authorization {
            req.headers_mut()
                .insert("authorization", a.parse().unwrap());
        }
        req
    }

    #[tokio::test]
    async fn wrong_or_missing_access_keys_never_get_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let near_misses = [
            "&access_key=".to_string(),                       // empty
            String::new(),                                    // field missing
            format!("&access_key={}", &KEY[..KEY.len() - 1]), // prefix
            format!("&access_key={KEY}x"),                    // longer
            format!("&access_key={}", KEY.to_uppercase()),    // case
            format!("&access_key=%20{KEY}"),                  // leading space
            format!("&access_key={KEY}&access_key=wrong"),    // duplicated field
            "&access_key=s3-secret".to_string(),              // S3 secret
            "&access_key=AKIDEXAMPLE".to_string(),            // S3 key id
        ];
        for extra in near_misses {
            let (status, location, body) = approve(&app, &params, &extra).await;
            // 401 for a wrong key; 400 when the form itself is malformed (duplicated field).
            assert!(
                matches!(status, StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST),
                "accepted: {extra:?} -> {status}"
            );
            assert!(location.is_none(), "redirected: {extra:?}");
            assert!(!body.contains(KEY), "key leaked in error page");
        }
    }

    #[tokio::test]
    async fn cancel_returns_access_denied_without_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let (status, headers, _) = send(
            &app,
            form(
                "/oauth/authorize",
                format!("{params}&decision=deny&access_key={KEY}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = Url::parse(headers["location"].to_str().unwrap()).unwrap();
        assert!(
            location
                .query_pairs()
                .any(|(k, v)| k == "error" && v == "access_denied")
        );
        assert!(!location.query_pairs().any(|(k, _)| k == "code"));
    }

    #[tokio::test]
    async fn mcp_refuses_missing_forged_and_revoked_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let (_, location, _) = approve(&app, &params, &format!("&access_key={KEY}")).await;
        let token = token(&app, &params, &code_of(&location.unwrap())).await;

        for auth in [
            None,
            Some("Bearer".to_string()),
            Some("Bearer ".to_string()),
            Some("Bearer not-a-real-token".to_string()),
            Some(format!("Bearer {token}x")),
            Some(format!("Bearer {}", &token[..token.len() - 1])),
            Some(format!("Basic {token}")),
            Some(format!("Bearer {KEY}")), // the access key itself is not a token
        ] {
            let (status, _, _) = send(&app, mcp_with_auth(auth.as_deref(), "localhost:8080")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "accepted: {auth:?}");
        }

        // The real token works, until it is revoked.
        let bearer = format!("Bearer {token}");
        let (status, _, _) = send(&app, mcp_with_auth(Some(&bearer), "localhost:8080")).await;
        assert_eq!(status, StatusCode::OK);
        let client_id = params
            .split('&')
            .find_map(|kv| kv.strip_prefix("client_id="))
            .unwrap();
        let (status, _, body) = send(
            &app,
            form(
                "/oauth/revoke",
                format!("token={}&client_id={client_id}", enc(&token)),
            ),
        )
        .await;
        assert!(status.is_success(), "revoke: {status} {body}");
        let (status, _, _) = send(&app, mcp_with_auth(Some(&bearer), "localhost:8080")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn valid_token_from_a_foreign_host_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let (_, location, _) = approve(&app, &params, &format!("&access_key={KEY}")).await;
        let token = token(&app, &params, &code_of(&location.unwrap())).await;
        let (status, _, _) = send(
            &app,
            mcp_with_auth(Some(&format!("Bearer {token}")), "evil.example"),
        )
        .await;
        assert!(
            !status.is_success(),
            "DNS-rebinding host accepted: {status}"
        );
    }

    #[tokio::test]
    async fn codes_are_single_use_and_bound_to_pkce() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;

        let (_, location, _) = approve(&app, &params, &format!("&access_key={KEY}")).await;
        let code = code_of(&location.unwrap());
        let wrong_verifier = "b".repeat(50);
        assert!(
            !exchange(&app, &params, &code, &wrong_verifier)
                .await
                .is_success()
        );

        let (_, location, _) = approve(&app, &params, &format!("&access_key={KEY}")).await;
        let code = code_of(&location.unwrap());
        assert_eq!(
            exchange(&app, &params, &code, VERIFIER).await,
            StatusCode::OK
        );
        assert!(
            !exchange(&app, &params, &code, VERIFIER).await.is_success(),
            "code replayed"
        );
    }

    #[tokio::test]
    async fn authorize_rejects_unregistered_redirects_and_missing_pkce() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let params = authorize_params(&app).await;
        let attacker = params.replace(&enc(REDIRECT), &enc("https://attacker.example/cb"));
        let no_pkce: String = params
            .split('&')
            .filter(|kv| !kv.starts_with("code_challenge"))
            .collect::<Vec<_>>()
            .join("&");
        for bad in [attacker, no_pkce] {
            let (status, location, _) = approve(&app, &bad, &format!("&access_key={KEY}")).await;
            let leaked = location.is_some_and(|l| l.query_pairs().any(|(k, _)| k == "code"));
            assert!(!leaked, "issued a code for {bad}");
            assert!(
                !status.is_success() || status == StatusCode::SEE_OTHER,
                "{status}"
            );
            let get = Request::get(format!("/oauth/authorize?{bad}"))
                .header("host", "localhost:8080")
                .body(Body::empty())
                .unwrap();
            let (_, _, page) = send(&app, get).await;
            assert!(
                !page.contains(r#"name="access_key""#),
                "consent shown for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn consent_page_escapes_client_supplied_names() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(&dir).await;
        let reg = Request::post("/oauth/register")
            .header("host", "localhost:8080")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"client_name":"<script>alert(1)</script>","redirect_uris":[REDIRECT],"token_endpoint_auth_method":"none"})
                    .to_string(),
            ))
            .unwrap();
        let (_, _, body) = send(&app, reg).await;
        let client_id = serde_json::from_str::<Value>(&body).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER));
        let get = Request::get(format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=x",
            enc(&client_id),
            enc(REDIRECT)
        ))
        .header("host", "localhost:8080")
        .body(Body::empty())
        .unwrap();
        let (status, _, page) = send(&app, get).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(!page.contains("<script>alert"), "client name not escaped");
    }

    #[test]
    fn half_or_unsafe_oauth_configs_fail_validation() {
        let dir = tempfile::tempdir().unwrap();
        let mut only_key = config(KEY, &dir);
        only_key.public_url = None;
        let mut only_url = config(KEY, &dir);
        only_url.oauth_access_key = None;
        let mut url_with_path = config(KEY, &dir);
        url_with_path.public_url = Some(format!("{ORIGIN}/mcp"));
        for bad in [
            only_key,
            only_url,
            url_with_path,
            config("15-chars-long!!", &dir),
        ] {
            assert!(bad.validate().is_err());
        }
        assert!(config(KEY, &dir).validate().is_ok());
    }
}
