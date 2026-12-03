//! Verifies that the upgraded SDK can expose S3 tool metadata independently of OAuth.
//! This isolates rmcp's transport capabilities from our application auth gateway.
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use rustfs_mcp::{Config as S3Config, RustfsMcpServer};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn make_router() -> Router {
    // SDK client construction is lazy: fake credentials are never used for any S3 call.
    let server = RustfsMcpServer::new(S3Config {
        access_key_id: Some("offline-sdk-probe".into()),
        secret_access_key: Some("offline-sdk-probe-only".into()),
        endpoint_url: Some("http://127.0.0.1:1".into()),
        ..S3Config::default()
    })
    .await
    .expect("construct metadata-only SDK server");
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_json_response(true),
    );
    Router::new().route_service("/mcp", service)
}

async fn invoke(router: Router, method: &str, id: u32) -> (StatusCode, bool, Value) {
    let request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    });
    let http_request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "localhost")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", method)
        .body(Body::from(request.to_string()))
        .unwrap();
    let response = router.oneshot(http_request).await.unwrap();
    let has_session = response.headers().contains_key("mcp-session-id");
    let status = response.status();
    let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let decoded = serde_json::from_slice(&body).unwrap_or_else(|error| {
        panic!(
            "modern SDK HTTP status={status}, body={:?}, parse error={error}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, has_session, decoded)
}

#[tokio::test]
async fn modern_sdk_exposes_discover_and_stateless_68_tool_catalog() {
    let router = make_router().await;
    let (status, session, discovery) = invoke(router.clone(), "server/discover", 1).await;
    assert_eq!(status, StatusCode::OK, "{discovery}");
    assert!(
        !session,
        "2026 server/discover must not issue a legacy session"
    );
    assert_eq!(discovery["result"]["cacheScope"], "private");
    assert!(
        discovery["result"]["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|version| version == "2026-07-28")
    );
    assert!(discovery["result"]["capabilities"]["tools"].is_object());

    let (status, session, listed) = invoke(router.clone(), "tools/list", 2).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(!session, "2026 tools/list must be stateless");
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 68, "S3 tool catalog size changed");
    assert!(tools.iter().any(|tool| tool["name"] == "list_buckets"));
    assert!(
        tools
            .iter()
            .any(|tool| tool["name"] == "put_object" || tool["name"] == "upload_file")
    );

    // A second unauthenticated request remains independent of the first request.
    let (status, session, second) = invoke(router, "tools/list", 3).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert!(!session);
    assert_eq!(second["result"]["tools"].as_array().unwrap().len(), 68);
}
