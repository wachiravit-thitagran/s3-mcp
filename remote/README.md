# Remote S3 OAuth (self-hosted)

This optional OAuth + Streamable HTTP executable wraps the **unchanged** [rustfs/mcp](https://github.com/rustfs/mcp) S3 tools. The upstream STDIO server and all S3 operations remain unchanged.

## Design

- **One OAuth connection = one S3 credential.** S3 itself determines which buckets and operations the credential can use. No duplicate bucket policy, tool profiles or backend-specific integration.
- **Stateful across restarts.** S3 credentials and active OAuth access/refresh token state are stored together in **one encrypted state file**. The encryption key is a separate 32-byte file. No database server, SQL tables, new environment variables or background worker.
- OAuth login tickets and authorization codes are intentionally short-lived and **only in memory**. A restart during an unfinished login requires repeating that login; already connected accounts stay connected.
- OAuth access/refresh tokens are random opaque values, with hashes kept server-side. Refresh tokens rotate on use. Both token validation and token revocation persist across restarts.
- OAuth-capable MCP clients can use **CIMD** (Client ID Metadata Documents), **DCR** (RFC 7591) or a pre-registered client ID. Dynamic registration is limited to administrator-approved callback hosts, uses a signed, restart-stable client ID and **does not require a client registration database**. All flows use Authorization Code + PKCE S256.

## Configuration

The remote executable receives one TOML configuration file path, with no new environment variables:

\`\`\`toml
listen = "127.0.0.1:8080"
public_url = "https://s3-mcp.example.com"

state_path = "/var/lib/s3-mcp/oauth-state.enc"
encryption_key_path = "/etc/s3-mcp/state.key"

# Allow only explicitly trusted custom S3 endpoints.
# Blank endpoint in the login form uses the AWS S3 SDK's native resolver.
allowed_s3_endpoints = ["https://s3.example.com"]

# Allow standard HTTPS client ID metadata from explicitly trusted MCP client hosts.
# For other providers, add their exact metadata hostname; not a wildcard.
cimd_allowed_hosts = ["chatgpt.com"]

[[oauth_clients]]
client_id = "desktop-client"
redirect_uris = ["https://desktop.example.com/oauth/callback"]

[[oauth_clients]]
client_id = "hosted-agent-client"
redirect_uris = ["https://hosted.example.com/oauth/callback"]
\`\`\`

Create the state directory and the **one-time encryption key** before starting (on Linux):

\`\`\`sh
sudo install -d -m 0700 /etc/s3-mcp /var/lib/s3-mcp
sudo sh -c 'umask 077; head -c 32 /dev/urandom > /etc/s3-mcp/state.key'
sudo chmod 0600 /etc/s3-mcp/state.key
\`\`\`

Run the executable as an account that can read the key and write the state directory:

\`\`\`sh
cargo run --manifest-path remote/Cargo.toml --release -- /etc/s3-mcp/remote.toml
\`\`\`

Place an HTTPS reverse proxy in front of the private listener. Do **not** expose the plain HTTP listener publicly.

### What survives restart?

| Item | Storage | After restart |
| --- | --- | --- |
| S3 endpoint, access key, secret key, region | Encrypted state file | Preserved |
| Access/refresh token hashes, expiry, revocation and rotation state | Encrypted state file | Preserved |
| Pending browser login and unused authorization codes | Memory | Discarded |
| MCP transport sessions | Memory | Reinitialized by MCP clients |

Successful login, code exchange, refresh and revoke operations update the state file synchronously using an atomic replacement. The server refuses to issue tokens if the durable write fails. On restart, it rejects files with an invalid version, wrong key, corrupt ciphertext or insecure file permissions instead of silently resetting accounts.

**Keep the state file and key file together when moving to another host, but store backups of the key securely and separately.** Losing the key means encrypted S3 credentials cannot be recovered. Keep both files out of Git and ordinary log/backup artifacts. Deleting the encrypted state file disconnects all accounts. This implementation is single-process, not multi-replica or distributed-state.

## Connecting a new S3 account

1. Configure any compatible MCP client (desktop, IDE, or hosted agent) with the server URL \`https://s3-mcp.example.com/mcp\` and the pre-registered OAuth public client.
2. Enter S3 endpoint (or leave blank for AWS S3), region, access key ID and secret key on the OAuth login page.
3. Custom endpoints must be in \`allowed_s3_endpoints\`. This prevents requests to arbitrary hostnames from a credential form.
4. The server checks \`ListBuckets\` or, if provided, a specific test bucket using \`HeadBucket\`.
5. Exchange the one-time code with PKCE. The browser and MCP client never receive the S3 secret as part of an OAuth token.

Connect additional S3 credentials as independent OAuth connections. The storage provider's S3 policies remain the only bucket/operation authority.

## Endpoints

| Path | Purpose |
| --- | --- |
| \`/mcp\` | Authenticated Streamable HTTP with original S3 tools |
| \`/.well-known/oauth-protected-resource\` | OAuth protected-resource metadata |
| \`/.well-known/oauth-protected-resource/mcp\` | MCP path-aware resource metadata |
| \`/.well-known/oauth-authorization-server\` | Authorization-server metadata |
| \`/oauth/authorize\` | S3 account login / authorization code |
| \`/oauth/token\` | Code exchange / rotating refresh tokens |
| \`/oauth/revoke\` | Token-family revocation |

The OAuth scope is \`mcp:access\` and the resource is the full HTTPS \`/mcp\` URL; these are **not S3 permissions**.

## Security and lifecycle

- Login tickets: 5 minutes; codes: 60 seconds; access tokens: 1 hour; refresh tokens: 30 days, refreshed as clients use them.
- State snapshots use XChaCha20-Poly1305 authenticated encryption. Each write uses a fresh random nonce, creates a mode-0600 temporary file, syncs it and atomically renames it to the final path.
- Only token hashes are stored, never plaintext OAuth tokens. S3 credentials are encrypted within the snapshot.
- Key and state file must be regular private files without group/other access. This prevents accidental plaintext exposure through ordinary files. Keep the containing directories private.
- Login tickets are one-use and bound to a Secure/HttpOnly/SameSite cookie; redirect URLs are exact-match allowlisted.
- Token validation occurs on **every** MCP HTTP request. Each connection has its own S3 client and in-memory MCP session manager.
- Token expiration is still enforced across restarts. A restart does not extend token lifetimes or resurrect revoked tokens.

## Verify

\`\`\`sh
cargo check --manifest-path remote/Cargo.toml
cargo test --manifest-path remote/Cargo.toml
cargo clippy --manifest-path remote/Cargo.toml --all-targets -- -D warnings
\`\`\`

Tests include restart recovery, two-account isolation, refresh-token rotation and replay, revocation across restart, corruption/wrong-key rejection and persistence write failures.

## GitHub Actions E2E

The workflow `.github/workflows/remote-oauth.yml` contains a two-backend E2E matrix: **Silo (MinIO-compatible)** and **SeaweedFS**, each with two isolated disposable S3 endpoints and two independent pre-registered OAuth clients. No production secrets, paid provider credentials, or ChatGPT-specific APIs are required.

The generic MCP test client uses OAuth discovery, PKCE S256, redirect / client binding, authenticated Streamable HTTP JSON-RPC, S3 bucket / object operations, multipart uploads, presigned downloads, durable restart recovery, token refresh rotation and revocation. It also checks that all **68 upstream tool definitions** remain discoverable.

```sh
bash remote/tests/start-s3.sh silo
cargo build --manifest-path remote/Cargo.toml
python3 remote/tests/e2e.py --backend silo \
  --binary remote/target/debug/rustfs-mcp-remote
```

This is **core S3 E2E coverage**, not a claim that all 68 tools are executed against every backend. Features such as replication, Object Lock, notifications and website hosting differ by provider and require separate capability-specific coverage.

**Client interoperability:** pre-registration works for MCP clients that can configure a public OAuth client ID and exact callback URI. Supporting arbitrary previously unknown clients automatically would require a separate client-discovery/registration mechanism (CIMD or DCR), which is intentionally outside this small self-hosted implementation.


## Complete 68-tool matrix

The [Remote OAuth GitHub Actions workflow](../.github/workflows/remote-oauth.yml)
uses one compiled executable artifact and **16 independent E2E matrix jobs**:
eight API groups on each of two independent S3-compatible backends (Silo and SeaweedFS).
Each matrix job uses disposable S3 credentials and calls actual S3 APIs through
OAuth-authenticated Streamable HTTP MCP, not mocks.

Groups: core CRUD (19), bucket policy/ACL (9), bucket configuration (12),
bucket extras (9), object extras (4), versioning/Object Lock (10),
replication (3), multipart extensions (2). The aggregate job enforces that
each backend reports a result for **every one of the 68 tools**, with no overlap,
and publishes individual JSON artifacts and a combined Markdown report.

Results are deliberately distinguished:
- **PASS** means the tool succeeded (including a successful read of a missing
  optional S3 configuration).
- **UNSUPPORTED** means the S3 backend returned a recognized
  not-implemented/not-supported error. It does **not** mean the tool passed.
- **PRECONDITION** means a valid S3 request was rejected because the disposable
  backend does not have an externally configured replication/notification target.
  It does **not** mean the requested operation completed.
- **FAIL** or missing coverage fails CI.

The upstream core, 68 tool implementations, and production MCP config are
unchanged by the test matrix. Tests for the 68 tools do not certify every
provider supports every optional S3 extension, nor do they verify compatibility
with every hosted MCP client vendor.

## Dynamic Client Registration (DCR) fallback

Some MCP clients' configuration interfaces cannot detect CIMD even when the authorization server correctly advertises `client_id_metadata_document_supported: true`. This server also advertises `registration_endpoint` at `/oauth/register` and supports RFC 7591 public-client registration as an interoperability fallback.

```sh
curl -X POST https://s3-mcp.example.com/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{"redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}'
```

The server returns **201 Created** with the generated `client_id` and the registered redirect URIs. It only accepts HTTPS redirects hosted on the exact hosts listed in `cimd_allowed_hosts` or redirect URIs already approved in `[[oauth_clients]]`. This is deliberate: no unrestricted public client registration. To enable another MCP provider, list its trusted hostname or exact callback in the existing configuration.

DCR client IDs cryptographically bind the redirect URIs and are signed using a key derived from the existing 32-byte state encryption key. They remain valid after restart without database records or new secrets; replacing the encryption key invalidates registrations as well as the encrypted OAuth state. DCR only supports public clients (`token_endpoint_auth_method: "none"`) and PKCE S256. It does not expose S3 credentials or add a second S3 authorization policy.

## CIMD interoperability

The authorization-server metadata advertises `client_id_metadata_document_supported` when `cimd_allowed_hosts` is nonempty. For CIMD requests the server fetches the client's HTTPS metadata JSON without following redirects, limits it to 16 KiB, and checks the exact `client_id`, the supplied redirect URI, Authorization Code grant, `code` response type and support for public-client token auth (`none`).

CIMD hostnames are exact DNS hosts, not domains/suffix patterns. The allowlist prevents arbitrary client-supplied URLs from being fetched by the MCP server. Example: `chatgpt.com` permits the standard ChatGPT metadata URL and per-callback metadata documents; it does **not** permit `chatgpt.com.evil.example` or `127.0.0.1`.

If the client cannot use CIMD, provide its static `client_id` and `redirect_uris` under `[[oauth_clients]]`. OAuth grants and existing encrypted S3 connections remain durable across restarts. No change to S3 tools or S3 credentials is needed.
