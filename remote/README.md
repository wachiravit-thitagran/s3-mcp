# Remote S3 OAuth (self-hosted)

A small, optional OAuth + Streamable HTTP executable around the **unchanged** [rustfs/mcp](https://github.com/rustfs/mcp) S3 tools. The upstream STDIO server and all S3 operations are unchanged.

## Design

- **One OAuth connection = one S3 credential.** The S3 provider determines which buckets and operations are accessible. No duplicate bucket-policy model, tool profiles, or provider-specific code.
- **Memory-only authentication state.** S3 credentials, pending logins, authorization codes, access tokens, and refresh tokens remain in process memory only. **No SQL tables, database, master key, files, or credentials-at-rest.**
- **Important tradeoff:** restarting the remote server invalidates every OAuth token and S3 connection. Users must connect their S3 accounts again. This is intentional for a minimal self-hosted deployment.
- Access and refresh tokens are random opaque values. The server stores only their hashes, not their plaintext. A separate in-memory MCP session manager is used per connection.
- A pre-registered public OAuth client (client ID + exact redirect URI) uses Authorization Code with PKCE S256. No CIMD or dynamic client registration.

## Configuration

Pass a single TOML configuration file path to the remote executable; no new environment variables are introduced.

```toml
listen = "127.0.0.1:8080"
public_url = "https://s3-mcp.example.com"

# Allow only explicitly trusted custom S3 endpoints.
# An empty value in the login form uses AWS S3 SDK endpoint resolution.
allowed_s3_endpoints = ["https://s3.example.com"]

[oauth]
client_id = "your-pre-registered-public-client-id"
redirect_uris = ["https://your-client.example.com/oauth/callback"]
```

Run:

```sh
cargo run --manifest-path remote/Cargo.toml --release -- /path/to/remote.toml
```

Put an HTTPS reverse proxy in front of the private listener. Never expose the plain HTTP listener directly to the public internet. The configured `public_url` must match the public HTTPS origin without a trailing slash.

## Connect an S3 account

1. In your MCP client, use the server URL `https://s3-mcp.example.com/mcp` and the pre-registered OAuth client.
2. The OAuth authorization page asks for S3 endpoint, region, access key ID, and secret access key.
3. Leave endpoint blank for AWS S3. For compatible storage, the administrator must explicitly list the endpoint in `allowed_s3_endpoints`.
4. The server checks credentials with `ListBuckets`, or with `HeadBucket` for an optional named bucket if the account has no `ListBuckets` permission.
5. The browser returns a one-time authorization code. The client exchanges it with PKCE; subsequent requests use the matching in-memory S3 connection.

You can connect another S3 account independently; there is no per-bucket OAuth consent screen.

## Endpoints

| Path | Purpose |
| --- | --- |
| `/mcp` | Authenticated Streamable HTTP |
| `/.well-known/oauth-protected-resource` | OAuth resource discovery |
| `/.well-known/oauth-protected-resource/mcp` | Resource discovery for MCP path |
| `/.well-known/oauth-authorization-server` | OAuth authorization-server metadata |
| `/oauth/authorize` | S3 login + authorization code |
| `/oauth/token` | Code exchange + rotating refresh tokens |
| `/oauth/revoke` | Revoke a connection's active token family |

The OAuth scope is `mcp:access` and the resource is the full public `/mcp` URL. These are not S3 bucket permissions.

## Security / lifecycle

- Login tickets expire after 5 minutes; authorization codes after 60 seconds; access tokens after 1 hour; refresh tokens after 30 days (unless the server restarts sooner).
- Tokens are checked on every MCP HTTP request. Refresh tokens rotate on use; a reused token invalidates the token family.
- Login tickets are one-use, bound to an HTTP-only Secure SameSite cookie, and redirect URIs are matched exactly.
- Custom S3 endpoint URLs must be administrator-allowlisted, preventing the login page from making requests to arbitrary URLs.
- Token strings never include S3 credentials. S3 secrets are held in process memory; cached S3 clients may retain credentials until the process restarts, even after OAuth tokens expire.
- This server is designed for a **single process**. There is no multi-replica session sharing and no persistence layer.

## Verify

```sh
cargo check --manifest-path remote/Cargo.toml
cargo test --manifest-path remote/Cargo.toml
cargo clippy --manifest-path remote/Cargo.toml --all-targets -- -D warnings
```
