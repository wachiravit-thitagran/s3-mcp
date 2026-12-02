# Remote OAuth for S3 MCP

This **optional, standalone Rust executable** adds remote Streamable HTTP and OAuth account linking to the unchanged [rustfs/mcp](https://github.com/rustfs/mcp) S3 tools. The upstream STDIO executable, command-line flags and S3 API implementations remain untouched.

## Account model

One OAuth connection links one S3 credential (access-key ID + secret access key). The S3 provider decides which buckets and operations that credential can access. The OAuth service does **not** implement bucket selection, permission mapping, tool restrictions, S3-specific extensions or custom S3 policies.

Each OAuth connection creates its own \`RustfsMcpServer\` and S3 client, with its own Streamable HTTP session manager. Authentication is checked on **every** MCP HTTP request, not only when opening a session.

## Configuration

\`rustfs-mcp-remote\` receives **one TOML configuration file path**. No new environment variable configuration is introduced. All settings below are part of the intended long-term design.

\`\`\`toml
listen = "127.0.0.1:8080"
public_url = "https://s3-mcp.example.com"
database_path = "/var/lib/rustfs-mcp/auth.db"
master_key_path = "/etc/rustfs-mcp/secrets/master.key"

# Explicitly trusted private or custom S3 endpoints.
# Leave this list empty for AWS S3 only.
allowed_s3_endpoints = ["https://s3.example.com"]

[oauth]
client_id = "your-pre-registered-public-client-id"
redirect_uris = ["https://your-client.example.com/oauth/callback"]
\`\`\`

The OAuth client is *pre-registered* (static client ID and exact redirect URI). This intentionally does not implement CIMD, dynamic registration, confidential client secrets or OAuth scopes per S3 bucket.

Generate the credential-encryption key **once** and back it up securely:

\`\`\`sh
install -d -m 0700 /etc/rustfs-mcp/secrets /var/lib/rustfs-mcp
umask 077
head -c 32 /dev/urandom > /etc/rustfs-mcp/secrets/master.key
chmod 0600 /etc/rustfs-mcp/secrets/master.key
\`\`\`

Never rotate or delete the key without re-encrypting stored connections. Do not store it in the database, Git or an environment variable. Use filesystem permissions to restrict both key and database access.

## Run

\`\`\`sh
cargo run --manifest-path remote/Cargo.toml --release -- /etc/rustfs-mcp/remote.toml
\`\`\`

Place an HTTPS reverse proxy in front of the private listening address. Configure its public origin as \`public_url\`, without a trailing slash. Do not expose the plain HTTP listener directly on the public Internet.

Remote endpoints:

| Endpoint | Purpose |
| --- | --- |
| \`/mcp\` | Authenticated Streamable HTTP (all original S3 tools) |
| \`/.well-known/oauth-protected-resource\` | MCP protected-resource metadata |
| \`/.well-known/oauth-protected-resource/mcp\` | MCP path-aware metadata |
| \`/.well-known/oauth-authorization-server\` | OAuth authorization-server metadata |
| \`/oauth/authorize\` | S3 credential login + OAuth authorization code |
| \`/oauth/token\` | PKCE authorization-code exchange and refresh-token rotation |
| \`/oauth/revoke\` | Token revocation |

The OAuth client must use Authorization Code + PKCE S256, resource \`https://s3-mcp.example.com/mcp\`, and scope \`mcp:access\`. It must be configured with the exact pre-registered client ID and redirect URI. This design does not require hosting a CIMD document.

### Connecting S3 accounts

1. In the MCP client, add \`https://s3-mcp.example.com/mcp\` and configure the pre-registered OAuth public client.
2. The OAuth login page accepts the S3 endpoint, region, access-key ID and secret access key.
3. Leave endpoint blank for native AWS S3. Custom endpoints must appear in the administrator-configured \`allowed_s3_endpoints\` list.
4. Validation calls \`ListBuckets\` by default. **For a restricted credential that cannot list buckets**, enter a known bucket name to validate using \`HeadBucket\`.
5. After validation, the browser redirects with a one-use authorization code. The MCP client exchanges it using PKCE. Subsequent tool calls use the S3 credential associated with that OAuth connection.

AWS temporary session-token credentials are not supported by the upstream S3 configuration yet. This remote application deliberately does not alter the upstream core.

## Security and operational notes

- OAuth codes expire after 60 seconds, login tickets after 5 minutes, access tokens after 1 hour, and refresh tokens after 30 days.
- S3 secret keys use XChaCha20-Poly1305 AEAD encryption at rest. The master key is 32 random bytes held in a separate mode-0600 file.
- Authorization codes, access tokens, refresh tokens and login tickets are stored **as SHA-256 hashes**. Refresh tokens rotate on use.
- The login form uses an HTTP-only, Secure, SameSite cookie and one-use server-side login ticket. OAuth redirect destinations are exact-match allowlisted.
- The endpoint allowlist prevents arbitrary user-supplied S3 URLs / SSRF. Native AWS endpoints use the upstream AWS SDK endpoint resolver.
- OAuth bearer tokens never contain the S3 secret. The remote executable does not log submitted secrets.
- A token can only invoke operations through its corresponding S3 client. The underlying storage provider is the sole authority for bucket and action permissions.
- For multiple replicas, this release uses an in-process MCP session manager; use sticky routing or one replica. The SQLite database is local and must be backed up securely.
- A logout or disconnect should revoke both the active access and refresh tokens. Encrypted credentials remain stored for retention/recovery; database lifecycle management can be added without changing the OAuth protocol.
- Do not place an unrelated authentication proxy in front of the OAuth endpoints without ensuring it preserves OAuth parameters, headers and redirects.

## Tests

\`\`\`sh
cargo test --manifest-path remote/Cargo.toml
cargo check --manifest-path remote/Cargo.toml
\`\`\`

The independent \`remote\` crate keeps the upstream \`Cargo.toml\`, \`Cargo.lock\` and STDIO executable unchanged, minimizing future upstream merge conflicts.
