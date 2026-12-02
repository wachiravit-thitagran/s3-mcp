use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{fs, net::SocketAddr, path::{Path, PathBuf}};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub public_url: String,
    pub state_path: PathBuf,
    pub encryption_key_path: PathBuf,
    pub oauth_clients: Vec<OAuthClient>,
    #[serde(default)]
    pub allowed_s3_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClient {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        let config: Self = toml::from_str(&content).context("invalid remote config TOML")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let public = Url::parse(&self.public_url).context("invalid public_url")?;
        ensure!(public.scheme() == "https", "public_url must be HTTPS");
        ensure!(
            public.host_str().is_some()
                && public.path() == "/"
                && public.query().is_none()
                && public.fragment().is_none()
                && public.username().is_empty()
                && public.password().is_none(),
            "public_url must be a bare HTTPS origin with no credentials, path, query or fragment"
        );
        ensure!(
            self.public_url == self.public_url.trim_end_matches('/'),
            "public_url must not end with a slash"
        );
        ensure!(!self.oauth_clients.is_empty(), "at least one pre-registered OAuth client is required");
        let mut ids = std::collections::HashSet::new();
        for client in &self.oauth_clients {
            ensure!(!client.client_id.trim().is_empty(), "OAuth client_id cannot be empty");
            ensure!(ids.insert(client.client_id.as_str()), "duplicate OAuth client_id");
            ensure!(!client.redirect_uris.is_empty(), "OAuth client must have at least one redirect URI");
            for uri in &client.redirect_uris {
                let url = Url::parse(uri).context("invalid OAuth redirect URI")?;
                ensure!(url.scheme() == "https", "OAuth redirect URI must use HTTPS");
                ensure!(url.host_str().is_some() && url.fragment().is_none(), "invalid OAuth redirect URI");
            }
        }
        for endpoint in &self.allowed_s3_endpoints {
            Self::parse_s3_endpoint(endpoint)?;
        }
        ensure!(
            self.state_path != self.encryption_key_path,
            "state_path and encryption_key_path must be different"
        );
        Ok(())
    }

    pub fn is_registered_client(&self, client_id: &str) -> bool {
        self.oauth_clients.iter().any(|client| client.client_id == client_id)
    }

    pub fn is_registered_redirect(&self, client_id: &str, redirect_uri: &str) -> bool {
        self.oauth_clients.iter().any(|client| {
            client.client_id == client_id
                && client.redirect_uris.iter().any(|uri| uri == redirect_uri)
        })
    }

    pub fn issuer(&self) -> &str {
        &self.public_url
    }

    pub fn resource(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    pub fn authorize_url(&self) -> String {
        format!("{}/oauth/authorize", self.public_url)
    }

    pub fn token_url(&self) -> String {
        format!("{}/oauth/token", self.public_url)
    }

    pub fn metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource", self.public_url)
    }

    pub fn normalize_endpoint(&self, raw: &str) -> Result<Option<String>> {
        if raw.trim().is_empty() {
            return Ok(None); // Native AWS S3 endpoint resolution
        }
        let url = Self::parse_s3_endpoint(raw)?;
        let permitted = self.allowed_s3_endpoints.iter().any(|entry| {
            Self::parse_s3_endpoint(entry).is_ok_and(|allowed| allowed == url)
        });
        if !permitted {
            bail!("S3 endpoint is not on the server administrator's allowlist");
        }
        Ok(Some(url.as_str().trim_end_matches('/').to_string()))
    }

    fn parse_s3_endpoint(raw: &str) -> Result<Url> {
        let url = Url::parse(raw).context("invalid S3 endpoint URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "S3 endpoint must be an HTTP(S) origin without userinfo or URL path"
        );
        Ok(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "https://s3.example.com".into(),
            state_path: "/tmp/oauth-state.enc".into(),
            encryption_key_path: "/tmp/master.key".into(),
            oauth_clients: vec![
                OAuthClient {
                    client_id: "provider-a".into(),
                    redirect_uris: vec!["https://client-a.example.com/callback".into()],
                },
                OAuthClient {
                    client_id: "provider-b".into(),
                    redirect_uris: vec!["https://client-b.example.com/callback".into()],
                },
            ],
            allowed_s3_endpoints: vec!["http://192.168.1.218:8333".into()],
        }
    }

    #[test]
    fn only_allow_explicit_s3_endpoints() {
        let config = sample();
        assert!(config.normalize_endpoint("").unwrap().is_none());
        assert_eq!(
            config.normalize_endpoint("http://192.168.1.218:8333").unwrap(),
            Some("http://192.168.1.218:8333".into())
        );
        assert!(config.normalize_endpoint("http://127.0.0.1:8333").is_err());
        assert!(config.normalize_endpoint("https://127.0.0.1:8333").is_err());
        assert!(config.normalize_endpoint("http://192.168.1.218:8333/extra").is_err());
        assert!(config.normalize_endpoint("https://user:pass@example.com").is_err());
    }

    #[test]
    fn validates_multiple_clients_and_exact_redirect_binding() {
        let config = sample();
        assert!(config.validate().is_ok());
        assert!(config.is_registered_redirect("provider-a","https://client-a.example.com/callback"));
        assert!(!config.is_registered_redirect("provider-b","https://client-a.example.com/callback"));
        assert!(!config.is_registered_client("unknown-provider"));
        let mut duplicate = config.clone();
        duplicate.oauth_clients[1].client_id = "provider-a".into();
        assert!(duplicate.validate().is_err());
    }

    #[test]
    fn rejects_insecure_oauth_metadata() {
        let mut config = sample();
        config.public_url = "http://s3.example.com".into();
        assert!(config.validate().is_err());
    }
}
