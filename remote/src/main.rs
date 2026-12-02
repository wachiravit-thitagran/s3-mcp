mod config;
mod server;
mod store;

use anyhow::{Context, Result, ensure};
use std::{env, path::Path};
use tracing::Level;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .with_target(false)
        .init();

    let mut args = env::args_os().skip(1);
    let path = args.next().context(
        "Usage: rustfs-mcp-remote /path/to/remote.toml (no environment variables required)",
    )?;
    ensure!(args.next().is_none(), "expected exactly one configuration path");

    let config = config::Config::load(Path::new(&path))?;
    server::run(config).await
}
