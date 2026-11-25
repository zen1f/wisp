//! Privileged background daemon for Wisp, running as a macOS `LaunchDaemon` to drive WireGuard and WebSocket tunnels
//!
//! Initializes `rustls`, local-timezone `tracing_subscriber`, and a multi-threaded Tokio runtime, then serves
//! control requests through [`wisp_helper_ctl::Server`] backed by [`session::SessionManager`]

mod log_time;
mod session;
mod state;
mod transport;

use std::env;
use std::io::{self, Write as _};

use anyhow::{Context, Result, anyhow};
use wisp_helper_ctl::Server;

use self::log_time::LocalTime;
use self::session::SessionManager;

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        io::stdout().write_all(format!("wisp-helper {}\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
        return Ok(());
    }
    let owner_uid = parse_owner_uid(args)?;

    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_timer(LocalTime)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "wisp_helper=info,wisp_helper_ctl=info,wstunnel=info".into()))
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut server = Server::new(env!("CARGO_PKG_VERSION"));
    if let Some(uid) = owner_uid {
        server = server.with_allowed_uid(uid);
    }
    rt.block_on(server.serve(SessionManager::new()))
}

fn parse_owner_uid<I: IntoIterator<Item = String>>(args: I) -> Result<Option<u32>> {
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--owner-uid" {
            let raw = iter.next().ok_or_else(|| anyhow!("missing value for --owner-uid"))?;
            let uid = raw.parse::<u32>().with_context(|| format!("invalid --owner-uid value: {raw}"))?;
            return Ok(Some(uid));
        }
        if let Some(raw) = arg.strip_prefix("--owner-uid=") {
            let uid = raw.parse::<u32>().with_context(|| format!("invalid --owner-uid value: {raw}"))?;
            return Ok(Some(uid));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_owner_uid() {
        assert_eq!(parse_owner_uid(Vec::<String>::new()).unwrap(), None);
        assert_eq!(parse_owner_uid(vec!["--owner-uid".into(), "501".into()]).unwrap(), Some(501));
        assert_eq!(parse_owner_uid(vec!["--owner-uid=502".into()]).unwrap(), Some(502));
        assert!(parse_owner_uid(vec!["--owner-uid".into()]).is_err());
        assert!(parse_owner_uid(vec!["--owner-uid".into(), "abc".into()]).is_err());
    }
}
