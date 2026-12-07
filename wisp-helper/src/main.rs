//! Privileged background daemon for Wisp, driving WireGuard and WebSocket tunnels across macOS, Linux, and Windows
//!
//! Parses launch options, initializes logging and `rustls`, builds [`wisp_helper_ctl::Server`] backed by
//! [`session::SessionManager`], and delegates process lifecycle management to [`host::run`]

mod host;
mod logging;
mod session;
mod state;
mod transport;

use std::env;
use std::io::{self, Write as _};
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{OwnerPrincipal, Server};

use self::host::HostMode;
use self::session::SessionManager;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunOptions {
    mode: HostMode,

    owner: Option<OwnerPrincipal>,
    log_file: Option<PathBuf>,
}

impl RunOptions {
    fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Self> {
        let mut iter = args.into_iter();
        let mut mode = HostMode::Foreground;
        let mut owner = None;
        let mut log_file = None;

        while let Some(arg) = iter.next() {
            if arg == "--service" {
                mode = HostMode::Service;
                continue;
            }

            if arg == "--owner" || arg == "--owner-uid" {
                let raw = iter.next().ok_or_else(|| anyhow!("missing value for {arg}"))?;
                owner = Some(OwnerPrincipal::parse(&raw)?);
                continue;
            }
            if let Some(raw) = arg.strip_prefix("--owner=").or_else(|| arg.strip_prefix("--owner-uid=")) {
                owner = Some(OwnerPrincipal::parse(raw)?);
                continue;
            }

            if arg == "--log-file" {
                let raw = iter.next().ok_or_else(|| anyhow!("missing value for {arg}"))?;
                log_file = Some(parse_log_path(&raw)?);
                continue;
            }
            if let Some(raw) = arg.strip_prefix("--log-file=") {
                log_file = Some(parse_log_path(raw)?);
                continue;
            }

            return Err(anyhow!("unknown argument: {arg}"));
        }

        Ok(Self { mode, owner, log_file })
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        io::stdout().write_all(format!("wisp-helper {}\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
        return Ok(());
    }

    let opts = RunOptions::parse(args)?;
    logging::init(opts.log_file.as_deref())?;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut server = Server::new(env!("CARGO_PKG_VERSION"));
    if let Some(principal) = opts.owner {
        server = server.with_allowed_owner(principal);
    }

    host::run(opts.mode, move |shutdown| Box::pin(async move { server.serve(SessionManager::new(), shutdown.cancelled()).await }))
}

fn parse_log_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("--log-file path cannot be empty"));
    }
    Ok(PathBuf::from(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_run_options() {
        let empty = RunOptions::parse(Vec::<String>::new()).unwrap();
        assert_eq!(
            empty,
            RunOptions {
                mode: HostMode::Foreground,
                owner: None,
                log_file: None,
            }
        );

        let service_and_log = RunOptions::parse(vec!["--service".into(), "--log-file".into(), "/var/log/wisp.log".into()]).unwrap();
        assert_eq!(
            service_and_log,
            RunOptions {
                mode: HostMode::Service,
                owner: None,
                log_file: Some(PathBuf::from("/var/log/wisp.log")),
            }
        );

        let eq_log = RunOptions::parse(vec!["--log-file=/var/log/wisp.log".into()]).unwrap();
        assert_eq!(
            eq_log,
            RunOptions {
                mode: HostMode::Foreground,
                owner: None,
                log_file: Some(PathBuf::from("/var/log/wisp.log")),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_parse_unix_owner_flags() {
        let expected = |uid: &str| RunOptions {
            mode: HostMode::Foreground,
            owner: Some(OwnerPrincipal::parse(uid).unwrap()),
            log_file: None,
        };

        assert_eq!(RunOptions::parse(vec!["--owner".into(), "501".into()]).unwrap(), expected("501"));
        assert_eq!(RunOptions::parse(vec!["--owner=502".into()]).unwrap(), expected("502"));
        assert_eq!(RunOptions::parse(vec!["--owner-uid".into(), "503".into()]).unwrap(), expected("503"));
        assert_eq!(RunOptions::parse(vec!["--owner-uid=504".into()]).unwrap(), expected("504"));
        assert!(RunOptions::parse(vec!["--owner".into()]).is_err());
        assert!(RunOptions::parse(vec!["--owner-uid".into(), "abc".into()]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn test_parse_windows_owner_flags() {
        let sid = "S-1-5-21-100-200-300-1001";
        let opts = RunOptions::parse(vec![
            "--service".into(),
            "--owner".into(),
            sid.into(),
            "--log-file".into(),
            r"C:\ProgramData\Wisp\logs\tunnel.log".into(),
        ])
        .unwrap();
        assert_eq!(
            opts,
            RunOptions {
                mode: HostMode::Service,
                owner: Some(OwnerPrincipal::parse(sid).unwrap()),
                log_file: Some(PathBuf::from(r"C:\ProgramData\Wisp\logs\tunnel.log")),
            }
        );
    }

    #[test]
    fn test_parse_rejects_invalid_arguments() {
        assert!(RunOptions::parse(vec!["--log-file".into()]).is_err());
        assert!(RunOptions::parse(vec!["--log-file=".into()]).is_err());
        assert!(RunOptions::parse(vec!["--unknown".into()]).is_err());
    }
}
