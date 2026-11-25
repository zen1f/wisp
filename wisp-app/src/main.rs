//! Native macOS menu bar client for Wisp handling configuration persistence, profile import, and UI interaction
//!
//! Depends only on the lightweight [`wisp_helper_ctl::Client`] without a Tokio runtime or networking stack;
//! drives the macOS `AppKit` event loop on the main thread and supports `--version` and `--import` CLI modes

mod config;
mod controller;
mod views;

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use log::{Level, LevelFilter, Metadata, Record};
use wisp_helper_ctl::Client;

use self::config::ProfileStore;
use self::controller::Controller;
use self::views::MenuBarView;

pub(crate) fn app_log_path() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join("Library/Logs/Wisp/app.log")
    } else {
        PathBuf::from("/tmp/wisp-app.log")
    }
}

struct LogFile {
    path: PathBuf,
    handle: Option<(u64, fs::File)>,
}

impl LogFile {
    fn open(path: PathBuf) -> Self {
        let mut lf = Self { path, handle: None };
        let _ = lf.ensure_open();
        lf
    }

    fn ensure_open(&mut self) -> Option<&mut fs::File> {
        let current_ino = fs::metadata(&self.path).ok().map(|m| m.ino());
        let needs_reopen = match (&self.handle, current_ino) {
            (Some((cached_ino, _)), Some(ino)) => *cached_ino != ino,
            _ => true,
        };

        if needs_reopen {
            self.handle = None;
            if let Some(dir) = self.path.parent() {
                fs::create_dir_all(dir).ok()?;
            }
            let file = OpenOptions::new().create(true).append(true).open(&self.path).ok()?;
            let ino = file.metadata().ok()?.ino();
            self.handle = Some((ino, file));
        }

        self.handle.as_mut().map(|(_, file)| file)
    }

    fn write_line(&mut self, line: &str) {
        if let Some(file) = self.ensure_open() {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

struct SimpleLogger {
    file: Option<Mutex<LogFile>>,
}

impl SimpleLogger {
    fn init_for_ui() {
        let file = Some(Mutex::new(LogFile::open(app_log_path())));
        let _ = log::set_boxed_logger(Box::new(Self { file }));
        log::set_max_level(LevelFilter::Info);
    }

    fn init_for_cli() {
        let _ = log::set_boxed_logger(Box::new(Self { file: None }));
        log::set_max_level(LevelFilter::Info);
    }

    // Re-query timezone rules per log line so DST transitions stay accurate and timestamps match the helper log format
    fn format_local_timestamp() -> String {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let secs = since_epoch.as_secs() as libc::time_t;
        let millis = since_epoch.subsec_millis();

        // SAFETY: `localtime_r` writes exclusively into the caller-supplied `tm`; a zeroed `tm` is a valid output buffer
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
            return secs.to_string();
        }

        let offset_minutes = tm.tm_gmtoff / 60;
        let sign = if offset_minutes < 0 { '-' } else { '+' };
        let abs = offset_minutes.abs();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{millis:03}{sign}{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            abs / 60,
            abs % 60,
        )
    }
}

impl log::Log for SimpleLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:<5} {}\n", Self::format_local_timestamp(), record.level(), record.args());
        if let Some(mutex) = &self.file {
            if let Ok(mut f) = mutex.lock() {
                f.write_line(&line);
            }
        } else {
            let _ = io::stderr().write_all(line.as_bytes());
        }
    }

    fn flush(&self) {}
}

fn run_ui() -> Result<()> {
    let store = ProfileStore::open()?;
    let client = Client::new()?;
    let controller = Controller::new(store, client);
    MenuBarView::new(controller)?.run()
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    if args.get(1).is_some_and(|arg| arg == "--version" || arg == "-V") {
        io::stdout().write_all(format!("wisp {}\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
        return Ok(());
    }

    if args.len() >= 3 && args[1] == "--import" {
        SimpleLogger::init_for_cli();
        let import_path = PathBuf::from(&args[2]);
        let mut store = ProfileStore::open()?;
        let existing_ws = Some(store.load_active().wstunnel);
        let cfg = store.import_file(&import_path, existing_ws)?;
        store.save_active(&cfg)?;
        log::info!("imported wireguard profile, name={}, path={}", cfg.wireguard.name, store.active_path().display());
        return Ok(());
    }

    SimpleLogger::init_for_ui();
    log::info!("wisp ui started, version={}", env!("CARGO_PKG_VERSION"));
    match run_ui() {
        Ok(()) => {
            log::info!("wisp ui exited cleanly");
            Ok(())
        }
        Err(e) => {
            log::error!("wisp ui fatal exit: {e:#}");
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_file_survives_truncation_and_unlink() {
        let dir = env::temp_dir().join(format!("wisp-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("app.log");

        let mut lf = LogFile::open(path.clone());
        lf.write_line("first\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");

        // In-place truncation keeps the inode and O_APPEND writes cleanly from offset 0
        OpenOptions::new().write(true).truncate(true).open(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        lf.write_line("after-truncate\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-truncate\n");

        // External deletion (unlink) is detected via inode mismatch and recovered automatically
        fs::remove_file(&path).unwrap();
        lf.write_line("after-unlink\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-unlink\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
