use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::Local;
use log::{Level, LevelFilter, Metadata, Record};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

use crate::ui::menu::LogKind;

struct LogFile {
    path: PathBuf,
    file: Option<File>,

    #[cfg(unix)]
    inode: Option<u64>,
}

/// Application logger writing ISO 8601 local timestamps to an auto-reopening file or `stderr`
pub struct AppLogger {
    file: Option<Mutex<LogFile>>,
}

/// Locator and maintenance controller for the core daemon and desktop application log files
#[derive(Debug, Clone)]
pub struct LogFiles {
    app_path: PathBuf,
    core_path: PathBuf,
}

impl AppLogger {
    /// Initializes global file logging for the desktop UI process
    pub fn init_for_ui(path: PathBuf) {
        let file = Some(Mutex::new(LogFile::open(path)));
        let _ = log::set_boxed_logger(Box::new(Self { file }));
        log::set_max_level(LevelFilter::Info);
    }

    /// Initializes global `stderr` logging for CLI and subprocess modes
    pub fn init_for_cli() {
        let _ = log::set_boxed_logger(Box::new(Self { file: None }));
        log::set_max_level(LevelFilter::Info);
    }
}

impl log::Log for AppLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        if is_own_target(metadata.target()) {
            metadata.level() <= Level::Info
        } else {
            metadata.level() <= Level::Error
        }
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:<5} {}\n", format_local_timestamp(), record.level(), record.args());
        let Some(mutex) = &self.file else {
            let _ = io::stderr().write_all(line.as_bytes());
            return;
        };

        if let Ok(mut log_file) = mutex.lock() {
            log_file.write_line(&line);
        }
    }

    fn flush(&self) {}
}

impl LogFiles {
    /// Creates a log file coordinator from the daemon core log and desktop app log paths
    pub const fn new(core_path: PathBuf, app_path: PathBuf) -> Self {
        Self { app_path, core_path }
    }

    /// Returns the filesystem path of the requested log kind
    pub fn path(&self, kind: LogKind) -> &Path {
        match kind {
            LogKind::Core => &self.core_path,
            LogKind::App => &self.app_path,
        }
    }

    /// Ensures the target log directory and file exist, returning the ready path
    pub fn prepare(&self, kind: LogKind) -> Result<PathBuf> {
        let target = self.path(kind).to_path_buf();
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| format!("failed to create log directory at {}", parent.display()))?;
        }
        if !target.exists() {
            fs::write(&target, "").with_context(|| format!("failed to initialize log file at {}", target.display()))?;
        }
        Ok(target)
    }

    /// Truncates both core and application log files in place without unlinking active descriptors
    pub fn clear_all(&self) -> Result<()> {
        truncate_in_place(&self.core_path)?;
        truncate_in_place(&self.app_path)?;
        Ok(())
    }
}

impl LogFile {
    fn open(path: PathBuf) -> Self {
        let mut log_file = Self {
            path,
            file: None,
            #[cfg(unix)]
            inode: None,
        };
        let _ = log_file.ensure_open();
        log_file
    }

    fn write_line(&mut self, line: &str) {
        if let Some(file) = self.ensure_open() {
            let _ = file.write_all(line.as_bytes());
        }
    }

    fn ensure_open(&mut self) -> Option<&mut File> {
        if self.needs_reopen() {
            self.file = None;
            #[cfg(unix)]
            {
                self.inode = None;
            }

            if let Some(dir) = self.path.parent()
                && !dir.as_os_str().is_empty()
            {
                fs::create_dir_all(dir).ok()?;
            }
            let file = open_append_file(&self.path).ok()?;
            #[cfg(unix)]
            {
                self.inode = file.metadata().ok().map(|m| m.ino());
            }
            self.file = Some(file);
        }

        self.file.as_mut()
    }

    fn needs_reopen(&self) -> bool {
        if self.file.is_none() {
            return true;
        }

        #[cfg(unix)]
        {
            let current_ino = fs::metadata(&self.path).ok().map(|m| m.ino());
            current_ino.is_none() || current_ino != self.inode
        }

        #[cfg(windows)]
        {
            !self.path.exists()
        }
    }
}

/// Returns the standard desktop application log path for the current host OS
pub fn default_app_log_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir().map(|home| home.join("Library").join("Logs").join("Wisp").join("app.log")).unwrap_or_else(|| env::temp_dir().join("wisp-app.log"))
    }

    #[cfg(target_os = "windows")]
    {
        dirs::data_local_dir().map(|dir| dir.join("Wisp").join("logs").join("app.log")).unwrap_or_else(|| env::temp_dir().join("wisp-app.log"))
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        dirs::state_dir()
            .or_else(|| dirs::home_dir().map(|home| home.join(".local").join("state")))
            .map(|dir| dir.join("wisp").join("app.log"))
            .unwrap_or_else(|| env::temp_dir().join("wisp-app.log"))
    }
}

fn is_own_target(target: &str) -> bool {
    target == "wisp"
        || target.starts_with("wisp::")
        || target == "wisp_app"
        || target.starts_with("wisp_app::")
        || target == "wisp_helper_ctl"
        || target.starts_with("wisp_helper_ctl::")
}

fn format_local_timestamp() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
}

fn open_append_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);

    #[cfg(windows)]
    {
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }

    opts.open(path)
}

fn truncate_in_place(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }

    let mut opts = OpenOptions::new();
    opts.write(true).truncate(true);

    #[cfg(windows)]
    {
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }

    opts.open(path).with_context(|| format!("failed to truncate log file at {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        env::temp_dir().join(format!("wisp-log-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn test_log_file_survives_truncation_and_unlink() {
        let dir = unique_temp_dir("reopen");
        let path = dir.join("app.log");

        let mut log_file = LogFile::open(path.clone());
        log_file.write_line("first\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");

        truncate_in_place(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        log_file.write_line("after-truncate\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-truncate\n");

        fs::remove_file(&path).unwrap();
        log_file.write_line("after-unlink\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-unlink\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_truncate_in_place_preserves_inode() {
        let dir = unique_temp_dir("inode");
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.log");
        truncate_in_place(&missing).unwrap();
        assert!(!missing.exists());

        let log_path = dir.join("tunnel.log");
        fs::write(&log_path, "core log\n").unwrap();
        let before_ino = fs::metadata(&log_path).unwrap().ino();

        truncate_in_place(&log_path).unwrap();
        let after_meta = fs::metadata(&log_path).unwrap();
        assert_eq!(after_meta.ino(), before_ino);
        assert_eq!(after_meta.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_app_logger_filters_third_party_info_and_warn() {
        let logger = AppLogger { file: None };
        let own_info = log::Metadata::builder().level(Level::Info).target("wisp_app::controller").build();
        let own_debug = log::Metadata::builder().level(Level::Debug).target("wisp_app::controller").build();
        let ext_warn = log::Metadata::builder().level(Level::Warn).target("winit::platform_impl").build();
        let ext_error = log::Metadata::builder().level(Level::Error).target("eframe::native").build();

        assert!(log::Log::enabled(&logger, &own_info));
        assert!(!log::Log::enabled(&logger, &own_debug));
        assert!(!log::Log::enabled(&logger, &ext_warn));
        assert!(log::Log::enabled(&logger, &ext_error));
    }
}
