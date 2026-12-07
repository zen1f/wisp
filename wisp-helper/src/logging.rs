use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};
use chrono::Local;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

const DEFAULT_LOG_FILTER: &str = "wisp_helper=info,wisp_helper_ctl=info,wstunnel=warn";

/// Formats tracing timestamps in the host local timezone as ISO 8601 with millisecond precision and UTC offset
pub struct LocalTime;

struct OpenLogFile {
    path: PathBuf,
    file: Option<File>,
    #[cfg(unix)]
    inode: Option<u64>,
}

/// Append-only log file that automatically reopens when externally unlinked or recreated
pub struct LogFile {
    inner: Mutex<OpenLogFile>,
}

/// Locked writer handle borrowed from [`LogFile`] for a single log record
pub struct LogFileWriter<'a> {
    guard: MutexGuard<'a, OpenLogFile>,
}

impl LogFile {
    /// Ensures the parent directory exists and opens `path` for append logging
    pub fn open(path: PathBuf) -> Result<Self> {
        let open_file = OpenLogFile::open(path)?;
        Ok(Self { inner: Mutex::new(open_file) })
    }
}

impl<'a> MakeWriter<'a> for LogFile {
    type Writer = LogFileWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogFileWriter {
            guard: self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner()),
        }
    }
}

impl io::Write for LogFileWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.guard.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.guard.flush()
    }
}

impl OpenLogFile {
    fn open(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| format!("failed to create log directory at {}", parent.display()))?;
        }

        let file = open_append_file(&path).with_context(|| format!("failed to open log file at {}", path.display()))?;
        #[cfg(unix)]
        let inode = file.metadata().ok().map(|m| m.ino());

        Ok(Self {
            path,
            #[cfg(unix)]
            inode,
            file: Some(file),
        })
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_open()?;
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::other("log file unavailable"));
        };
        file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            return file.flush();
        }
        Ok(())
    }

    fn ensure_open(&mut self) -> io::Result<()> {
        if !self.needs_reopen() {
            return Ok(());
        }

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let file = open_append_file(&self.path)?;
        #[cfg(unix)]
        {
            self.inode = file.metadata().ok().map(|m| m.ino());
        }
        self.file = Some(file);
        Ok(())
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

impl FormatTime for LocalTime {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        write!(w, "{}", Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z"))
    }
}

/// Initializes the global `tracing` subscriber writing to `log_file` when provided, or `stderr` otherwise
pub fn init(log_file: Option<&Path>) -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));

    let Some(path) = log_file else {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_timer(LocalTime)
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .try_init()
            .map_err(|e| anyhow!("failed to initialize stderr logger: {e}"))?;
        return Ok(());
    };

    let file = LogFile::open(path.to_path_buf())?;
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_timer(LocalTime)
        .with_env_filter(filter)
        .with_writer(file)
        .try_init()
        .map_err(|e| anyhow!("failed to initialize file logger: {e}"))?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_temp_log_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("wisp-helper-{tag}-{}-{nanos}.log", std::process::id()))
    }

    #[test]
    fn test_local_time_format_iso8601_millis_offset() {
        let mut buf = String::new();
        let mut writer = Writer::new(&mut buf);
        LocalTime.format_time(&mut writer).unwrap();

        assert_eq!(buf.len(), 29, "unexpected timestamp: {buf}");
        assert_eq!(&buf[4..5], "-");
        assert_eq!(&buf[7..8], "-");
        assert_eq!(&buf[10..11], "T");
        assert_eq!(&buf[13..14], ":");
        assert_eq!(&buf[16..17], ":");
        assert_eq!(&buf[19..20], ".");
        assert!(matches!(&buf[23..24], "+" | "-"));
        assert_eq!(&buf[26..27], ":");
    }

    #[test]
    fn test_log_file_reopens_after_unlink_and_handles_truncate() {
        let path = unique_temp_log_path("reopen");
        let log_file = LogFile::open(path.clone()).unwrap();

        writeln!(log_file.make_writer(), "first").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");

        // External truncation (same inode on Unix, same path on Windows)
        fs::write(&path, "").unwrap();
        writeln!(log_file.make_writer(), "after-truncate").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-truncate\n");

        // External removal must trigger reopening at the same path
        fs::remove_file(&path).unwrap();
        writeln!(log_file.make_writer(), "after-unlink").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-unlink\n");

        let _ = fs::remove_file(&path);
    }
}
