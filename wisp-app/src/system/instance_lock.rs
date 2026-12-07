use std::fs::{self, File, OpenOptions};
use std::path::Path;

use anyhow::{Context, Result};

#[cfg(target_os = "macos")]
const DEFAULT_LOCK_PATH: &str = "/tmp/wisp.lock";

#[cfg(target_os = "windows")]
const DEFAULT_LOCK_PATH: &str = r"C:\ProgramData\Wisp\wisp.lock";

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
const DEFAULT_LOCK_PATH: &str = "/tmp/wisp.lock";

/// Exclusive file lock ensuring only one resident desktop UI instance runs on the host
pub struct InstanceLock {
    _lock_file: File,
}

impl InstanceLock {
    /// Attempts to acquire the platform-default exclusive lock; returns `Ok(None)` if another instance holds it
    pub fn acquire_default() -> Result<Option<Self>> {
        Self::acquire(Path::new(DEFAULT_LOCK_PATH))
    }

    /// Attempts to acquire an exclusive lock at `path`; returns `Ok(None)` if another instance holds it
    pub fn acquire(path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("failed to create lock directory: {}", parent.display()))?;
        }

        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("failed to open lock file: {}", path.display()))?;

        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _lock_file: file })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(err)) => Err(err).with_context(|| format!("failed to lock instance file: {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_lock_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        env::temp_dir().join(format!("wisp-lock-{tag}-{}-{nanos}.lock", std::process::id()))
    }

    #[test]
    fn test_instance_lock_prevents_second_acquire_until_dropped() {
        let path = unique_lock_path("exclusive");
        let first = InstanceLock::acquire(&path).unwrap();
        assert!(first.is_some());

        let second = InstanceLock::acquire(&path).unwrap();
        assert!(second.is_none());

        drop(first);

        let third = InstanceLock::acquire(&path).unwrap();
        assert!(third.is_some());

        drop(third);
        let _ = fs::remove_file(&path);
    }
}
