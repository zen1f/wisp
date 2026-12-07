#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::future::Future;
use std::pin::Pin;

use anyhow::Result;

#[cfg(unix)]
pub use self::unix::run;
#[cfg(windows)]
pub use self::windows::run;

/// Boxed asynchronous daemon task driven by the host process lifecycle
pub type BoxedTask = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// Host process lifecycle mode requested at launch
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMode {
    /// Run as a standard process controlled by OS termination signals
    Foreground,
    /// Run under the Windows Service Control Manager
    Service,
}
