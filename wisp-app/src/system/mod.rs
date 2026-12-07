//! Host OS infrastructure adapters implementing outbound `ui/` ports and runtime helpers

mod instance_lock;
mod logging;
mod memory;
mod notifier;
mod settings_launcher;

pub use self::instance_lock::InstanceLock;
pub use self::logging::{AppLogger, LogFiles, default_app_log_path};
pub use self::memory::trim_memory;
pub use self::notifier::SystemNotifier;
pub use self::settings_launcher::{EXIT_CODE_CANCELLED, EXIT_CODE_SAVED, SubprocessSettingsLauncher};
