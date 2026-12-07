//! Presentation layer defining all inbound domain controller traits and cross-platform UI views without depending on `system`, `storage`, or `winit`

pub mod i18n;
pub mod menu;
pub mod settings_window;

/// Standalone settings window variant opened from the status bar menu
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPage {
    /// Multi-tunnel manager window (WireGuard profiles and per-profile WebSocket settings)
    Tunnels,
    /// Compact general preferences window (language and status bar speed toggle)
    General,
}

/// Custom wake-up event driving the resident status bar event loop
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// Status bar menu item clicked
    MenuClicked(tray_icon::menu::MenuId),
    /// Async tunnel or daemon state transition completed
    StateChanged,
    /// Settings subprocess exited after persisting changes
    SettingsSaved,
    /// Settings subprocess closed without saving (profiles on disk may still have changed via import/delete)
    SettingsClosed,
    /// Async tunnel session start failed with a user-facing reason
    TunnelStartFailed(String),
}
