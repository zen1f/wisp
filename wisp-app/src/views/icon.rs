use anyhow::{Context, Result};
use tray_icon::menu::Menu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const ICON_SIZE: u32 = 44;

static ICON_OFF_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_off.rgba"));
static ICON_CONNECTING_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_connecting.rgba"));
static ICON_CONNECTED_UDP_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_connected_udp.rgba"));
static ICON_CONNECTED_WS_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_connected_ws.rgba"));

/// Visual connection state rendered in the macOS menu bar
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconState {
    /// Disconnected
    Off,
    /// Starting tunnel or performing WireGuard handshake
    Connecting,
    /// Connected over direct UDP
    ConnectedUdp,
    /// Connected over WebSocket tunnel
    ConnectedWs,
    /// Subsystem fault
    Error,
}

impl IconState {
    fn build_icon(self) -> Result<Icon> {
        let raw = match self {
            Self::Off | Self::Error => ICON_OFF_RGBA,
            Self::Connecting => ICON_CONNECTING_RGBA,
            Self::ConnectedUdp => ICON_CONNECTED_UDP_RGBA,
            Self::ConnectedWs => ICON_CONNECTED_WS_RGBA,
        };
        Icon::from_rgba(raw.to_vec(), ICON_SIZE, ICON_SIZE).context("failed to construct tray icon from RGBA buffer")
    }
}

/// Native macOS status bar icon view managing template icon transitions and deduplicated title updates
pub struct StatusIcon {
    inner: TrayIcon,
    state: IconState,
    last_title: String,
}

impl StatusIcon {
    /// Creates a status bar icon attached to `menu` with initial `tooltip`
    pub fn new(menu: Menu, tooltip: &str) -> Result<Self> {
        let state = IconState::Off;
        let initial_icon = state.build_icon()?;
        let inner = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(initial_icon)
            .with_icon_as_template(true)
            .with_tooltip(tooltip)
            .build()
            .context("failed to build macOS status bar tray icon")?;
        Ok(Self {
            inner,
            state,
            last_title: String::new(),
        })
    }

    /// Updates the text displayed beside the status bar icon; pass an empty string to clear it, skipping redraws when unchanged
    pub fn set_title(&mut self, title: &str) {
        if self.last_title != title {
            // `tray-icon` 0.19 treats `None` as a no-op on macOS, so `Some("")` is required to clear existing title text
            self.inner.set_title(Some(title));
            self.last_title.clear();
            self.last_title.push_str(title);
        }
    }

    /// Updates the status bar hover tooltip text
    pub fn set_tooltip(&self, tooltip: &str) {
        let _ = self.inner.set_tooltip(Some(tooltip));
    }

    /// Returns the currently displayed icon state
    pub fn state(&self) -> IconState {
        self.state
    }

    /// Switches the template icon to `desired`, avoiding redundant `NSImage` allocations when unchanged
    pub fn transition_to(&mut self, desired: IconState) {
        if self.state != desired
            && let Ok(ic) = desired.build_icon()
        {
            let _ = self.inner.set_icon_with_as_template(Some(ic), true);
            self.state = desired;
        }
    }
}
