use anyhow::{Context, Result};
use tray_icon::menu::Menu;
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const ICON_SIZE: u32 = 44;

static ICON_TRAY_RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/icon_tray.rgba"));

/// Native status bar icon view displaying the Wisp W mark and managing deduplicated title/tooltip updates
pub struct StatusIcon {
    inner: TrayIcon,

    last_title: String,
    last_tooltip: String,
}

impl StatusIcon {
    /// Creates a status bar icon attached to `menu` with initial `tooltip`
    pub fn new(menu: Menu, tooltip: &str) -> Result<Self> {
        let icon = build_tray_icon()?;
        let builder = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(tooltip);

        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon);

        let inner = builder.build().context("failed to build status bar tray icon")?;
        Ok(Self {
            inner,
            last_title: String::new(),
            last_tooltip: tooltip.to_string(),
        })
    }

    /// Returns whether the host desktop supports displaying text beside the status bar icon
    pub const fn supports_bar_title() -> bool {
        !cfg!(target_os = "windows")
    }

    /// Updates the text displayed beside the status bar icon when supported, skipping redundant redraws
    pub fn set_title(&mut self, title: &str) {
        if !Self::supports_bar_title() || self.last_title == title {
            return;
        }
        // Pass `Some("")` to clear existing title text on macOS where `None` is a no-op
        self.inner.set_title(Some(title));
        self.last_title.clear();
        self.last_title.push_str(title);
    }

    /// Updates the hover tooltip text, skipping redundant updates when unchanged
    pub fn set_tooltip(&mut self, tooltip: &str) {
        if self.last_tooltip == tooltip {
            return;
        }
        let _ = self.inner.set_tooltip(Some(tooltip));
        self.last_tooltip.clear();
        self.last_tooltip.push_str(tooltip);
    }
}

fn build_tray_icon() -> Result<Icon> {
    #[cfg(target_os = "macos")]
    let pixels = ICON_TRAY_RGBA.to_vec();
    #[cfg(not(target_os = "macos"))]
    let pixels = tint_rgba(ICON_TRAY_RGBA, [0xF2, 0xF4, 0xF6]);

    Icon::from_rgba(pixels, ICON_SIZE, ICON_SIZE).context("failed to construct tray icon from RGBA buffer")
}

#[cfg(any(not(target_os = "macos"), test))]
fn tint_rgba(raw: &[u8], rgb: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for chunk in raw.as_chunks::<4>().0 {
        let alpha = chunk[3];
        if alpha == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], alpha]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tint_rgba_preserves_alpha_and_recolors_visible_pixels() {
        let input = [0, 0, 0, 0, 0, 0, 0, 128, 12, 34, 56, 255];
        let tinted = tint_rgba(&input, [0x22, 0xC5, 0x5E]);
        assert_eq!(tinted, vec![0, 0, 0, 0, 0x22, 0xC5, 0x5E, 128, 0x22, 0xC5, 0x5E, 255]);
    }
}
