use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tray_icon::menu::{Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};

use crate::ui::i18n::Messages;
use crate::ui::menu::Notifier;

/// Log file selector for the Logs submenu
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// Privileged helper daemon log (`tunnel.log`)
    Core,
    /// Desktop application log (`app.log`)
    App,
}

/// Inbound log maintenance controller port defined by [`LogMenu`]
pub trait LogController {
    fn prepare_log(&self, kind: LogKind) -> Result<PathBuf>;
    fn clear_logs(&mut self) -> Result<()>;
}

struct LogEntries {
    submenu: Submenu,
    app_log: MenuItem,
    core_log: MenuItem,
    clear_logs: MenuItem,
}

/// Log domain menu managing the Logs submenu (open core log, open app log, clear logs)
pub struct LogMenu {
    entries: Option<LogEntries>,
    notifier: Arc<dyn Notifier>,
    controller: Box<dyn LogController>,
}

impl LogMenu {
    /// Creates a log domain menu backed by `controller` and `notifier`
    pub fn new(controller: Box<dyn LogController>, notifier: Arc<dyn Notifier>) -> Self {
        Self {
            notifier,
            controller,
            entries: None,
        }
    }

    /// Mounts the Logs submenu onto `menu`
    pub fn mount(&mut self, menu: &Menu, msg: &Messages) -> Result<()> {
        let submenu = Submenu::new(msg.menu_logs, true);
        let core_log = MenuItem::new(msg.menu_core_log, true, None);
        let app_log = MenuItem::new(msg.menu_app_log, true, None);
        let clear_logs = MenuItem::new(msg.menu_clear_logs, true, None);

        submenu.append(&core_log).context("failed to append core log item")?;
        submenu.append(&app_log).context("failed to append app log item")?;
        submenu.append(&PredefinedMenuItem::separator()).context("failed to append logs separator")?;
        submenu.append(&clear_logs).context("failed to append clear logs item")?;
        menu.append(&submenu).context("failed to append logs submenu")?;

        self.entries = Some(LogEntries {
            submenu,
            app_log,
            core_log,
            clear_logs,
        });
        Ok(())
    }

    /// Re-translates submenu labels when UI locale changes
    pub fn retranslate(&self, msg: &Messages) {
        let Some(entries) = &self.entries else {
            return;
        };
        entries.submenu.set_text(msg.menu_logs);
        entries.core_log.set_text(msg.menu_core_log);
        entries.app_log.set_text(msg.menu_app_log);
        entries.clear_logs.set_text(msg.menu_clear_logs);
    }

    /// Handles a menu click if it targets any item inside the Logs submenu
    pub fn on_click(&mut self, menu_id: &MenuId, msg: &Messages) -> Result<bool> {
        let Some(entries) = &self.entries else {
            return Ok(false);
        };

        if menu_id == entries.core_log.id() {
            let path = self.controller.prepare_log(LogKind::Core)?;
            open::that_detached(&path).with_context(|| format!("failed to open core log at {}", path.display()))?;
            return Ok(true);
        }

        if menu_id == entries.app_log.id() {
            let path = self.controller.prepare_log(LogKind::App)?;
            open::that_detached(&path).with_context(|| format!("failed to open app log at {}", path.display()))?;
            return Ok(true);
        }

        if menu_id == entries.clear_logs.id() {
            self.controller.clear_logs()?;
            self.notifier.notify(msg.notify_logs_cleared_title, msg.notify_logs_cleared_body);
            return Ok(true);
        }

        Ok(false)
    }
}
