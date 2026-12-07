//! Standalone cross-platform settings windows rendered with `eframe` / `egui` inside `--settings`

mod fonts;
mod general_tab;
mod icon;
mod theme;
mod widgets;
mod wireguard_tab;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
#[cfg(target_os = "macos")]
use egui::Sense;
use egui::{CornerRadius, Margin, RichText, Stroke, ViewportBuilder, ViewportCommand};

use self::fonts::SystemFontBundle;
use self::general_tab::GeneralTab;
use self::icon::Glyph;
use self::theme::{
    BUTTON_HEIGHT, CONTENT_PAD_X, CONTENT_PAD_Y, GENERAL_WINDOW_MIN_SIZE, GENERAL_WINDOW_SIZE, INPUT_RADIUS, TUNNELS_WINDOW_MIN_SIZE,
    TUNNELS_WINDOW_SIZE, Theme,
};
use self::widgets::Button;
use self::wireguard_tab::WireGuardTab;
use crate::config::AppSettings;
use crate::ui::SettingsPage;
use crate::ui::i18n::{Locale, Messages};

pub use self::wireguard_tab::{ProfileCatalogController, TunnelActionOutcome};

const ACTION_BUTTON_MIN_WIDTH: f32 = 64.0;
const STATUS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const BUSY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Exit outcome reported by [`SettingsWindow::run`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsWindowResult {
    /// Changes were persisted and the parent process should reload
    Saved,
    /// Window closed without persisting changes
    Cancelled,
}

/// Inbound settings persistence controller port defined by [`SettingsWindow`]
pub trait SettingsController {
    fn load_settings(&self) -> AppSettings;
    fn save_settings(&mut self, settings: &AppSettings) -> Result<()>;
    fn config_dir(&self) -> PathBuf;
}

/// Standalone settings window rendering either the tunnel manager or general preferences
pub struct SettingsWindow {
    page: SettingsPage,
    profiles: Box<dyn ProfileCatalogController>,
    settings: Box<dyn SettingsController>,

    msg: &'static Messages,
    general: GeneralTab,
    wireguard: WireGuardTab,

    theme: Theme,
    system_theme: egui::Theme,

    saved: Arc<AtomicBool>,
    last_status_poll: Instant,
    validation_error: Option<String>,
}

impl SettingsWindow {
    /// Launches the requested native settings window and blocks until closed
    pub fn run(
        page: SettingsPage,
        settings: Box<dyn SettingsController>,
        profiles: Box<dyn ProfileCatalogController>,
    ) -> Result<SettingsWindowResult> {
        let initial_settings = settings.load_settings();
        let initial_msg = Locale::resolve(initial_settings.language).messages();
        let window_title = window_title_for(page, initial_msg);

        let saved = Arc::new(AtomicBool::new(false));
        let saved_flag = Arc::clone(&saved);

        let options = eframe::NativeOptions {
            viewport: settings_viewport(page, window_title),
            system_font_fallback: false,
            ..eframe::NativeOptions::default()
        };

        eframe::run_native(
            window_title,
            options,
            Box::new(move |cc| {
                SystemFontBundle::load().install(&cc.egui_ctx);
                let system_theme = Theme::sync_platform_theme(&cc.egui_ctx);
                let theme = Theme::for_egui(system_theme);
                theme.apply(&cc.egui_ctx);

                let loaded_settings = settings.load_settings();
                let msg = Locale::resolve(loaded_settings.language).messages();
                let running = profiles.running_profiles();
                let wireguard = WireGuardTab::new(profiles.list_profiles(), running);
                let general = GeneralTab::new(loaded_settings.language, loaded_settings.show_speed_in_bar);

                Ok(Box::new(Self {
                    msg,
                    page,
                    theme,
                    general,
                    profiles,
                    settings,
                    wireguard,
                    system_theme,
                    saved: saved_flag,
                    last_status_poll: Instant::now(),
                    validation_error: None,
                }))
            }),
        )
        .map_err(|err| anyhow!("failed to run settings window: {err}"))?;

        if saved.load(Ordering::Acquire) {
            Ok(SettingsWindowResult::Saved)
        } else {
            Ok(SettingsWindowResult::Cancelled)
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context, theme: Theme) {
        self.theme = theme;
        self.theme.apply(ctx);
    }

    fn try_save_general(&mut self, ctx: &egui::Context) {
        self.validation_error = None;
        let next_settings = AppSettings {
            language: self.general.language(),
            show_speed_in_bar: self.general.show_speed_in_bar(),
        };
        if let Err(err) = self.settings.save_settings(&next_settings) {
            self.validation_error = Some(format!("{err:#}"));
            return;
        }

        self.saved.store(true, Ordering::Release);
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    #[cfg(target_os = "macos")]
    fn show_titlebar(&self, ui: &mut egui::Ui) {
        let title = window_title_for(self.page, self.msg);
        egui::Panel::top("settings_title")
            .exact_size(theme::TITLEBAR_HEIGHT)
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                let rect = ui.max_rect();
                let drag = ui.interact(rect, ui.scope_id().with("title_drag"), Sense::DRAG);
                if drag.drag_started() {
                    ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
                }
                self.theme.paint_window_title(ui, rect, title);
                ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, self.theme.palette.softline));
            });
    }

    fn show_general_footer(&mut self, ui: &mut egui::Ui) {
        let theme = self.theme;
        egui::Panel::bottom("settings_footer")
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                let top = ui.cursor().top();
                ui.painter().hline(ui.max_rect().x_range(), top, Stroke::new(1.0, theme.palette.border));

                if let Some(error) = &self.validation_error {
                    show_validation_bar(ui, &theme, error);
                }

                egui::Frame::NONE.inner_margin(Margin::symmetric(CONTENT_PAD_X, CONTENT_PAD_Y)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let open_dir = Button::ghost(self.msg.btn_open_config_dir, BUTTON_HEIGHT, theme.palette.secondary).with_glyph(Glyph::Folder);
                        if open_dir.show(ui, &theme).clicked() {
                            let path = self.settings.config_dir();
                            if let Err(err) = open::that_detached(&path) {
                                self.validation_error = Some(format!("{err:#}"));
                            }
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Button::primary(self.msg.btn_save, ACTION_BUTTON_MIN_WIDTH).show(ui, &theme).clicked() {
                                self.try_save_general(ui.ctx());
                            }

                            ui.add_space(8.0);

                            if Button::secondary(self.msg.btn_cancel, ACTION_BUTTON_MIN_WIDTH).show(ui, &theme).clicked() {
                                ui.ctx().send_viewport_cmd(ViewportCommand::Close);
                            }
                        });
                    });
                });
            });
    }
}

impl eframe::App for SettingsWindow {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let current = ui.ctx().theme();
        if current != self.system_theme {
            self.system_theme = current;
            self.apply_theme(ui.ctx(), Theme::for_egui(current));
        }

        if self.page == SettingsPage::Tunnels {
            self.wireguard.poll_action(self.profiles.as_mut());
            if self.wireguard.any_saved() {
                self.saved.store(true, Ordering::Release);
            }
            if self.last_status_poll.elapsed() >= STATUS_REFRESH_INTERVAL {
                self.wireguard.refresh_running(self.profiles.as_ref());
                self.last_status_poll = Instant::now();
            }
            let next_poll = if self.wireguard.has_busy_actions() {
                BUSY_POLL_INTERVAL
            } else {
                STATUS_REFRESH_INTERVAL
            };
            ui.ctx().request_repaint_after(next_poll);
        }

        self.theme.paint_backdrop(ui);

        #[cfg(target_os = "macos")]
        {
            self.show_titlebar(ui);
            frame.set_traffic_lights_position(ui.ctx(), egui::Rangef::new(0.0, theme::TITLEBAR_HEIGHT), theme::TITLE_PAD_X);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = frame;

        match self.page {
            SettingsPage::Tunnels => {
                let theme = self.theme;
                egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
                    self.wireguard.show(ui, &theme, self.msg, self.profiles.as_mut());
                });
            }
            SettingsPage::General => {
                self.show_general_footer(ui);
                let theme = self.theme;
                egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
                    egui::Frame::NONE.inner_margin(Margin::symmetric(16, 14)).show(ui, |ui| {
                        if self.general.show(ui, &theme, self.msg) {
                            self.msg = Locale::resolve(self.general.language()).messages();
                            let title = window_title_for(self.page, self.msg);
                            ui.ctx().send_viewport_cmd(ViewportCommand::Title(title.to_string()));
                        }
                    });
                });
            }
        }
    }
}

fn window_title_for(page: SettingsPage, msg: &Messages) -> &'static str {
    match page {
        SettingsPage::Tunnels => msg.menu_tunnel_settings.trim_end_matches("..."),
        SettingsPage::General => msg.menu_general_settings.trim_end_matches("..."),
    }
}

fn settings_viewport(page: SettingsPage, title: &str) -> ViewportBuilder {
    let (default_size, min_size) = match page {
        SettingsPage::Tunnels => (TUNNELS_WINDOW_SIZE, TUNNELS_WINDOW_MIN_SIZE),
        SettingsPage::General => (GENERAL_WINDOW_SIZE, GENERAL_WINDOW_MIN_SIZE),
    };
    let viewport = ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(default_size)
        .with_min_inner_size(min_size);

    #[cfg(target_os = "macos")]
    {
        viewport.with_fullsize_content_view(true).with_title_shown(false).with_titlebar_shown(false).with_titlebar_buttons_shown(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        viewport
    }
}

fn show_validation_bar(ui: &mut egui::Ui, theme: &Theme, message: &str) {
    let palette = theme.palette;
    let margin = Margin {
        left: CONTENT_PAD_X,
        right: CONTENT_PAD_X,
        top: 10,
        bottom: 0,
    };
    egui::Frame::NONE.inner_margin(margin).show(ui, |ui| {
        egui::Frame::new()
            .fill(palette.danger_bg)
            .stroke(Stroke::new(1.0, palette.danger_line))
            .corner_radius(CornerRadius::same(INPUT_RADIUS))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    theme.paint_alert_icon(ui);
                    ui.add_space(8.0);
                    ui.label(RichText::new(message).size(11.0).color(palette.danger));
                });
            });
    });
}
