//! Multi-tunnel master-detail view (Proposal A): left floating profile card with `+/-` toolbar, right WireGuard/WebSocket cards, and modal dialogs

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use egui::scroll_area::ScrollBarVisibility;
use egui::{Align2, Area, Color32, CornerRadius, FontId, Id, Key, Margin, Order, Rect, Sense, Stroke, Ui, pos2, vec2};
use rfd::FileDialog;
use wisp_helper_ctl::{ConnectionState, DaemonStatus};

use super::fonts::SystemFontBundle;
use super::icon::Glyph;
use super::theme::{
    CARD_PAD, FORM_COL_GAP, FORM_ROW_GAP, INPUT_HEIGHT, INPUT_RADIUS, SIDEBAR_WIDTH, Theme, centered_text_y, ease, paint_left_centered_elided,
    paint_left_centered_text, scale_alpha,
};
use super::widgets::{Button, TextInput, ToggleSwitch};
use crate::config::{ImportConflictPolicy, ImportOutcome, TunnelProfile, WstunnelDraft};
use crate::ui::i18n::Messages;

const DETAIL_LABEL_WIDTH: f32 = 84.0;
const PROFILE_ROW_HEIGHT: f32 = 46.0;
const CARD_ACTION_HEIGHT: f32 = 28.0;
const SIDEBAR_TOOLBAR_HEIGHT: f32 = 34.0;
const ALLOWED_IPS_INLINE_LIMIT: usize = 2;

/// Async outcome of a connect or disconnect request started from [`WireGuardTab`]
#[derive(Debug, Clone)]
pub enum TunnelActionOutcome {
    Connected(String),
    Disconnected(String),
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BusyAction {
    Connecting,
    Disconnecting,
}

#[derive(Debug, Clone)]
enum ActiveModal {
    Delete(String),
    Routes(String),
    ImportConflict {
        path: PathBuf,
        existing_name: String,
        suggested_name: String,
    },
}

/// Inbound WireGuard profile catalog and live-tunnel control port defined by [`WireGuardTab`]
pub trait ProfileCatalogController {
    fn daemon_status(&self) -> DaemonStatus;
    fn list_profiles(&self) -> BTreeMap<String, TunnelProfile>;
    fn active_profile_states(&self) -> BTreeMap<String, ConnectionState>;
    fn profile_path(&self, name: &str) -> Option<PathBuf>;
    fn import_profile(&mut self, path: &Path, policy: ImportConflictPolicy) -> Result<ImportOutcome>;
    fn delete_profile(&mut self, name: &str) -> Result<()>;
    fn save_wstunnel(&mut self, name: &str, draft: &WstunnelDraft) -> Result<()>;
    fn start_connect_profile(&mut self, name: &str, ws_draft: &WstunnelDraft) -> Result<()>;
    fn start_disconnect_profile(&mut self, name: &str);
    fn poll_action_outcome(&mut self) -> Option<TunnelActionOutcome>;
}

/// Multi-profile state driving the Proposal A tunnel management window
pub struct WireGuardTab {
    running: BTreeMap<String, ConnectionState>,
    profiles: BTreeMap<String, TunnelProfile>,
    ws_drafts: BTreeMap<String, WstunnelDraft>,
    daemon_status: DaemonStatus,

    busy: BTreeMap<String, BusyAction>,
    modal: Option<ActiveModal>,
    selected: Option<String>,
    dirty_saved: bool,
    error_message: Option<String>,
}

impl WireGuardTab {
    /// Initializes profile state from persisted `profiles`, active tunnel states, and `daemon_status`
    pub fn new(profiles: BTreeMap<String, TunnelProfile>, running: BTreeMap<String, ConnectionState>, daemon_status: DaemonStatus) -> Self {
        let selected = profiles.keys().next().cloned();
        let ws_drafts = profiles.iter().map(|(name, cfg)| (name.clone(), WstunnelDraft::from(&cfg.wstunnel))).collect();
        Self {
            running,
            profiles,
            selected,
            ws_drafts,
            daemon_status,
            busy: BTreeMap::new(),
            modal: None,
            dirty_saved: false,
            error_message: None,
        }
    }

    /// Returns whether any async connect/disconnect operation is in flight
    pub fn has_busy_actions(&self) -> bool {
        !self.busy.is_empty()
    }

    /// Returns whether any profile WebSocket configuration was persisted during this session
    pub const fn any_saved(&self) -> bool {
        self.dirty_saved
    }

    /// Refreshes the active tunnel states and helper daemon readiness status
    pub fn refresh_status(&mut self, catalog: &dyn ProfileCatalogController) {
        self.running = catalog.active_profile_states();
        self.daemon_status = catalog.daemon_status();
    }

    /// Polls completed async connect/disconnect operations
    pub fn poll_action(&mut self, catalog: &mut dyn ProfileCatalogController) {
        let Some(outcome) = catalog.poll_action_outcome() else {
            return;
        };
        self.refresh_status(catalog);
        match outcome {
            TunnelActionOutcome::Connected(name) | TunnelActionOutcome::Disconnected(name) => {
                self.busy.remove(&name);
                self.error_message = None;
            }
            TunnelActionOutcome::Failed(err) => {
                if let Some((name, _)) = err.split_once(':') {
                    self.busy.remove(name.trim());
                } else {
                    self.busy.clear();
                }
                self.error_message = Some(err);
            }
        }
    }

    /// Renders the Proposal A two-column tunnel manager layout and active modal dialogs
    pub fn show(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        let content_rect = ui.available_rect_before_wrap();
        let pad_x = 14.0;
        let pad_y = 12.0;
        let col_gap = 14.0;

        let inner_h = (content_rect.height() - pad_y * 2.0).max(200.0);
        let left_w = SIDEBAR_WIDTH;
        let right_w = (content_rect.width() - pad_x * 2.0 - left_w - col_gap).max(260.0);

        egui::Frame::NONE
            .inner_margin(Margin {
                left: pad_x as i8,
                right: pad_x as i8,
                top: pad_y as i8,
                bottom: pad_y as i8,
            })
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    self.show_left_card(ui, theme, msg, left_w, inner_h, catalog);
                    ui.add_space(col_gap);
                    self.show_right_column(ui, theme, msg, right_w, inner_h, catalog);
                });
            });

        self.show_modals(ui.ctx(), theme, msg, catalog);
    }

    fn show_left_card(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, width: f32, height: f32, catalog: &mut dyn ProfileCatalogController) {
        let mut import_clicked = false;
        let mut delete_clicked = false;
        let mut clicked_profile = None;

        let selected_name = self.selected.clone();
        let can_delete = selected_name.as_deref().is_some_and(|n| !self.running.contains_key(n) && !self.busy.contains_key(n));
        let profile_count = self.profiles.len();

        theme.card_frame(Margin::ZERO).show(ui, |ui| {
            ui.set_width(width);
            ui.set_max_width(width);
            ui.set_height(height);

            ui.vertical(|ui| {
                ui.set_width(width);
                let list_h = (height - SIDEBAR_TOOLBAR_HEIGHT - 1.0).max(80.0);
                ui.allocate_ui_with_layout(vec2(width, list_h), egui::Layout::top_down(egui::Align::Min), |ui| {
                    if self.profiles.is_empty() {
                        let (rect, _) = ui.allocate_exact_size(vec2(width, list_h), Sense::hover());
                        let galley = ui.painter().layout_no_wrap(msg.sidebar_empty.to_owned(), FontId::proportional(12.0), theme.palette.faint);
                        let pos = pos2(rect.center().x - galley.size().x * 0.5, centered_text_y(rect, &galley));
                        ui.painter().galley(pos, galley, theme.palette.faint);
                        return;
                    }

                    egui::ScrollArea::vertical()
                        .id_salt("proposal_a_profiles_scroll")
                        .scroll_bar_visibility(ScrollBarVisibility::AlwaysHidden)
                        .max_height(list_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            egui::Frame::NONE.inner_margin(Margin::same(8)).show(ui, |ui| {
                                let row_w = (width - 16.0).max(120.0);
                                for (name, cfg) in &self.profiles {
                                    let is_selected = selected_name.as_deref() == Some(name.as_str());
                                    let conn_state = self.running.get(name).copied();
                                    let ws_enabled = self.ws_drafts.get(name).map_or(cfg.wstunnel.enabled, |d| d.enabled);
                                    if paint_profile_row(ui, theme, row_w, name, &cfg.wireguard.address, conn_state, ws_enabled, is_selected) {
                                        clicked_profile = Some(name.clone());
                                    }
                                    ui.add_space(2.0);
                                }
                            });
                        });
                });

                theme.paint_hairline(ui);

                ui.allocate_ui_with_layout(vec2(width, SIDEBAR_TOOLBAR_HEIGHT), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add_space(6.0);
                    if paint_toolbar_icon_btn(ui, theme, Glyph::Plus, true, msg.btn_import_short) {
                        import_clicked = true;
                    }
                    ui.add_space(2.0);
                    if paint_toolbar_icon_btn(ui, theme, Glyph::Minus, can_delete, msg.btn_delete) {
                        delete_clicked = true;
                    }

                    let count_label = msg.format_profile_count(profile_count);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(10.0);
                        let galley = ui.painter().layout_no_wrap(count_label, FontId::proportional(11.0), theme.palette.secondary);
                        let (rect, _) = ui.allocate_exact_size(vec2(galley.size().x, SIDEBAR_TOOLBAR_HEIGHT), Sense::hover());
                        let y = centered_text_y(rect, &galley);
                        ui.painter().galley(pos2(rect.left(), y), galley, theme.palette.secondary);
                    });
                });
            });
        });

        if let Some(name) = clicked_profile {
            self.selected = Some(name);
            self.error_message = None;
        }
        if import_clicked {
            self.import_via_picker(msg, catalog);
        }
        if delete_clicked && let Some(name) = &self.selected {
            self.modal = Some(ActiveModal::Delete(name.clone()));
        }
    }

    fn show_right_column(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, width: f32, height: f32, catalog: &mut dyn ProfileCatalogController) {
        ui.allocate_ui_with_layout(vec2(width, height), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(width);
            let Some(name) = self.selected.clone().filter(|n| self.profiles.contains_key(n)) else {
                if show_empty_detail(ui, theme, msg, width) {
                    self.import_via_picker(msg, catalog);
                }
                return;
            };
            let Some(cfg) = self.profiles.get(&name).cloned() else {
                return;
            };

            let is_running = self.running.contains_key(&name);
            let inner_w = (width - f32::from(CARD_PAD) * 2.0).max(200.0);

            let mut toggle_connect = false;
            let mut open_config = false;
            let mut open_routes_modal = false;

            // Card 1: WireGuard summary
            theme.card_frame(Margin::same(CARD_PAD)).show(ui, |ui| {
                ui.set_width(inner_w);
                (toggle_connect, open_config) = self.show_wg_card_header(ui, theme, msg, inner_w, &name);

                ui.add_space(12.0);
                theme.paint_hairline(ui);
                ui.add_space(10.0);

                let endpoint = cfg.wireguard.endpoint.as_deref().filter(|s| !s.is_empty()).unwrap_or(msg.endpoint_none);
                info_row(ui, theme, inner_w, msg.label_tunnel_address, &cfg.wireguard.address);
                ui.add_space(7.0);
                info_row(ui, theme, inner_w, msg.label_direct_endpoint, endpoint);
                ui.add_space(7.0);
                if show_allowed_ips_row(ui, theme, msg, inner_w, &cfg.wireguard.allowed_ips) {
                    open_routes_modal = true;
                }
            });

            ui.add_space(12.0);

            // Card 2: WebSocket tunnel settings with dirty-only save bar
            let saved_draft = WstunnelDraft::from(&cfg.wstunnel);
            let draft = self.ws_drafts.entry(name.clone()).or_insert_with(|| saved_draft.clone());
            let is_dirty = *draft != saved_draft;
            let (discard_clicked, save_clicked) = show_wstunnel_card(ui, theme, msg, inner_w, draft, is_dirty);

            if let Some(err) = &self.error_message {
                ui.add_space(10.0);
                show_inline_error(ui, theme, width, err);
            }

            if open_routes_modal {
                self.modal = Some(ActiveModal::Routes(name.clone()));
            }

            if open_config {
                match catalog.profile_path(&name) {
                    Some(path) => {
                        if let Err(err) = open::that_detached(&path) {
                            self.error_message = Some(format!("{err:#}"));
                        }
                    }
                    None => self.error_message = Some(format!("profile file not found: {name}")),
                }
            }

            if toggle_connect {
                self.error_message = None;
                if is_running {
                    self.busy.insert(name.clone(), BusyAction::Disconnecting);
                    catalog.start_disconnect_profile(&name);
                } else if self.daemon_status == DaemonStatus::Ready {
                    let current_draft = self.ws_drafts.get(&name).cloned().unwrap_or(saved_draft.clone());
                    match catalog.start_connect_profile(&name, &current_draft) {
                        Ok(()) => {
                            self.busy.insert(name.clone(), BusyAction::Connecting);
                        }
                        Err(err) => self.error_message = Some(format!("{err:#}")),
                    }
                }
            }

            if discard_clicked {
                self.ws_drafts.insert(name.clone(), saved_draft);
                self.error_message = None;
            }

            if save_clicked {
                let draft_to_save = self.ws_drafts.get(&name).cloned().unwrap_or_else(|| WstunnelDraft::from(&cfg.wstunnel));
                match catalog.save_wstunnel(&name, &draft_to_save) {
                    Ok(()) => {
                        self.profiles = catalog.list_profiles();
                        if let Some(updated) = self.profiles.get(&name) {
                            self.ws_drafts.insert(name.clone(), WstunnelDraft::from(&updated.wstunnel));
                        }
                        self.dirty_saved = true;
                        self.error_message = None;
                    }
                    Err(err) => self.error_message = Some(format!("{err:#}")),
                }
            }
        });
    }

    fn show_modals(&mut self, ctx: &egui::Context, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        let Some(active_modal) = self.modal.clone() else {
            return;
        };

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.modal = None;
            return;
        }

        let screen = ctx.content_rect();
        let mut close_modal = false;

        Area::new(Id::unique("wisp_modal_scrim")).order(Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, CornerRadius::ZERO, theme.palette.scrim);
            if resp.clicked() {
                close_modal = true;
            }
        });

        match active_modal {
            ActiveModal::Delete(name) => {
                let mut confirm_delete = false;
                Area::new(Id::unique("wisp_delete_modal")).order(Order::Foreground).anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
                    modal_card_frame(theme).show(ui, |ui| {
                        ui.set_width(292.0);
                        let title = msg.format_delete_title(&name);
                        ui.label(egui::RichText::new(title).font(SystemFontBundle::semibold(13.0)).color(theme.palette.text));
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(egui::RichText::new(msg.modal_delete_body).size(11.5).color(theme.palette.secondary)).wrap());
                        ui.add_space(16.0);

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Button::danger_solid(msg.btn_delete, 64.0).with_height(30.0).show(ui, theme).clicked() {
                                confirm_delete = true;
                            }
                            ui.add_space(8.0);
                            if Button::secondary(msg.btn_cancel, 64.0).with_height(30.0).show(ui, theme).clicked() {
                                close_modal = true;
                            }
                        });
                    });
                });

                if confirm_delete {
                    self.modal = None;
                    match catalog.delete_profile(&name) {
                        Ok(()) => {
                            self.profiles = catalog.list_profiles();
                            self.ws_drafts.remove(&name);
                            self.running = catalog.active_profile_states();
                            self.selected = self.profiles.keys().next().cloned();
                            self.dirty_saved = true;
                            self.error_message = None;
                        }
                        Err(err) => self.error_message = Some(format!("{err:#}")),
                    }
                    return;
                }
            }
            ActiveModal::Routes(name) => {
                let allowed_ips = self.profiles.get(&name).map(|p| p.wireguard.allowed_ips.clone()).unwrap_or_default();
                Area::new(Id::unique("wisp_routes_modal")).order(Order::Foreground).anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
                    modal_card_frame(theme).show(ui, |ui| {
                        let modal_inner_w = 358.0;
                        ui.set_width(modal_inner_w);

                        ui.horizontal(|ui| {
                            ui.set_width(modal_inner_w);
                            let title = format!("{name} · {} ({})", msg.label_allowed_ips, allowed_ips.len());
                            let copy_btn = Button::ghost(msg.btn_copy, 24.0, theme.palette.accent).with_pad_x(6.0);
                            let copy_w = copy_btn.measure(ui);
                            let (title_rect, _) = ui.allocate_exact_size(vec2((modal_inner_w - copy_w - 8.0).max(140.0), 24.0), Sense::hover());
                            paint_left_centered_elided(ui, title_rect, &title, SystemFontBundle::semibold(13.0), theme.palette.text);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if copy_btn.show(ui, theme).clicked() {
                                    ui.ctx().copy_text(allowed_ips.join(", "));
                                }
                            });
                        });

                        ui.add_space(10.0);

                        egui::ScrollArea::vertical().id_salt("routes_modal_scroll").max_height(220.0).auto_shrink([false, true]).show(ui, |ui| {
                            let col_gap = 6.0;
                            let col_w = (modal_inner_w - col_gap - 8.0) * 0.5;
                            for pair in allowed_ips.chunks(2) {
                                ui.horizontal(|ui| {
                                    paint_cidr_chip(ui, theme, col_w, &pair[0]);
                                    if let Some(second) = pair.get(1) {
                                        ui.add_space(col_gap);
                                        paint_cidr_chip(ui, theme, col_w, second);
                                    }
                                });
                                ui.add_space(6.0);
                            }
                        });

                        ui.add_space(12.0);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Button::secondary(msg.btn_close, 64.0).with_height(30.0).show(ui, theme).clicked() {
                                close_modal = true;
                            }
                        });
                    });
                });
            }
            ActiveModal::ImportConflict {
                path,
                existing_name,
                suggested_name,
            } => {
                let is_running = self.running.contains_key(&existing_name) || self.busy.contains_key(&existing_name);
                let mut chosen_policy: Option<ImportConflictPolicy> = None;

                Area::new(Id::unique("wisp_import_conflict_modal")).order(Order::Foreground).anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
                    modal_card_frame(theme).show(ui, |ui| {
                        ui.set_width(340.0);
                        let title = msg.format_conflict_title(&existing_name);
                        let body = if is_running {
                            msg.modal_conflict_running_body.to_owned()
                        } else {
                            msg.format_conflict_body(&suggested_name)
                        };
                        ui.label(egui::RichText::new(title).font(SystemFontBundle::semibold(13.0)).color(theme.palette.text));
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(egui::RichText::new(body).size(11.5).color(theme.palette.secondary)).wrap());
                        ui.add_space(16.0);

                        let keep_label = msg.format_keep_both(&suggested_name);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Button::primary(&keep_label, 76.0).with_height(30.0).show(ui, theme).clicked() {
                                chosen_policy = Some(ImportConflictPolicy::Rename);
                            }
                            ui.add_space(8.0);
                            if Button::danger_solid(msg.btn_overwrite, 60.0).with_height(30.0).with_enabled(!is_running).show(ui, theme).clicked() {
                                chosen_policy = Some(ImportConflictPolicy::Overwrite);
                            }
                            ui.add_space(8.0);
                            if Button::secondary(msg.btn_cancel, 60.0).with_height(30.0).show(ui, theme).clicked() {
                                close_modal = true;
                            }
                        });
                    });
                });

                if let Some(policy) = chosen_policy {
                    self.modal = None;
                    self.run_import(&path, policy, catalog);
                    return;
                }
            }
        }

        if close_modal {
            self.modal = None;
        }
    }

    fn import_via_picker(&mut self, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        let Some(picked) = FileDialog::new().set_title(msg.picker_title).add_filter("WireGuard", &["conf", "toml"]).pick_file() else {
            return;
        };
        self.run_import(&picked, ImportConflictPolicy::Reject, catalog);
    }

    fn run_import(&mut self, path: &Path, policy: ImportConflictPolicy, catalog: &mut dyn ProfileCatalogController) {
        match catalog.import_profile(path, policy) {
            Ok(ImportOutcome::Imported(profile)) => {
                let imported_name = profile.wireguard.name;
                self.profiles = catalog.list_profiles();
                if let Some(cfg) = self.profiles.get(&imported_name) {
                    self.ws_drafts.insert(imported_name.clone(), WstunnelDraft::from(&cfg.wstunnel));
                }
                self.selected = Some(imported_name);
                self.dirty_saved = true;
                self.error_message = None;
            }
            Ok(ImportOutcome::Conflict { existing_name, suggested_name }) => {
                self.modal = Some(ActiveModal::ImportConflict {
                    existing_name,
                    suggested_name,
                    path: path.to_path_buf(),
                });
            }
            Err(err) => self.error_message = Some(format!("{err:#}")),
        }
    }

    fn show_wg_card_header(&self, ui: &mut Ui, theme: &Theme, msg: &Messages, inner_w: f32, name: &str) -> (bool, bool) {
        let mut toggle_connect = false;
        let mut open_config = false;
        let palette = theme.palette;
        let conn_state = self.running.get(name).copied();
        let is_running = conn_state.is_some();
        let busy = self.busy.get(name).copied();
        let connect_enabled = is_running || self.daemon_status == DaemonStatus::Ready;
        let disabled_hint = (!connect_enabled).then_some(match self.daemon_status {
            DaemonStatus::NotInstalled => msg.status_daemon_not_installed,
            DaemonStatus::Outdated => msg.status_daemon_outdated,
            DaemonStatus::Ready => "",
        });

        ui.horizontal(|ui| {
            ui.set_width(inner_w);

            let (connect_label, connect_loading) = match busy {
                Some(BusyAction::Connecting) => (msg.profile_connecting_badge, true),
                Some(BusyAction::Disconnecting) => (msg.profile_disconnecting_badge, true),
                None if is_running => (msg.menu_disconnect, false),
                None => (msg.menu_connect, false),
            };
            let connect_btn = if is_running {
                Button::secondary(connect_label, 60.0)
            } else {
                Button::primary(connect_label, 60.0)
            }
            .with_height(CARD_ACTION_HEIGHT)
            .with_pad_x(12.0)
            .with_enabled(connect_enabled)
            .with_loading(connect_loading);

            let open_btn = Button::ghost(msg.btn_open_config, CARD_ACTION_HEIGHT, palette.secondary).with_glyph(Glyph::Folder).with_pad_x(8.0);

            let right_w = connect_btn.measure(ui) + 6.0 + open_btn.measure(ui);
            let left_w = (inner_w - right_w - 8.0).max(100.0);

            let (badge_label, badge_bg, badge_fg) = match (busy, conn_state) {
                (Some(BusyAction::Connecting), _) => (msg.profile_connecting_badge, palette.accent_soft, palette.accent),
                (Some(BusyAction::Disconnecting), _) => (msg.profile_disconnecting_badge, palette.accent_soft, palette.accent),
                (None, Some(ConnectionState::Connected)) => (msg.profile_running_badge, palette.green_soft, palette.green),
                (None, Some(ConnectionState::Connecting)) => (msg.profile_connecting_badge, palette.accent_soft, palette.accent),
                (None, Some(ConnectionState::Reconnecting)) => (msg.profile_reconnecting_badge, palette.danger_bg, palette.danger),
                (None, None) => (msg.profile_idle_badge, palette.control, palette.secondary),
            };
            let badge_w = measure_status_badge(ui, badge_label);

            let (left_rect, left_resp) = ui.allocate_exact_size(vec2(left_w, CARD_ACTION_HEIGHT), Sense::hover());
            let title_rect = Rect::from_min_max(left_rect.min, pos2((left_rect.right() - badge_w - 8.0).max(left_rect.left()), left_rect.bottom()));
            let (title_w, elided) = paint_left_centered_elided(ui, title_rect, name, SystemFontBundle::semibold(15.0), palette.text);
            if elided {
                left_resp.on_hover_text(name);
            }

            paint_status_badge(ui, badge_label, pos2(left_rect.left() + title_w + 8.0, left_rect.center().y), badge_bg, badge_fg);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let connect_resp = connect_btn.show(ui, theme);
                if connect_enabled && connect_resp.clicked() {
                    toggle_connect = true;
                }
                if let Some(hint) = disabled_hint {
                    connect_resp.on_hover_text(hint);
                }
                ui.add_space(6.0);
                if open_btn.show(ui, theme).clicked() {
                    open_config = true;
                }
            });
        });

        (toggle_connect, open_config)
    }
}

fn show_empty_detail(ui: &mut Ui, theme: &Theme, msg: &Messages, width: f32) -> bool {
    let mut import_clicked = false;
    let inner_w = (width - f32::from(CARD_PAD) * 2.0).max(200.0);
    theme.card_frame(Margin::same(CARD_PAD)).show(ui, |ui| {
        ui.set_width(inner_w);
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            theme.paint_empty_mark(ui);
            ui.add_space(10.0);
            ui.label(egui::RichText::new(msg.profile_list_empty).size(12.0).color(theme.palette.secondary));
            ui.add_space(14.0);
            if Button::primary(msg.btn_import_short, 76.0).with_glyph(Glyph::Plus).with_height(30.0).show(ui, theme).clicked() {
                import_clicked = true;
            }
            ui.add_space(32.0);
        });
    });
    import_clicked
}

fn show_allowed_ips_row(ui: &mut Ui, theme: &Theme, msg: &Messages, inner_w: f32, allowed_ips: &[String]) -> bool {
    let mut open_modal = false;
    let val_w = (inner_w - DETAIL_LABEL_WIDTH - FORM_COL_GAP).max(100.0);

    if allowed_ips.len() <= ALLOWED_IPS_INLINE_LIMIT {
        let joined = allowed_ips.join(", ");
        info_row(ui, theme, inner_w, msg.label_allowed_ips, &joined);
        return false;
    }

    let view_btn = Button::ghost(msg.btn_view_all, 20.0, theme.palette.accent).with_pad_x(6.0);
    let btn_w = view_btn.measure(ui);
    let summary_w = (val_w - btn_w - 6.0).max(80.0);
    let first = allowed_ips.first().map(String::as_str).unwrap_or("");
    let summary = msg.format_allowed_ips_summary(first, allowed_ips.len());

    ui.horizontal(|ui| {
        let (label_rect, _) = ui.allocate_exact_size(vec2(DETAIL_LABEL_WIDTH, 20.0), Sense::hover());
        paint_left_centered_text(ui, label_rect, msg.label_allowed_ips, SystemFontBundle::medium(12.0), theme.palette.secondary);
        ui.add_space(FORM_COL_GAP);

        let (summary_rect, resp) = ui.allocate_exact_size(vec2(summary_w, 20.0), Sense::hover());
        let (_, elided) = paint_left_centered_elided(ui, summary_rect, &summary, FontId::monospace(12.0), theme.palette.text);
        if elided {
            resp.on_hover_text(&summary);
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if view_btn.show(ui, theme).clicked() {
                open_modal = true;
            }
        });
    });

    open_modal
}

fn show_wstunnel_card(ui: &mut Ui, theme: &Theme, msg: &Messages, inner_w: f32, draft: &mut WstunnelDraft, is_dirty: bool) -> (bool, bool) {
    let mut discard_clicked = false;
    let mut save_clicked = false;

    theme.card_frame(Margin::same(CARD_PAD)).show(ui, |ui| {
        ui.set_width(inner_w);

        ui.horizontal(|ui| {
            ui.set_width(inner_w);
            let left_w = (inner_w - 44.0).max(160.0);
            ui.vertical(|ui| {
                let (title_rect, _) = ui.allocate_exact_size(vec2(left_w, 19.0), Sense::hover());
                paint_left_centered_text(ui, title_rect, msg.tab_wstunnel, SystemFontBundle::semibold(13.0), theme.palette.text);
                ui.add_space(2.0);
                let (hint_rect, _) = ui.allocate_exact_size(vec2(left_w, 15.0), Sense::hover());
                paint_left_centered_text(ui, hint_rect, msg.ws_section_hint, FontId::proportional(11.0), theme.palette.secondary);
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ToggleSwitch::new("").show(ui, theme, &mut draft.enabled);
            });
        });

        if draft.enabled {
            ui.add_space(12.0);
            theme.paint_hairline(ui);
            ui.add_space(12.0);

            form_row(ui, theme, inner_w, msg.label_server_url, &mut draft.server_url, msg.placeholder_server_url);
            ui.add_space(FORM_ROW_GAP);

            form_row(ui, theme, inner_w, msg.label_path_prefix, &mut draft.path_prefix, msg.placeholder_path_prefix);
            ui.add_space(FORM_ROW_GAP);

            form_row(ui, theme, inner_w, msg.label_remote_wg_addr, &mut draft.remote_wg_addr, msg.placeholder_remote_wg_addr);

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_space(DETAIL_LABEL_WIDTH + FORM_COL_GAP);
                ToggleSwitch::new(msg.label_tls_verify).show(ui, theme, &mut draft.tls_verify_certificate);
            });
        }

        if is_dirty {
            ui.add_space(12.0);
            theme.paint_hairline(ui);
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.set_width(inner_w);
                let save_btn = Button::primary(msg.btn_save_changes, 64.0).with_height(CARD_ACTION_HEIGHT);
                let discard_btn = Button::secondary(msg.btn_discard, 48.0).with_height(CARD_ACTION_HEIGHT);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if save_btn.show(ui, theme).clicked() {
                        save_clicked = true;
                    }
                    ui.add_space(6.0);
                    if discard_btn.show(ui, theme).clicked() {
                        discard_clicked = true;
                    }
                });
            });
        }
    });

    (discard_clicked, save_clicked)
}

fn info_row(ui: &mut Ui, theme: &Theme, inner_w: f32, label: &str, value: &str) {
    let val_w = (inner_w - DETAIL_LABEL_WIDTH - FORM_COL_GAP).max(100.0);
    ui.horizontal(|ui| {
        let (label_rect, _) = ui.allocate_exact_size(vec2(DETAIL_LABEL_WIDTH, 20.0), Sense::hover());
        paint_left_centered_text(ui, label_rect, label, SystemFontBundle::medium(12.0), theme.palette.secondary);
        ui.add_space(FORM_COL_GAP);
        let (val_rect, resp) = ui.allocate_exact_size(vec2(val_w, 20.0), Sense::hover());
        let (_, elided) = paint_left_centered_elided(ui, val_rect, value, FontId::monospace(12.0), theme.palette.text);
        if elided {
            resp.on_hover_text(value);
        }
    });
}

fn form_row(ui: &mut Ui, theme: &Theme, inner_w: f32, label: &str, value: &mut String, placeholder: &str) {
    let control_w = (inner_w - DETAIL_LABEL_WIDTH - FORM_COL_GAP).max(140.0);
    ui.horizontal(|ui| {
        let (label_rect, _) = ui.allocate_exact_size(vec2(DETAIL_LABEL_WIDTH, INPUT_HEIGHT), Sense::hover());
        paint_left_centered_text(ui, label_rect, label, SystemFontBundle::medium(12.0), theme.palette.text);
        ui.add_space(FORM_COL_GAP);

        let input = TextInput {
            width: control_w,
            height: INPUT_HEIGHT,
            font_size: 12.0,
            mono: true,
            enabled: true,
            invalid: false,
            placeholder,
        };
        input.show(ui, theme, value);
    });
}

#[allow(clippy::too_many_arguments)]
fn paint_profile_row(
    ui: &mut Ui,
    theme: &Theme,
    width: f32,
    name: &str,
    address: &str,
    conn_state: Option<ConnectionState>,
    ws_enabled: bool,
    selected: bool,
) -> bool {
    let palette = theme.palette;
    let (rect, response) = ui.allocate_exact_size(vec2(width, PROFILE_ROW_HEIGHT), Sense::click());

    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let hover_t = ease(ui, response.id.with("hover"), response.hovered() && !selected);
        let select_t = ease(ui, response.id.with("select"), selected);
        let bg = if select_t > 0.01 {
            Color32::TRANSPARENT.lerp_to_gamma(palette.accent_soft, select_t)
        } else {
            Color32::TRANSPARENT.lerp_to_gamma(palette.row_hover, hover_t)
        };
        if bg != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
        }

        let top_row_y = rect.top() + 15.0;
        let dot_center = pos2(rect.left() + 13.0, top_row_y);
        let dot_color = match conn_state {
            Some(ConnectionState::Connected) => palette.green,
            Some(ConnectionState::Connecting) => palette.accent,
            Some(ConnectionState::Reconnecting) => palette.danger,
            None => palette.switch_off,
        };
        ui.painter().circle_filled(dot_center, 3.5, dot_color);

        let mode_text = if ws_enabled { "WS" } else { "UDP" };
        let mode_galley = ui.painter().layout_no_wrap(mode_text.to_owned(), FontId::monospace(10.0), palette.secondary);
        let badge_w = (mode_galley.size().x + 10.0).ceil();
        let badge_h = 16.0;
        let badge_rect = Rect::from_center_size(pos2(rect.right() - 8.0 - badge_w * 0.5, top_row_y), vec2(badge_w, badge_h));
        let badge_bg = if selected { palette.card } else { palette.control };
        ui.painter().rect_filled(badge_rect, CornerRadius::same(4), badge_bg);
        ui.painter().galley(
            pos2(badge_rect.center().x - mode_galley.size().x * 0.5, centered_text_y(badge_rect, &mode_galley)),
            mode_galley,
            palette.secondary,
        );

        let name_rect = Rect::from_min_max(pos2(rect.left() + 23.0, rect.top() + 5.0), pos2(badge_rect.left() - 6.0, rect.top() + 25.0));
        let (_, elided) = paint_left_centered_elided(ui, name_rect, name, SystemFontBundle::semibold(12.5), palette.text);
        if elided {
            response.clone().on_hover_text(name);
        }

        let ip_rect = Rect::from_min_max(pos2(rect.left() + 23.0, rect.top() + 24.0), pos2(rect.right() - 8.0, rect.bottom() - 4.0));
        paint_left_centered_elided(ui, ip_rect, address, FontId::monospace(11.0), palette.secondary);
    }

    response.clicked()
}

fn paint_toolbar_icon_btn(ui: &mut Ui, theme: &Theme, glyph: Glyph, enabled: bool, tooltip: &str) -> bool {
    let palette = theme.palette;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(26.0, 24.0), sense);

    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let hover_t = ease(ui, response.id, enabled && response.hovered());
        if hover_t > 0.01 {
            ui.painter().rect_filled(rect, CornerRadius::same(5), Color32::TRANSPARENT.lerp_to_gamma(palette.hover, hover_t));
        }
        let icon_color = if enabled {
            palette.secondary.lerp_to_gamma(palette.text, hover_t)
        } else {
            scale_alpha(palette.secondary, 0.35)
        };
        let icon_rect = Rect::from_center_size(rect.center(), vec2(13.0, 13.0));
        glyph.paint(ui.painter(), icon_rect, icon_color);
    }

    let clicked = enabled && response.clicked();
    if enabled {
        response.on_hover_text(tooltip);
    }
    clicked
}

fn paint_cidr_chip(ui: &mut Ui, theme: &Theme, width: f32, cidr: &str) {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 24.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, CornerRadius::same(5), theme.palette.control);
        let text_rect = Rect::from_min_max(pos2(rect.left() + 8.0, rect.top()), pos2(rect.right() - 8.0, rect.bottom()));
        let (_, elided) = paint_left_centered_elided(ui, text_rect, cidr, FontId::monospace(11.5), theme.palette.text);
        if elided {
            resp.on_hover_text(cidr);
        }
    }
}

fn modal_card_frame(theme: &Theme) -> egui::Frame {
    let shadow = egui::epaint::Shadow {
        offset: [0, 16],
        blur: 36,
        spread: 0,
        color: Color32::from_rgba_unmultiplied_const(0, 0, 0, 0x38),
    };
    egui::Frame::new()
        .fill(theme.palette.card)
        .stroke(Stroke::new(1.0, theme.palette.border))
        .corner_radius(CornerRadius::same(12))
        .shadow(shadow)
        .inner_margin(Margin::same(16))
}

fn show_inline_error(ui: &mut Ui, theme: &Theme, width: f32, message: &str) {
    egui::Frame::new()
        .fill(theme.palette.danger_bg)
        .stroke(Stroke::new(1.0, theme.palette.danger_line))
        .corner_radius(CornerRadius::same(INPUT_RADIUS))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width((width - 20.0).max(120.0));
            ui.horizontal(|ui| {
                theme.paint_alert_icon(ui);
                ui.add_space(8.0);
                ui.add(egui::Label::new(egui::RichText::new(message).size(11.0).color(theme.palette.danger)).wrap());
            });
        });
}

fn measure_status_badge(ui: &Ui, label: &str) -> f32 {
    let galley = ui.painter().layout_no_wrap(label.to_owned(), SystemFontBundle::medium(10.5), Color32::TRANSPARENT);
    (galley.size().x + 14.0).ceil()
}

fn paint_status_badge(ui: &Ui, label: &str, left_center: egui::Pos2, fill: Color32, text_color: Color32) {
    let galley = ui.painter().layout_no_wrap(label.to_owned(), SystemFontBundle::medium(10.5), text_color);
    let badge_w = (galley.size().x + 14.0).ceil();
    let badge_h = 20.0;
    let badge_rect = Rect::from_center_size(pos2(left_center.x + badge_w * 0.5, left_center.y), vec2(badge_w, badge_h));
    ui.painter().rect_filled(badge_rect, CornerRadius::same(10), fill);
    let text_pos = pos2(badge_rect.center().x - galley.size().x * 0.5, centered_text_y(badge_rect, &galley));
    ui.painter().galley(text_pos, galley, text_color);
}
