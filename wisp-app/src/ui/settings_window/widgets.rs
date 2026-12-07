//! Custom interactive widgets (button, single-line text input, capsule toggle switch, segmented control)

use egui::epaint::Shadow;
use egui::{Color32, CornerRadius, Margin, Rect, Response, Sense, Stroke, StrokeKind, Ui, UiBuilder, pos2, vec2};

use super::fonts::SystemFontBundle;
use super::icon::Glyph;
use super::theme::{BUTTON_HEIGHT, BUTTON_RADIUS, INPUT_RADIUS, Palette, Theme, centered_text_y, ease, scale_alpha};

const SEGMENT_HEIGHT: f32 = 30.0;
const SEGMENT_PAD: f32 = 3.0;
const SEGMENT_ITEM_PAD_X: f32 = 12.0;

/// Button visual role value object
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonRole {
    /// Solid dark/light fill for primary actions
    Primary,
    /// Muted control fill without border for secondary actions
    Secondary,
    /// Solid destructive confirmation button
    DangerSolid,
    /// Transparent background with explicit text color
    Ghost(Color32),
}

/// Styled button widget value object
#[derive(Debug, Clone, Copy)]
pub struct Button<'a> {
    pub role: ButtonRole,
    pub glyph: Glyph,
    pub label: &'a str,

    pub pad_x: f32,
    pub height: f32,
    pub enabled: bool,
    pub loading: bool,
    pub min_width: f32,
}

/// Single-line text input widget value object
#[derive(Debug, Clone, Copy)]
pub struct TextInput<'a> {
    pub width: f32,
    pub height: f32,
    pub font_size: f32,

    pub mono: bool,
    pub enabled: bool,
    pub invalid: bool,
    pub placeholder: &'a str,
}

/// Capsule toggle switch widget value object
#[derive(Debug, Clone, Copy)]
pub struct ToggleSwitch<'a> {
    pub label: &'a str,
    pub enabled: bool,
}

/// Pill segmented control widget value object
#[derive(Debug, Clone, Copy)]
pub struct SegmentedControl<'a, T: Copy + PartialEq> {
    pub options: &'a [(T, &'a str)],
}

impl<'a> Button<'a> {
    /// Creates a primary action button
    pub const fn primary(label: &'a str, min_width: f32) -> Self {
        Self {
            label,
            min_width,
            role: ButtonRole::Primary,
            glyph: Glyph::None,
            pad_x: 12.0,
            height: BUTTON_HEIGHT,
            enabled: true,
            loading: false,
        }
    }

    /// Creates a secondary button
    pub const fn secondary(label: &'a str, min_width: f32) -> Self {
        Self {
            label,
            min_width,
            role: ButtonRole::Secondary,
            glyph: Glyph::None,
            pad_x: 12.0,
            height: BUTTON_HEIGHT,
            enabled: true,
            loading: false,
        }
    }

    /// Creates a solid destructive confirmation button
    pub const fn danger_solid(label: &'a str, min_width: f32) -> Self {
        Self {
            label,
            min_width,
            role: ButtonRole::DangerSolid,
            glyph: Glyph::None,
            pad_x: 12.0,
            height: BUTTON_HEIGHT,
            enabled: true,
            loading: false,
        }
    }

    /// Creates a ghost button with transparent resting background
    pub const fn ghost(label: &'a str, height: f32, color: Color32) -> Self {
        Self {
            label,
            height,
            role: ButtonRole::Ghost(color),
            glyph: Glyph::None,
            pad_x: 4.0,
            enabled: true,
            loading: false,
            min_width: 0.0,
        }
    }

    /// Attaches a leading linear icon glyph
    pub const fn with_glyph(mut self, glyph: Glyph) -> Self {
        self.glyph = glyph;
        self
    }

    /// Sets whether the button accepts clicks
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Renders an animated spinner and blocks duplicate clicks while `loading` is true
    pub const fn with_loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }

    /// Overrides the button height
    pub const fn with_height(mut self, height: f32) -> Self {
        self.height = height;
        self
    }

    /// Overrides horizontal padding
    pub const fn with_pad_x(mut self, pad_x: f32) -> Self {
        self.pad_x = pad_x;
        self
    }

    /// Measures button width including glyph/spinner, gap, and horizontal padding
    pub fn measure(&self, ui: &Ui) -> f32 {
        let galley = ui.painter().layout_no_wrap(self.label.to_owned(), SystemFontBundle::semibold(12.0), Color32::WHITE);
        let leading = if self.loading { 16.0 } else { self.glyph.advance() };
        (galley.size().x + leading + self.pad_x * 2.0).ceil().max(self.min_width)
    }

    /// Renders the button with hover/press transitions and click handling
    pub fn show(&self, ui: &mut Ui, theme: &Theme) -> Response {
        let interactive = self.enabled && !self.loading;
        let width = self.measure(ui);
        let sense = if interactive { Sense::click() } else { Sense::hover() };
        let (rect, response) = ui.allocate_exact_size(vec2(width, self.height), sense);

        if self.loading {
            ui.ctx().request_repaint();
        }
        if ui.is_rect_visible(rect) {
            self.paint(ui, theme.palette, rect, &response);
        }
        if interactive && response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        response
    }

    fn paint(&self, ui: &Ui, palette: Palette, rect: Rect, response: &Response) {
        let interactive = self.enabled && !self.loading;
        let hovered = interactive && response.hovered();
        let hover_t = ease(ui, response.id, hovered);
        let pressed_t = ease(ui, response.id.with("press"), interactive && response.is_pointer_button_down_on());
        let scale = egui::lerp(1.0..=0.96, pressed_t);
        let draw_rect = Rect::from_center_size(rect.center(), rect.size() * scale);

        let (bg, stroke, fg) = if !self.enabled && !self.loading {
            self.disabled_colors(palette)
        } else {
            let (fill, hover_fill, border, text) = self.colors(palette);
            let hover_text = match self.role {
                ButtonRole::Ghost(_) => palette.text,
                ButtonRole::Primary | ButtonRole::Secondary | ButtonRole::DangerSolid => text,
            };
            let mut bg = fill.lerp_to_gamma(hover_fill, hover_t);
            if pressed_t > 0.01 {
                bg = bg.lerp_to_gamma(palette.border, pressed_t * 0.25);
            }
            (bg, border, text.lerp_to_gamma(hover_text, hover_t))
        };

        if self.role == ButtonRole::Primary && interactive {
            let shadow = Shadow {
                offset: [0, 1],
                blur: 2,
                spread: 0,
                color: Color32::from_rgba_unmultiplied_const(0, 0, 0, 0x14),
            };
            ui.painter().add(shadow.as_shape(draw_rect, CornerRadius::same(BUTTON_RADIUS)));
        }

        ui.painter().rect(draw_rect, CornerRadius::same(BUTTON_RADIUS), bg, Stroke::new(1.0, stroke), StrokeKind::Inside);

        if response.has_focus() && interactive {
            let focus = draw_rect.expand(3.0);
            ui.painter().rect_stroke(focus, CornerRadius::same(BUTTON_RADIUS + 3), Stroke::new(2.0, palette.accent), StrokeKind::Outside);
        }

        let galley = ui.painter().layout_no_wrap(self.label.to_owned(), SystemFontBundle::semibold(12.0), fg);
        let leading = if self.loading { 16.0 } else { self.glyph.advance() };
        let content_w = galley.size().x + leading;
        let start_x = draw_rect.center().x - content_w * 0.5;
        if self.loading {
            paint_spinner(ui, pos2(start_x + 5.5, draw_rect.center().y), 5.0, fg);
        } else if self.glyph.extent() > 0.0 {
            let extent = self.glyph.extent();
            let icon_rect = Rect::from_center_size(pos2(start_x + extent * 0.5, draw_rect.center().y), vec2(extent, extent));
            self.glyph.paint(ui.painter(), icon_rect, fg);
        }
        let text_x = start_x + leading;
        let text_y = centered_text_y(draw_rect, &galley);
        ui.painter().galley(pos2(text_x, text_y), galley, fg);
    }

    const fn colors(&self, palette: Palette) -> (Color32, Color32, Color32, Color32) {
        match self.role {
            ButtonRole::Primary => (palette.action, palette.action_hover, palette.action, palette.on_action),
            ButtonRole::Secondary => (palette.control, palette.hover, palette.softline, palette.text),
            ButtonRole::DangerSolid => (palette.danger_solid, palette.danger, palette.danger_solid, Color32::WHITE),
            ButtonRole::Ghost(color) => (Color32::TRANSPARENT, palette.hover, Color32::TRANSPARENT, color),
        }
    }

    fn disabled_colors(&self, palette: Palette) -> (Color32, Color32, Color32) {
        match self.role {
            ButtonRole::Primary | ButtonRole::Secondary | ButtonRole::DangerSolid => (palette.control, palette.softline, scale_alpha(palette.secondary, 0.55)),
            ButtonRole::Ghost(color) => (Color32::TRANSPARENT, Color32::TRANSPARENT, scale_alpha(color, 0.45)),
        }
    }
}

impl TextInput<'_> {
    /// Renders a single-line input with vertically centered text and animated chrome
    pub fn show(&self, ui: &mut Ui, theme: &Theme, value: &mut String) -> Response {
        let palette = theme.palette;
        let sense = if self.enabled { Sense::click() } else { Sense::hover() };
        let (outer_rect, box_resp) = ui.allocate_exact_size(vec2(self.width, self.height), sense);

        let font_id = if self.mono {
            SystemFontBundle::mono_medium(self.font_size)
        } else {
            SystemFontBundle::medium(self.font_size)
        };
        let pad_x = 10.0;
        let inner_rect = Rect::from_min_max(
            pos2(outer_rect.left() + pad_x, outer_rect.top() + 1.0),
            pos2((outer_rect.right() - pad_x).max(outer_rect.left() + pad_x + 8.0), outer_rect.bottom() - 1.0),
        );

        let edit_id = box_resp.id.with("edit");
        let has_focus = self.enabled && ui.ctx().memory(|m| m.has_focus(edit_id));
        let hovered = self.enabled && (box_resp.hovered() || ui.rect_contains_pointer(outer_rect));

        if ui.is_rect_visible(outer_rect) {
            self.paint_chrome(ui, palette, outer_rect, edit_id, hovered, has_focus);
        }

        let mut child = ui.new_child(UiBuilder::new().max_rect(inner_rect));
        child.shrink_clip_rect(inner_rect);
        let text_color = if self.enabled { palette.text } else { scale_alpha(palette.text, 0.45) };
        let edit = egui::TextEdit::singleline(value)
            .id(edit_id)
            .interactive(self.enabled)
            .frame(egui::Frame::NONE)
            .margin(Margin::ZERO)
            .font(font_id.clone())
            .align(egui::Align2::LEFT_CENTER)
            .min_size(vec2(0.0, inner_rect.height()))
            .text_color(text_color)
            .hint_text(egui::RichText::new(self.placeholder).font(font_id).color(scale_alpha(palette.faint, if self.enabled { 1.0 } else { 0.45 })))
            .desired_width(inner_rect.width());
        let response = child.add(edit);

        if self.enabled && box_resp.clicked() {
            response.request_focus();
        }
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
        }

        response
    }

    fn paint_chrome(&self, ui: &Ui, palette: Palette, rect: Rect, id: egui::Id, hovered: bool, has_focus: bool) {
        let hover_t = ease(ui, id.with("hover"), hovered && !has_focus && !self.invalid);
        let focus_t = ease(ui, id.with("focus"), has_focus && !self.invalid);
        let alpha = if self.enabled { 1.0 } else { 0.55 };
        let radius = CornerRadius::same(INPUT_RADIUS);
        let fill = if self.invalid {
            palette.control
        } else {
            let hovered_fill = palette.control.lerp_to_gamma(palette.hover, hover_t);
            hovered_fill.lerp_to_gamma(palette.card, focus_t)
        };
        let border = if self.invalid {
            palette.danger
        } else {
            Color32::TRANSPARENT.lerp_to_gamma(palette.focus_border, focus_t)
        };
        ui.painter().rect(rect, radius, scale_alpha(fill, alpha), Stroke::new(1.0, border), StrokeKind::Inside);
        if self.invalid {
            ui.painter().rect_stroke(rect, radius, Stroke::new(2.0, palette.danger_bg), StrokeKind::Outside);
        } else if focus_t > 0.01 {
            let ring = scale_alpha(palette.accent_soft, focus_t);
            ui.painter().rect_stroke(rect, radius, Stroke::new(2.0, ring), StrokeKind::Outside);
        }
    }
}

impl<'a> ToggleSwitch<'a> {
    /// Creates a capsule toggle switch with optional right-side label (pass `""` for switch only)
    pub const fn new(label: &'a str) -> Self {
        Self { label, enabled: true }
    }

    /// Renders a 30x18 animated capsule switch and optional label
    pub fn show(&self, ui: &mut Ui, theme: &Theme, checked: &mut bool) -> Response {
        let palette = theme.palette;
        let alpha = if self.enabled { 1.0 } else { 0.45 };
        let row_height = 24.0;
        let text_color = scale_alpha(palette.text, alpha);
        let galley = if self.label.is_empty() {
            None
        } else {
            Some(ui.painter().layout_no_wrap(self.label.to_owned(), SystemFontBundle::medium(12.0), text_color))
        };
        let total_w = match &galley {
            Some(g) => 30.0 + 8.0 + g.size().x,
            None => 30.0,
        };
        let sense = if self.enabled { Sense::click() } else { Sense::hover() };
        let (rect, mut response) = ui.allocate_exact_size(vec2(total_w, row_height), sense);

        if self.enabled && response.clicked() {
            *checked = !*checked;
            response.mark_changed();
        }
        if self.enabled && response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        if ui.is_rect_visible(rect) {
            let track_size = vec2(30.0, 18.0);
            let track_rect = Rect::from_center_size(pos2(rect.left() + track_size.x * 0.5, rect.center().y), track_size);
            let how_on = ease(ui, response.id, *checked);
            let track_fill = scale_alpha(palette.switch_off.lerp_to_gamma(palette.accent, how_on), alpha);
            ui.painter().rect_filled(track_rect, CornerRadius::same(9), track_fill);

            if self.enabled && response.has_focus() {
                let focus = track_rect.expand(2.0);
                ui.painter().rect_stroke(focus, CornerRadius::same(11), Stroke::new(2.0, palette.accent), StrokeKind::Outside);
            }

            let knob_center = pos2(track_rect.left() + 9.0 + egui::lerp(0.0..=12.0, how_on), track_rect.center().y);
            let knob_rect = Rect::from_center_size(knob_center, vec2(12.0, 12.0));
            let shadow = Shadow {
                offset: [0, 0],
                blur: 2,
                spread: 0,
                color: Color32::from_rgba_unmultiplied_const(0, 0, 0, 0x20),
            };
            ui.painter().add(shadow.as_shape(knob_rect, CornerRadius::same(6)));
            ui.painter().circle_filled(knob_center, 6.0, scale_alpha(palette.knob, alpha));

            if let Some(galley) = galley {
                let text_y = centered_text_y(rect, &galley);
                ui.painter().galley(pos2(track_rect.right() + 8.0, text_y), galley, text_color);
            }
        }

        response
    }
}

impl<'a, T: Copy + PartialEq> SegmentedControl<'a, T> {
    /// Creates a segmented control from `(value, label)` pairs
    pub const fn new(options: &'a [(T, &'a str)]) -> Self {
        Self { options }
    }

    /// Renders the segmented control and returns `true` if `value` changed
    pub fn show(&self, ui: &mut Ui, theme: &Theme, value: &mut T) -> bool {
        let palette = theme.palette;
        let widths: Vec<f32> = self
            .options
            .iter()
            .map(|(_, label)| {
                let g = ui.painter().layout_no_wrap((*label).to_owned(), SystemFontBundle::medium(12.0), palette.text);
                (g.size().x + SEGMENT_ITEM_PAD_X * 2.0).ceil()
            })
            .collect();
        let total_w: f32 = widths.iter().sum::<f32>() + SEGMENT_PAD * 2.0;
        let (track_rect, _) = ui.allocate_exact_size(vec2(total_w, SEGMENT_HEIGHT), Sense::hover());

        ui.painter().rect_filled(track_rect, CornerRadius::same(8), palette.control);

        let mut changed = false;
        let mut cursor_x = track_rect.left() + SEGMENT_PAD;
        let item_h = SEGMENT_HEIGHT - SEGMENT_PAD * 2.0;

        for (index, ((option_val, label), item_w)) in self.options.iter().zip(widths.iter()).enumerate() {
            let item_rect = Rect::from_min_size(pos2(cursor_x, track_rect.top() + SEGMENT_PAD), vec2(*item_w, item_h));
            let id = ui.scope_id().with("segment").with(index);
            let resp = ui.interact(item_rect, id, Sense::click());
            let selected = *value == *option_val;

            if resp.clicked() && !selected {
                *value = *option_val;
                changed = true;
            }
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }

            if ui.is_rect_visible(item_rect) {
                let hover_t = ease(ui, id.with("hover"), resp.hovered() && !selected);
                if selected {
                    let shadow = Shadow {
                        offset: [0, 1],
                        blur: 3,
                        spread: 0,
                        color: Color32::from_rgba_unmultiplied_const(0, 0, 0, 0x14),
                    };
                    ui.painter().add(shadow.as_shape(item_rect, CornerRadius::same(6)));
                    ui.painter().rect_filled(item_rect, CornerRadius::same(6), palette.card);
                } else if hover_t > 0.01 {
                    let hover_bg = scale_alpha(palette.hover, hover_t);
                    ui.painter().rect_filled(item_rect, CornerRadius::same(6), hover_bg);
                }

                let text_color = if selected {
                    palette.text
                } else {
                    palette.secondary.lerp_to_gamma(palette.text, hover_t)
                };
                let font = if selected {
                    SystemFontBundle::semibold(12.0)
                } else {
                    SystemFontBundle::medium(12.0)
                };
                let galley = ui.painter().layout_no_wrap((*label).to_owned(), font, text_color);
                let pos = pos2(item_rect.center().x - galley.size().x * 0.5, centered_text_y(item_rect, &galley));
                ui.painter().galley(pos, galley, text_color);
            }

            cursor_x += *item_w;
        }

        changed
    }
}

fn paint_spinner(ui: &Ui, center: egui::Pos2, radius: f32, color: Color32) {
    let time = ui.input(|i| i.time) as f32;
    let start_angle = time * 5.0;
    let sweep = std::f32::consts::TAU * 0.72;
    let segments = 14;
    let mut points = Vec::with_capacity(segments + 1);
    for idx in 0..=segments {
        let angle = start_angle + sweep * (idx as f32 / segments as f32);
        points.push(pos2(center.x + radius * angle.cos(), center.y + radius * angle.sin()));
    }
    ui.painter().add(egui::Shape::line(points, Stroke::new(1.5, color)));
}
