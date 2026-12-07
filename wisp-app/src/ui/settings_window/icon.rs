//! Linear vector glyphs rendered on a 24x24 viewBox with rounded strokes

use egui::epaint::PathStroke;
use egui::{Color32, Painter, Pos2, Rect, Shape, pos2};

/// Value object representing a linear vector icon
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    /// No icon
    None,
    /// Warning triangle
    Alert,
    /// Isometric cube for empty states
    Box,
    /// Folder outline
    Folder,
    /// Minus sign for remove/delete actions
    Minus,
    /// Plus sign for import/add actions
    Plus,
}

impl Glyph {
    /// Square icon side length; `0.0` for `None`
    pub const fn extent(self) -> f32 {
        match self {
            Self::None => 0.0,
            Self::Alert | Self::Folder => 14.0,
            Self::Box => 17.0,
            Self::Minus | Self::Plus => 13.0,
        }
    }

    /// Icon width plus 6px spacing before label; `0.0` for `None`
    pub fn advance(self) -> f32 {
        let extent = self.extent();
        if extent == 0.0 { 0.0 } else { extent + 6.0 }
    }

    /// Paints this glyph inside `rect` with `color`
    pub fn paint(self, painter: &Painter, rect: Rect, color: Color32) {
        match self {
            Self::None => {}
            Self::Alert => paint_alert(painter, rect, color),
            Self::Box => paint_box(painter, rect, color),
            Self::Folder => paint_folder(painter, rect, color),
            Self::Minus => paint_minus(painter, rect, color),
            Self::Plus => paint_plus(painter, rect, color),
        }
    }
}

fn paint_alert(painter: &Painter, rect: Rect, color: Color32) {
    let stroke = view_stroke(rect, 1.8, color);
    stroke_closed(painter, rect, &[(12.0, 4.2), (20.6, 19.2), (3.4, 19.2)], &stroke);
    stroke_open(painter, rect, &[(12.0, 9.0), (12.0, 13.0)], &stroke);
    let dot = map_point(rect, 12.0, 16.6);
    painter.circle_filled(dot, rect.width() * (1.15 / 24.0), color);
}

fn paint_box(painter: &Painter, rect: Rect, color: Color32) {
    let stroke = view_stroke(rect, 1.7, color);
    stroke_closed(painter, rect, &[(12.0, 3.0), (20.0, 7.5), (20.0, 16.5), (12.0, 21.0), (4.0, 16.5), (4.0, 7.5)], &stroke);
    stroke_open(painter, rect, &[(4.0, 7.5), (12.0, 12.0), (20.0, 7.5)], &stroke);
    stroke_open(painter, rect, &[(12.0, 12.0), (12.0, 21.0)], &stroke);
}

fn paint_folder(painter: &Painter, rect: Rect, color: Color32) {
    let stroke = view_stroke(rect, 1.8, color);
    stroke_closed(
        painter,
        rect,
        &[
            (5.2, 5.0),
            (9.0, 5.0),
            (11.0, 7.0),
            (19.0, 7.0),
            (21.0, 9.0),
            (21.0, 17.0),
            (19.0, 19.0),
            (5.0, 19.0),
            (3.0, 17.0),
            (3.0, 9.0),
            (5.2, 7.0),
        ],
        &stroke,
    );
}

fn paint_minus(painter: &Painter, rect: Rect, color: Color32) {
    let stroke = view_stroke(rect, 2.0, color);
    stroke_open(painter, rect, &[(5.0, 12.0), (19.0, 12.0)], &stroke);
}

fn paint_plus(painter: &Painter, rect: Rect, color: Color32) {
    let stroke = view_stroke(rect, 2.0, color);
    stroke_open(painter, rect, &[(12.0, 5.0), (12.0, 19.0)], &stroke);
    stroke_open(painter, rect, &[(5.0, 12.0), (19.0, 12.0)], &stroke);
}

fn view_stroke(rect: Rect, view_width: f32, color: Color32) -> PathStroke {
    PathStroke::new(view_width * rect.width() / 24.0, color)
}

fn stroke_open(painter: &Painter, rect: Rect, points: &[(f32, f32)], stroke: &PathStroke) {
    painter.add(Shape::Path(egui::epaint::PathShape::line(map_points(rect, points), stroke.clone())));
}

fn stroke_closed(painter: &Painter, rect: Rect, points: &[(f32, f32)], stroke: &PathStroke) {
    painter.add(Shape::Path(egui::epaint::PathShape::closed_line(map_points(rect, points), stroke.clone())));
}

fn map_points(rect: Rect, points: &[(f32, f32)]) -> Vec<Pos2> {
    points.iter().copied().map(|(x, y)| map_point(rect, x, y)).collect()
}

fn map_point(rect: Rect, x: f32, y: f32) -> Pos2 {
    pos2(rect.left() + x / 24.0 * rect.width(), rect.top() + y / 24.0 * rect.height())
}
