// Hand painted bits: severity colors, the backlog chart, stacked bars.

use crate::theme::{Scheme, mix};
use crate::triage::{Counts, Severity, WeekPoint};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Stroke, pos2, vec2};

pub fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(0xC6, 0x28, 0x28),
        Severity::High => Color32::from_rgb(0xEF, 0x6C, 0x00),
        Severity::Medium => Color32::from_rgb(0xF2, 0xA9, 0x00),
        Severity::Low => Color32::from_rgb(0x1E, 0x88, 0xE5),
        Severity::Info => Color32::from_rgb(0x78, 0x90, 0x9C),
    }
}

/// text color that reads on top of sev_color
pub fn sev_on(s: Severity) -> Color32 {
    match s {
        Severity::Medium => Color32::from_rgb(0x2A, 0x1E, 0x00),
        _ => Color32::WHITE,
    }
}

/// small filled pill like "HIGH"
pub fn sev_pill(ui: &mut egui::Ui, s: Severity, w: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 20.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(6), sev_color(s));
    p.text(rect.center(), Align2::CENTER_CENTER, s.as_str().to_uppercase(), FontId::proportional(10.5), sev_on(s));
    resp
}

/// one bar split by severity, widths proportional to the counts
pub fn stacked(ui: &mut egui::Ui, sc: &Scheme, c: &Counts, w: f32, h: f32, max: i64) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same((h / 2.0) as u8), mix(sc.surface_container_highest, sc.on_surface, 0.04));
    let total = c.backlog().max(1);
    let scale = w / max.max(total) as f32;
    let mut x = rect.left();
    for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
        let n = c.get(s);
        if n == 0 {
            continue;
        }
        let seg = Rect::from_min_size(pos2(x, rect.top()), vec2(n as f32 * scale, h));
        p.rect_filled(seg, CornerRadius::ZERO, sev_color(s));
        x += seg.width();
    }
    // round the ends by painting the corners in the background color
    p.rect_stroke(rect, CornerRadius::same((h / 2.0) as u8), Stroke::new(1.0f32, mix(sc.surface_container_highest, sc.on_surface, 0.04)), egui::StrokeKind::Inside);
    resp
}

/// opened (up) and fixed (down) bars per week, with the backlog as a line on top
pub fn backlog(ui: &mut egui::Ui, sc: &Scheme, series: &[WeekPoint], size: egui::Vec2) {
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter_at(rect);
    if series.is_empty() {
        p.text(rect.center(), Align2::CENTER_CENTER, "No trend data yet", FontId::proportional(13.0), sc.on_surface_variant);
        return;
    }
    let left = 34.0;
    let plot = Rect::from_min_max(rect.min + vec2(left, 8.0), rect.max - vec2(8.0, 22.0));
    let mid = plot.top() + plot.height() * 0.62;
    let max_bar = series.iter().map(|w| w.opened.max(w.fixed)).max().unwrap_or(1).max(1) as f32;
    let up = (mid - plot.top()) * 0.9;
    let down = (plot.bottom() - mid) * 0.9;
    let n = series.len() as f32;
    let slot = plot.width() / n;
    let bw = (slot * 0.28).min(16.0);
    let opened_c = sev_color(Severity::High);
    let fixed_c = Color32::from_rgb(0x2E, 0x9E, 0x4F);
    p.line_segment([pos2(plot.left(), mid), pos2(plot.right(), mid)], Stroke::new(1.0f32, sc.outline_variant));
    let max_b = series.iter().map(|w| w.backlog).max().unwrap_or(1).max(1) as f32;
    let min_b = series.iter().map(|w| w.backlog).min().unwrap_or(0) as f32;
    let lo = (min_b * 0.7).floor();
    let by = |b: i64| -> f32 { mid - 6.0 - (b as f32 - lo) / (max_b - lo).max(1.0) * (mid - plot.top() - 10.0) };
    let mut pts: Vec<Pos2> = vec![];
    let hover = resp.hover_pos();
    let mut tip = None;
    for (i, w) in series.iter().enumerate() {
        let cx = plot.left() + slot * (i as f32 + 0.5);
        let oh = w.opened as f32 / max_bar * up;
        let fh = w.fixed as f32 / max_bar * down;
        p.rect_filled(Rect::from_min_max(pos2(cx - bw - 1.0, mid - oh), pos2(cx - 1.0, mid)), CornerRadius { nw: 4, ne: 4, sw: 0, se: 0 }, opened_c);
        p.rect_filled(Rect::from_min_max(pos2(cx + 1.0, mid), pos2(cx + bw + 1.0, mid + fh)), CornerRadius { nw: 0, ne: 0, sw: 4, se: 4 }, fixed_c);
        pts.push(pos2(cx, by(w.backlog)));
        let label = w.week.get(5..).unwrap_or(&w.week).replace('-', "/");
        p.text(pos2(cx, plot.bottom() + 12.0), Align2::CENTER_CENTER, label, FontId::proportional(10.5), sc.on_surface_variant);
        if let Some(h) = hover
            && (h.x - cx).abs() < slot / 2.0
        {
            p.rect_filled(Rect::from_center_size(pos2(cx, plot.center().y), vec2(slot, plot.height())), CornerRadius::same(6), mix(Color32::TRANSPARENT, sc.on_surface, 0.05));
            tip = Some(format!("week of {}\n+{} opened, -{} fixed\n{} open at the end", w.week, w.opened, w.fixed, w.backlog));
        }
    }
    p.add(egui::Shape::line(pts.clone(), Stroke::new(2.5f32, sc.primary)));
    for (i, pt) in pts.iter().enumerate() {
        p.circle_filled(*pt, 4.0, sc.surface);
        p.circle_stroke(*pt, 4.0, Stroke::new(2.0f32, sc.primary));
        if i == pts.len() - 1 {
            p.text(*pt + vec2(-8.0, -12.0), Align2::RIGHT_BOTTOM, series[i].backlog.to_string(), FontId::proportional(13.0), sc.primary);
        }
    }
    p.text(pos2(rect.left() + 2.0, mid - up), Align2::LEFT_TOP, format!("+{}", max_bar as i64), FontId::proportional(10.5), opened_c);
    p.text(pos2(rect.left() + 2.0, mid + down), Align2::LEFT_BOTTOM, format!("-{}", max_bar as i64), FontId::proportional(10.5), fixed_c);
    if let Some(t) = tip {
        resp.on_hover_text(t);
    }
}

/// how Claude judged a rule group: real / false positive / accepted / unsure / not reviewed
pub fn ai_bar(ui: &mut egui::Ui, sc: &Scheme, parts: [i64; 4], total: i64, w: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 8.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(4), sc.surface_container_highest);
    let cols = [sev_color(Severity::Critical), Color32::from_rgb(0x2E, 0x9E, 0x4F), sc.outline, sev_color(Severity::Medium)];
    let mut x = rect.left();
    for (n, c) in parts.iter().zip(cols) {
        if *n == 0 {
            continue;
        }
        let ww = *n as f32 / total.max(1) as f32 * w;
        p.rect_filled(Rect::from_min_size(pos2(x, rect.top()), vec2(ww, 8.0)), CornerRadius::ZERO, c);
        x += ww;
    }
    resp
}
