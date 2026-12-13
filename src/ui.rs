use crate::api::{CONNECT_URL, Export, Finding, Group, Repo};
use crate::app::{App, Dialog, Page, PkgTab, Target};
use crate::chart::{self, sev_color, sev_pill};
use crate::config;
use crate::theme::{self, Role, Scheme, chip, dialog, field_label, segmented};
use crate::triage::{self, Counts, Query, Severity, Verdict};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Margin, Rect, RichText, Sense, Stroke, pos2, vec2};
use std::sync::Arc;

const ROW_H: f32 = 40.0;
const DETAIL_W: f32 = 410.0;
const REPO_W: f32 = 380.0;

fn pane(sc: &Scheme) -> egui::Frame {
    egui::Frame::new().fill(sc.surface_container_low).inner_margin(Margin { left: 0, right: 12, top: 0, bottom: 12 })
}

fn right_row(ui: &mut egui::Ui, h: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), h), egui::Layout::right_to_left(egui::Align::Center), add);
}

/// fixed size, left aligned cell
fn fixed<R>(ui: &mut egui::Ui, w: f32, h: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(egui::vec2(w, h), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_min_size(egui::vec2(w, h));
        add(ui)
    })
    .inner
}

/// a column of fixed width that stacks its content
fn column<R>(ui: &mut egui::Ui, w: f32, h: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(egui::vec2(w, h), egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_width(w);
        ui.set_max_width(w);
        ui.set_min_height(h);
        add(ui)
    })
    .inner
}

/// a fixed box at the cursor; its content is clipped and can't push the layout wider
fn boxed<R>(ui: &mut egui::Ui, w: f32, h: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let rect = Rect::from_min_size(ui.cursor().min, vec2(w, h));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::top_down(egui::Align::Min)));
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    let r = add(&mut child);
    ui.allocate_rect(rect, Sense::hover());
    r
}

/// one line of text cut with an ellipsis at `w`
fn elided(ui: &egui::Ui, text: &str, font: FontId, color: Color32, w: f32) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping { max_width: w.max(10.0), max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    ui.fonts(|f| f.layout_job(job))
}

fn put_text(ui: &egui::Ui, pos: egui::Pos2, text: &str, font: FontId, color: Color32, w: f32) {
    let g = elided(ui, text, font, color, w);
    let y = pos.y - g.size().y / 2.0;
    ui.painter().galley(pos2(pos.x, y), g, color);
}

fn mono(t: impl Into<String>) -> RichText {
    RichText::new(t).monospace()
}

fn card(sc: &Scheme) -> egui::Frame {
    egui::Frame::new().fill(sc.surface_container).corner_radius(CornerRadius::same(18)).inner_margin(Margin::same(16))
}

fn title(ui: &mut egui::Ui, sc: &Scheme, t: &str) {
    ui.label(RichText::new(t).size(15.5).strong().color(sc.on_surface));
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let sc = theme::scheme(ctx);
    drawer(app, ctx, &sc);
    egui::CentralPanel::default().frame(pane(&sc)).show(ctx, |ui| {
        egui::Frame::new().fill(sc.surface).corner_radius(CornerRadius::same(24)).inner_margin(Margin::same(20)).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            // the first frame can be tiny before the window gets its size
            if ui.available_width() < 600.0 || ui.available_height() < 300.0 {
                ui.label(RichText::new("Make the window a bit bigger.").color(sc.on_surface_variant));
                return;
            }
            if app.client.is_none() || (app.repos.is_empty() && app.busy > 0) {
                empty(app, ui, &sc);
                return;
            }
            match app.page {
                Page::Overview => overview(app, ui, &sc),
                Page::Repos => repos(app, ui, &sc),
                Page::Findings => findings(app, ui, &sc),
                Page::Packages => packages(app, ui, &sc),
                Page::Rules => rules(app, ui, &sc),
            }
        });
    });
}

fn empty(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    ui.add_space(70.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new("🛡").size(46.0).color(sc.primary));
        if app.client.is_none() {
            ui.label(RichText::new("Connect a 1Claw key to triage what 1Claw Scan found in your repositories.").size(16.0).color(sc.on_surface_variant));
            ui.add_space(8.0);
            if ui.add(sc.filled("🔑  Connect 1Claw")).clicked() {
                app.account.open = true;
            }
        } else {
            ui.label(RichText::new("Loading repositories and findings...").size(16.0).color(sc.on_surface_variant));
        }
    });
}

// ---------- left drawer ----------

fn drawer(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    egui::SidePanel::left("nav")
        .resizable(false)
        .show_separator_line(false)
        .exact_width(228.0)
        .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(12, 12)))
        .show(ctx, |ui| {
            let open = Counts::of_repos(&app.repos);
            let items = [
                (Page::Overview, "📈   Overview", None),
                (Page::Repos, "📜   Repositories", Some(app.repos.len() as i64)),
                (Page::Findings, "🐛   Findings", Some(open.backlog())),
                (Page::Packages, "📦   Packages", Some(app.packages.len() as i64)),
                (Page::Rules, "⛔   Dismissal rules", Some(app.rules.len() as i64)),
            ];
            for (p, label, badge) in items {
                let r = theme::nav_item(ui, sc, label, app.page == p, 44.0);
                if let Some(n) = badge.filter(|n| *n > 0) {
                    let fg = if app.page == p { sc.on_secondary_container } else { sc.on_surface_variant };
                    ui.painter().text(r.rect.right_center() - vec2(16.0, 0.0), Align2::RIGHT_CENTER, n.to_string(), FontId::proportional(12.5), fg);
                }
                if r.clicked() {
                    app.page = p;
                }
            }
            ui.add_space(16.0);
            let running: Vec<(String, String)> = app
                .runs
                .iter()
                .filter(|r| !r.status.is_empty() && !triage::run_finished(&r.status))
                .map(|r| (if r.repo_full_name.is_empty() { app.repo_name(&r.repo_id) } else { r.repo_full_name.clone() }, r.status.clone()))
                .collect();
            if !running.is_empty() {
                ui.label(RichText::new(format!("SCANNING · {}", running.len())).small().strong().color(sc.on_surface_variant));
                for (name, st) in running {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(14.0).color(sc.primary));
                        ui.label(RichText::new(name).color(sc.on_surface));
                        ui.label(RichText::new(st).small().color(sc.on_surface_variant));
                    });
                }
                ui.add_space(12.0);
            }
            ui.label(RichText::new(format!("GITHUB ORGS · {}", app.installations.len())).small().strong().color(sc.on_surface_variant));
            ui.add_space(2.0);
            let mut sync = None;
            for i in &app.installations {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(RichText::new(if i.app == "private" { "🔒" } else { "🔗" }).color(sc.on_surface_variant));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(&i.account_login).color(sc.on_surface));
                        let kind = if i.app == "private" { "private (TEE)" } else { "standard" };
                        ui.label(RichText::new(format!("{} repos · {kind}", i.repo_count)).small().color(sc.on_surface_variant));
                    });
                    right_row(ui, 32.0, |ui| {
                        if ui.add(sc.text_button("⟳", sc.primary)).on_hover_text("Refresh the repository list from GitHub").clicked() {
                            sync = Some((i.id.clone(), i.account_login.clone()));
                        }
                    });
                });
            }
            if let Some((id, name)) = sync {
                app.bg(move |c, tx| {
                    let _ = tx.send(match c.sync_installation(&id) {
                        Ok(n) => crate::app::Msg::Info(format!("{name}: {n} repositories after sync")),
                        Err(e) => crate::app::Msg::Error(format!("sync failed: {e}")),
                    });
                    if let Ok(r) = c.repos() {
                        let _ = tx.send(crate::app::Msg::Repos(r));
                    }
                    if let Ok(i) = c.installations() {
                        let _ = tx.send(crate::app::Msg::Installations(i));
                    }
                });
            }
            ui.add_space(4.0);
            if ui.add(sc.text_button("+ Connect an org on 1claw.co", sc.primary)).on_hover_text("Installing the GitHub App happens in the browser").clicked() {
                ui.ctx().open_url(egui::OpenUrl::new_tab(CONNECT_URL));
            }
        });
}

// ---------- overview ----------

fn overview(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let open = Counts::of_repos(&app.repos);
    let now = chrono::Utc::now();
    let last = app.repos.iter().map(|r| r.last_scanned_at.as_str()).filter(|s| !s.is_empty()).max().map(|s| triage::ago(s, now)).unwrap_or_else(|| "never".into());
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("Overview").size(24.0).strong().color(sc.on_surface));
            ui.label(RichText::new(format!("{} repositories · {} open findings · last scan {last}", app.repos.len(), open.backlog())).color(sc.on_surface_variant));
        });
        right_row(ui, 50.0, |ui| {
            if ui.add(sc.filled("🐛  Start triage")).on_hover_text("Open findings nobody has judged yet").clicked() {
                app.show_findings(|_| {});
            }
        });
    });
    ui.add_space(10.0);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        // severity tiles
        let gap = 12.0;
        let tw = (ui.available_width() - gap * 3.0) / 4.0;
        let mut go = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
                let (rect, resp) = ui.allocate_exact_size(vec2(tw, 86.0), Sense::click());
                let p = ui.painter();
                let bg = if resp.hovered() { theme::mix(sc.surface_container, sc.on_surface, 0.05) } else { sc.surface_container };
                p.rect_filled(rect, CornerRadius::same(18), bg);
                p.rect_filled(Rect::from_min_size(rect.min + vec2(0.0, 18.0), vec2(5.0, 56.0)), CornerRadius::same(3), sev_color(s));
                p.text(rect.min + vec2(22.0, 16.0), Align2::LEFT_TOP, s.label().to_uppercase(), FontId::proportional(12.0), sc.on_surface_variant);
                p.text(rect.min + vec2(20.0, 34.0), Align2::LEFT_TOP, open.get(s).to_string(), FontId::proportional(34.0), sev_color(s));
                let repos = app.repos.iter().filter(|r| Counts::of_repo(r).get(s) > 0).count();
                p.text(rect.right_bottom() - vec2(16.0, 16.0), Align2::RIGHT_BOTTOM, format!("in {repos} repos"), FontId::proportional(12.0), sc.on_surface_variant);
                if resp.on_hover_text(format!("Show open {} findings", s.as_str())).clicked() {
                    go = Some(s);
                }
            }
        });
        if let Some(s) = go {
            app.show_findings(|q| {
                q.severity = s.as_str().into();
                q.review.clear();
            });
        }
        ui.add_space(gap);

        let full = ui.available_width();
        let lw = (full - gap) * 0.58;
        let rw = full - gap - lw;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            column(ui, lw, 0.0, |ui| {
                card(sc).show(ui, |ui| {
                    ui.set_width(lw - 32.0);
                    let series = app.trends.as_ref().map(|t| triage::backlog_series(&t.weeks, open.backlog())).unwrap_or_default();
                    ui.horizontal(|ui| {
                        title(ui, sc, "Backlog, last 8 weeks");
                        if !series.is_empty() {
                            let n = triage::net_change(&series);
                            let (t, c) = if n > 0 { (format!("+{n}"), sc.error) } else { (n.to_string(), Color32::from_rgb(0x2E, 0x9E, 0x4F)) };
                            ui.label(RichText::new(t).strong().color(c));
                        }
                        right_row(ui, 22.0, |ui| {
                            legend_dot(ui, sc, Color32::from_rgb(0x2E, 0x9E, 0x4F), "fixed");
                            legend_dot(ui, sc, sev_color(Severity::High), "opened");
                            legend_dot(ui, sc, sc.primary, "open");
                        });
                    });
                    chart::backlog(ui, sc, &series, vec2(lw - 32.0, 160.0));
                    if let Some(t) = &app.trends {
                        let tt = &t.totals;
                        ui.horizontal_wrapped(|ui| {
                            stat(ui, sc, &format!("+{}", tt.opened_7d), "opened 7d");
                            stat(ui, sc, &format!("-{}", tt.fixed_7d), "fixed 7d");
                            stat(ui, sc, &tt.median_days_to_fix_high.map(|d| format!("{d:.1}d")).unwrap_or_else(|| "-".into()), "median fix, crit/high");
                            stat(ui, sc, &tt.open_high_over_30d.to_string(), "crit/high open > 30d");
                            if let Some(r) = triage::fix_rate(tt.opened_30d, tt.fixed_30d) {
                                stat(ui, sc, &format!("{:.0}%", r * 100.0), "fixed vs opened, 30d");
                            }
                        });
                    }
                });
            });
            column(ui, rw, 0.0, |ui| {
                card(sc).show(ui, |ui| {
                    ui.set_width(rw - 32.0);
                    ui.set_min_height(248.0);
                    title(ui, sc, "Top rules");
                    ui.add_space(4.0);
                    let mut pick = None;
                    for g in app.top_rules.iter().take(6) {
                        let (rect, resp) = ui.allocate_exact_size(vec2(rw - 32.0, 32.0), Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(rect, CornerRadius::same(8), theme::mix(sc.surface_container, sc.on_surface, 0.06));
                        }
                        let s = Severity::of(&g.severity);
                        ui.painter().circle_filled(pos2(rect.left() + 8.0, rect.center().y), 4.5, sev_color(s));
                        put_text(ui, pos2(rect.left() + 20.0, rect.center().y), &rule_short(&g.rule_id), FontId::proportional(13.5), sc.on_surface, rect.width() - 110.0);
                        ui.painter().text(rect.right_center() - vec2(8.0, 0.0), Align2::RIGHT_CENTER, format!("{} in {} repo{}", g.count, g.repos, if g.repos == 1 { "" } else { "s" }), FontId::proportional(12.5), sc.on_surface_variant);
                        if resp.on_hover_text(format!("{}\n{}", g.rule_id, g.message)).clicked() {
                            pick = Some(g.rule_id.clone());
                        }
                    }
                    if app.top_rules.is_empty() {
                        ui.label(RichText::new("Nothing open.").color(sc.on_surface_variant));
                    }
                    if let Some(r) = pick {
                        app.show_findings(|q| {
                            q.rule_id = r;
                            q.review.clear();
                        });
                    }
                });
            });
        });
        ui.add_space(gap);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            column(ui, lw, 0.0, |ui| {
                card(sc).show(ui, |ui| {
                    ui.set_width(lw - 32.0);
                    title(ui, sc, "Most affected repositories");
                    ui.add_space(4.0);
                    let top = triage::most_affected(&app.repos, 5);
                    let max = top.iter().map(|(_, c)| c.backlog()).max().unwrap_or(1);
                    let mut pick = None;
                    for (r, c) in &top {
                        ui.horizontal(|ui| {
                            let resp = fixed(ui, 190.0, 26.0, |ui| ui.add(egui::Label::new(RichText::new(&r.full_name).color(sc.on_surface)).truncate().sense(Sense::click())));
                            chart::stacked(ui, sc, c, (lw - 32.0 - 190.0 - 70.0).max(40.0), 12.0, max).on_hover_text(c.summary());
                            ui.label(RichText::new(c.backlog().to_string()).strong().color(sc.on_surface));
                            if resp.clicked() {
                                pick = Some(r.id.clone());
                            }
                        });
                    }
                    if top.is_empty() {
                        ui.label(RichText::new("Nothing open anywhere.").color(sc.on_surface_variant));
                    }
                    if let Some(id) = pick {
                        app.show_findings(|q| q.repo_id = id);
                    }
                });
            });
            column(ui, rw, 0.0, |ui| {
                card(sc).show(ui, |ui| {
                    ui.set_width(rw - 32.0);
                    title(ui, sc, "Last runs");
                    ui.add_space(4.0);
                    for r in app.runs.iter().take(5) {
                        let name = if r.repo_full_name.is_empty() { app.repo_name(&r.repo_id) } else { r.repo_full_name.clone() };
                        ui.horizontal(|ui| {
                            run_dot(ui, sc, &r.status);
                            fixed(ui, rw - 32.0 - 150.0, 24.0, |ui| {
                                ui.add(egui::Label::new(RichText::new(name).color(sc.on_surface)).truncate());
                            });
                            let what = if !triage::run_finished(&r.status) { r.status.clone() } else if r.trigger == "pull_request" { format!("PR #{} · +{}", r.pr_number, r.counts.new) } else { format!("+{} -{}", r.counts.new, r.counts.fixed) };
                            right_row(ui, 24.0, |ui| {
                                let when = if r.finished_at.is_empty() { &r.created_at } else { &r.finished_at };
                                ui.label(RichText::new(triage::ago(when, now)).small().color(sc.on_surface_variant));
                                ui.label(RichText::new(what).small().color(sc.on_surface));
                            });
                        });
                    }
                    if app.runs.is_empty() {
                        ui.label(RichText::new("No scans yet.").color(sc.on_surface_variant));
                    }
                });
            });
        });
    });
}

fn legend_dot(ui: &mut egui::Ui, sc: &Scheme, c: Color32, t: &str) {
    ui.label(RichText::new(t).small().color(sc.on_surface_variant));
    let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.5, c);
}

fn stat(ui: &mut egui::Ui, sc: &Scheme, big: &str, small: &str) {
    ui.label(RichText::new(big).size(17.0).strong().color(sc.on_surface));
    ui.label(RichText::new(small).small().color(sc.on_surface_variant));
    ui.add_space(10.0);
}

fn run_dot(ui: &mut egui::Ui, sc: &Scheme, status: &str) {
    if !triage::run_finished(status) {
        ui.add(egui::Spinner::new().size(12.0).color(sc.primary));
        return;
    }
    let c = if triage::run_failed(status) { sc.error } else { Color32::from_rgb(0x2E, 0x9E, 0x4F) };
    let (r, _) = ui.allocate_exact_size(vec2(12.0, 12.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.5, c);
}

/// last part of a dotted rule id, the rest is noise in a list
fn rule_short(id: &str) -> String {
    if id.starts_with("GHSA-") || id.starts_with("CVE-") {
        return id.to_string();
    }
    let parts: Vec<&str> = id.split('.').collect();
    if parts.len() > 2 { parts[parts.len() - 2..].join(".") } else { id.to_string() }
}

// ---------- repositories ----------

fn repos(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let total = Counts::of_repos(&app.repos);
    ui.label(RichText::new("Repositories").size(24.0).strong().color(sc.on_surface));
    ui.label(RichText::new(format!("{} repositories · {}", app.repos.len(), total.summary())).color(sc.on_surface_variant));
    ui.add_space(10.0);
    let h = ui.available_height();
    let lw = ui.available_width() - REPO_W - 16.0;
    let now = chrono::Utc::now();
    let max = app.repos.iter().map(|r| Counts::of_repo(r).backlog()).max().unwrap_or(1);
    // column x offsets: name, open, schedule, last scan, button
    let name_w = (lw - 36.0 - 110.0 - 96.0 - 84.0 - 44.0).max(80.0);
    let xs = [36.0, 36.0 + name_w, 36.0 + name_w + 110.0, 36.0 + name_w + 206.0];
    let mut pick = None;
    let mut scan = None;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        boxed(ui, lw, h, |ui| {
            let (hr, _) = ui.allocate_exact_size(vec2(lw, 20.0), Sense::hover());
            for (x, t) in xs.iter().zip(["REPOSITORY", "OPEN", "SCHEDULE", "LAST SCAN"]) {
                ui.painter().text(pos2(hr.left() + x, hr.center().y), Align2::LEFT_CENTER, t, FontId::proportional(11.5), sc.on_surface_variant);
            }
            egui::ScrollArea::vertical().id_salt("repos").auto_shrink([false, false]).show(ui, |ui| {
                for r in &app.repos {
                    let sel = app.repo_sel.as_deref() == Some(r.id.as_str());
                    let (rect, resp) = ui.allocate_exact_size(vec2(lw, 52.0), Sense::click());
                    let p = ui.painter().clone();
                    let bg = if sel { sc.secondary_container } else if resp.hovered() { theme::mix(sc.surface, sc.on_surface, 0.04) } else { Color32::TRANSPARENT };
                    p.rect_filled(rect, CornerRadius::same(12), bg);
                    let y = rect.center().y;
                    let x0 = rect.left();
                    let fg = if sel { sc.on_secondary_container } else { sc.on_surface };
                    let icon = if r.private { "🔒" } else { "📜" };
                    p.text(pos2(x0 + 12.0, y), Align2::LEFT_CENTER, icon, FontId::proportional(14.0), sc.on_surface_variant);
                    put_text(ui, pos2(x0 + xs[0], y - 8.0), &r.full_name, FontId::proportional(14.5), fg, name_w - 8.0);
                    let sub = if r.enabled { r.default_branch.clone() } else { "scanning off".into() };
                    put_text(ui, pos2(x0 + xs[0], y + 10.0), &sub, FontId::proportional(11.5), sc.on_surface_variant, name_w - 8.0);
                    let c = Counts::of_repo(r);
                    let bx = x0 + xs[1];
                    let mut cu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(bx, y - 5.0), vec2(80.0, 10.0))));
                    chart::stacked(&mut cu, sc, &c, 70.0, 10.0, max).on_hover_text(c.summary());
                    p.text(pos2(bx + 78.0, y), Align2::LEFT_CENTER, c.backlog().to_string(), FontId::proportional(13.5), fg);
                    let sched = if !r.enabled { "off" } else if r.schedule.is_empty() { "on_demand" } else { &r.schedule };
                    p.text(pos2(x0 + xs[2], y), Align2::LEFT_CENTER, sched.replace('_', " "), FontId::proportional(12.5), sc.on_surface_variant);
                    let active = app.active_run(&r.id).map(|x| x.status.clone());
                    let when = match &active {
                        Some(s) => s.clone(),
                        None => triage::ago(&r.last_scanned_at, now),
                    };
                    p.text(pos2(x0 + xs[3], y), Align2::LEFT_CENTER, when, FontId::proportional(12.5), if active.is_some() { sc.primary } else { sc.on_surface_variant });
                    let br = Rect::from_center_size(pos2(rect.right() - 24.0, y), vec2(40.0, 34.0));
                    if active.is_some() {
                        ui.put(br, egui::Spinner::new().size(18.0).color(sc.primary));
                    } else if ui.put(br, egui::Button::new(RichText::new("▶").color(sc.primary)).frame(false)).on_hover_text("Scan now").clicked() {
                        scan = Some(r.id.clone());
                    }
                    if resp.clicked() {
                        pick = Some(r.id.clone());
                    }
                }
            });
        });
        boxed(ui, REPO_W, h, |ui| repo_detail(app, ui, sc, &mut scan));
    });
    if let Some(id) = scan {
        app.scan_now(&id);
    }
    if let Some(id) = pick {
        app.repo_draft = app.repo(&id).cloned();
        app.repo_sel = Some(id);
    }
}

fn repo_detail(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, scan: &mut Option<String>) {
    let Some(orig) = app.repo_sel.as_deref().and_then(|id| app.repo(id)).cloned() else {
        ui.label(RichText::new("Pick a repository.").color(sc.on_surface_variant));
        return;
    };
    let now = chrono::Utc::now();
    egui::Frame::new().fill(sc.surface_container).corner_radius(CornerRadius::same(18)).inner_margin(Margin::same(16)).show(ui, |ui| {
        ui.set_width(REPO_W - 32.0);
        ui.set_min_height(ui.available_height() - 4.0);
        egui::ScrollArea::vertical().id_salt("repo_detail").auto_shrink([false, false]).show(ui, |ui| {
            ui.label(RichText::new(&orig.full_name).size(18.0).strong().color(sc.on_surface));
            ui.horizontal(|ui| {
                chip(ui, sc, if orig.private { "private (enclave)" } else { "standard" }, if orig.private { Role::Tertiary } else { Role::Neutral });
                if !orig.default_branch.is_empty() {
                    chip(ui, sc, &orig.default_branch, Role::Neutral);
                }
                let c = Counts::of_repo(&orig);
                if c.backlog() > 0 && ui.add(sc.text_button(&format!("{} open ›", c.backlog()), sc.primary)).clicked() {
                    let id = orig.id.clone();
                    app.show_findings(|q| {
                        q.repo_id = id;
                        q.review.clear();
                    });
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let active = app.active_run(&orig.id).is_some();
                if ui.add_enabled(!active, sc.filled(if active { "Scanning..." } else { "▶  Scan now" })).clicked() {
                    *scan = Some(orig.id.clone());
                }
                if ui.add(sc.tonal("💾 SARIF")).on_hover_text("Open findings as SARIF 2.1.0").clicked() {
                    open_export(app, &orig, Export::Sarif);
                }
                if ui.add(sc.tonal("💾 SBOM")).on_hover_text("Dependencies as a CycloneDX 1.5 SBOM").clicked() {
                    open_export(app, &orig, Export::Sbom);
                }
            });
            ui.add_space(12.0);
            field_label(ui, sc, "SCAN SETTINGS");
            let Some(d) = app.repo_draft.as_mut().filter(|d| d.id == orig.id) else { return };
            ui.checkbox(&mut d.enabled, "Scan this repository");
            ui.add_enabled_ui(d.enabled, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("When").color(sc.on_surface_variant));
                    let cur = if d.schedule.is_empty() { "on_demand".to_string() } else { d.schedule.clone() };
                    egui::ComboBox::from_id_salt("sched").selected_text(cur.replace('_', " ")).width(150.0).show_ui(ui, |ui| {
                        for s in ["on_demand", "on_push", "daily", "weekly", "monthly", "custom"] {
                            ui.selectable_value(&mut d.schedule, s.to_string(), s.replace('_', " "));
                        }
                    });
                    if d.schedule == "custom" {
                        ui.label(RichText::new("every").color(sc.on_surface_variant));
                        if d.schedule_every_days < 1 {
                            d.schedule_every_days = 7;
                        }
                        ui.add(egui::DragValue::new(&mut d.schedule_every_days).range(1..=90).suffix(" d"));
                    }
                });
                if d.schedule == "custom" {
                    ui.checkbox(&mut d.scan_on_push, "Also scan on each push");
                }
                if d.private {
                    ui.checkbox(&mut d.private_triage, "Let Claude review findings").on_hover_text("Sends code around each finding to Anthropic");
                } else {
                    ui.checkbox(&mut d.pr_checks, "Check pull requests").on_hover_text("Comments on each PR with the findings it introduces");
                }
            });
            let changed = d.enabled != orig.enabled
                || d.schedule != orig.schedule
                || d.pr_checks != orig.pr_checks
                || d.scan_on_push != orig.scan_on_push
                || d.private_triage != orig.private_triage
                || (d.schedule == "custom" && d.schedule_every_days != orig.schedule_every_days);
            let mut save = false;
            let mut reset = false;
            ui.horizontal(|ui| {
                if ui.add_enabled(changed, sc.filled("Save")).clicked() {
                    save = true;
                }
                if changed && ui.add(sc.text_button("Undo", sc.primary)).clicked() {
                    reset = true;
                }
            });
            if save {
                app.save_repo();
            }
            if reset {
                app.repo_draft = Some(orig.clone());
            }
            ui.add_space(12.0);
            field_label(ui, sc, "RECENT RUNS");
            let runs: Vec<_> = app.runs.iter().filter(|r| r.repo_id == orig.id).take(4).cloned().collect();
            for r in &runs {
                ui.horizontal(|ui| {
                    run_dot(ui, sc, &r.status);
                    let trig = if r.trigger == "pull_request" { format!("PR #{}", r.pr_number) } else if r.trigger.is_empty() { "manual".into() } else { r.trigger.clone() };
                    ui.label(RichText::new(trig).color(sc.on_surface));
                    let when = if r.finished_at.is_empty() { &r.created_at } else { &r.finished_at };
                    ui.label(RichText::new(triage::ago(when, now)).small().color(sc.on_surface_variant));
                    right_row(ui, 22.0, |ui| {
                        if triage::run_finished(&r.status) {
                            ui.label(RichText::new(format!("+{} new  -{} fixed", r.counts.new, r.counts.fixed)).small().color(sc.on_surface_variant));
                        } else {
                            ui.label(RichText::new(&r.status).small().color(sc.primary));
                        }
                    });
                });
            }
            if runs.is_empty() {
                ui.label(RichText::new("No runs yet.").color(sc.on_surface_variant));
            }
            ui.add_space(12.0);
            field_label(ui, sc, "LINKED AGENTS AND RUNTIMES");
            let links: Vec<_> = app.links.iter().filter(|l| l.repo_id == orig.id).cloned().collect();
            for l in links {
                ui.horizontal(|ui| {
                    let (icon, name) = match (&l.runtime_name, &l.agent_name) {
                        (Some(r), Some(a)) => ("⚡", format!("{r} (as {a})")),
                        (Some(r), None) => ("⚡", r.clone()),
                        (None, Some(a)) => ("👤", a.clone()),
                        _ => ("👤", l.agent_id.clone().unwrap_or_default()),
                    };
                    ui.label(RichText::new(format!("{icon}  {name}")).color(sc.on_surface));
                    right_row(ui, 26.0, |ui| {
                        if ui.add(sc.text_button("Remove", sc.error)).on_hover_text("Takes away its read access to this repo's findings").clicked() {
                            app.dialog_error = None;
                            app.dialog = Some(Dialog::RemoveLink { link: l.clone() });
                        }
                    });
                });
            }
            if !app.links.iter().any(|l| l.repo_id == orig.id) {
                ui.label(RichText::new("None. A linked agent can read this repo's open findings.").small().color(sc.on_surface_variant));
            }
            ui.add_space(10.0);
            if ui.add(sc.text_button("🔗 Open on GitHub", sc.primary)).clicked() {
                let url = if orig.html_url.is_empty() { format!("https://github.com/{}", orig.full_name) } else { orig.html_url.clone() };
                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
            }
        });
    });
}

fn open_export(app: &mut App, r: &Repo, kind: Export) {
    let dir = app.settings.export_dir.trim_end_matches('/').to_string();
    app.dialog_error = None;
    app.dialog = Some(Dialog::Export { repo_id: r.id.clone(), repo: r.full_name.clone(), kind, path: format!("{dir}/{}", kind.file_name(&r.full_name)) });
}

// ---------- findings ----------

fn combo(ui: &mut egui::Ui, id: &str, value: &mut String, w: f32, opts: &[(&str, &str)]) -> bool {
    let cur = opts.iter().find(|(v, _)| *v == value.as_str()).map(|(_, l)| l.to_string()).unwrap_or_else(|| value.clone());
    let mut changed = false;
    egui::ComboBox::from_id_salt(id).selected_text(cur).width(w).show_ui(ui, |ui| {
        for (v, l) in opts {
            if ui.selectable_label(value == v, *l).clicked() {
                *value = v.to_string();
                changed = true;
            }
        }
    });
    changed
}

fn filter_bar(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let mut q = app.query.clone();
    ui.horizontal_wrapped(|ui| {
        let r = ui.add_sized(vec2(190.0, 36.0), egui::TextEdit::singleline(&mut q.q).hint_text("🔍  Path, message, rule").margin(Margin::symmetric(12, 8)));
        let typed = r.lost_focus() || (r.changed() && q.q.is_empty());
        let repo_opts: Vec<(String, String)> = std::iter::once((String::new(), "All repositories".to_string())).chain(app.repos.iter().map(|r| (r.id.clone(), r.full_name.clone()))).collect();
        let ro: Vec<(&str, &str)> = repo_opts.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let mut ch = combo(ui, "f_repo", &mut q.repo_id, 150.0, &ro);
        ch |= combo(ui, "f_sev", &mut q.severity, 92.0, &[("", "Any severity"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("info", "Info")]);
        ch |= combo(ui, "f_review", &mut q.review, 104.0, &[("needs_review", "Needs review"), ("real", "Real"), ("false_positive", "False positive"), ("accepted", "Accepted"), ("", "Any verdict")]);
        ch |= combo(ui, "f_ai", &mut q.ai, 110.0, &[("", "Claude: any"), ("real", "Claude: real"), ("false_positive", "Claude: false pos."), ("unsure", "Claude: unsure"), ("accepted", "Claude: accepted"), ("none", "Claude: not run")]);
        ch |= combo(ui, "f_state", &mut q.state, 64.0, &[("open", "Open"), ("fixed", "Fixed"), ("", "Any state")]);
        if !q.rule_id.is_empty() {
            let b = egui::Button::new(RichText::new(format!("rule: {}  ✖", rule_short(&q.rule_id))).small().color(sc.on_tertiary_container))
                .fill(sc.tertiary_container)
                .corner_radius(CornerRadius::same(8));
            if ui.add(b).on_hover_text(&q.rule_id).clicked() {
                q.rule_id.clear();
                ch = true;
            }
        }
        if !q.is_default() && ui.add(sc.text_button("Reset", sc.primary)).clicked() {
            q = Query::inbox();
            ch = true;
        }
        if ch || typed {
            app.set_query(q.clone());
        } else {
            app.query.q = q.q.clone();
        }
    });
}

fn findings(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let full = ui.available_width();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("Findings").size(24.0).strong().color(sc.on_surface));
            let shown = Counts::of_findings(&app.findings);
            let more = if app.total > app.findings.len() as i64 { format!(" (first {} of {})", app.findings.len(), app.total) } else { String::new() };
            ui.label(RichText::new(format!("{} match{more} · {}", app.total, shown.summary())).color(sc.on_surface_variant));
        });
        ui.add_space((ui.available_width() - 200.0).max(0.0));
        segmented(ui, sc, &mut app.by_rule, &[(false, "List"), (true, "By rule")]);
    });
    ui.add_space(6.0);
    filter_bar(app, ui, sc);
    ui.add_space(8.0);
    if app.by_rule {
        rule_groups(app, ui, sc, full);
        return;
    }
    keys(app, ui);
    let h = ui.available_height();
    let lw = full - DETAIL_W - 16.0;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 16.0;
        boxed(ui, lw, h, |ui| finding_list(app, ui, sc, lw, h));
        boxed(ui, DETAIL_W, h, |ui| finding_detail(app, ui, sc));
    });
}

/// keyboard triage: j/k or arrows move, space selects, R/F/A/C give a verdict
fn keys(app: &mut App, ui: &mut egui::Ui) {
    if app.dialog.is_some() || app.account.open || ui.ctx().wants_keyboard_input() {
        return;
    }
    let idx = app.cursor.as_ref().and_then(|c| app.findings.iter().position(|f| &f.id == c));
    let (down, up, space, all, esc, r, f, a, c, o) = ui.input(|i| {
        (
            i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::J),
            i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::K),
            i.key_pressed(egui::Key::Space) || i.key_pressed(egui::Key::X),
            i.modifiers.command && i.key_pressed(egui::Key::A),
            i.key_pressed(egui::Key::Escape),
            i.key_pressed(egui::Key::R),
            i.key_pressed(egui::Key::F),
            !i.modifiers.command && i.key_pressed(egui::Key::A),
            i.key_pressed(egui::Key::C) && !i.modifiers.command,
            i.key_pressed(egui::Key::O),
        )
    });
    let n = app.findings.len();
    if n == 0 {
        return;
    }
    let ids: Vec<String> = app.findings.iter().map(|f| f.id.clone()).collect();
    let mv = |i: usize| ids[i].clone();
    if down {
        let id = mv(idx.map(|i| (i + 1).min(n - 1)).unwrap_or(0));
        app.open_finding(&id);
        app.scroll_to_cursor = true;
    }
    if up {
        let id = mv(idx.map(|i| i.saturating_sub(1)).unwrap_or(0));
        app.open_finding(&id);
        app.scroll_to_cursor = true;
    }
    if space && let Some(id) = app.cursor.clone() {
        if !app.selected.remove(&id) {
            app.selected.insert(id);
        }
    }
    if all {
        app.selected = app.findings.iter().map(|f| f.id.clone()).collect();
    }
    if esc {
        app.selected.clear();
    }
    for (pressed, v) in [(r, Verdict::Real), (f, Verdict::FalsePositive), (a, Verdict::Accepted), (c, Verdict::Clear)] {
        if pressed {
            app.ask_verdict(v);
        }
    }
    if o && let Some(url) = app.detail.as_ref().and_then(|d| file_url(app, d)) {
        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
    }
}

fn file_url(app: &App, f: &Finding) -> Option<String> {
    let repo = app.repo(&f.repo_id);
    let name = if f.repo_full_name.is_empty() { repo.map(|r| r.full_name.clone()).unwrap_or_default() } else { f.repo_full_name.clone() };
    let git_ref = if !f.commit_sha.is_empty() { f.commit_sha.clone() } else { repo.map(|r| r.default_branch.clone()).unwrap_or_default() };
    if !f.html_url.is_empty() {
        return Some(f.html_url.clone());
    }
    triage::github_url(&name, &git_ref, &f.file_path, f.line)
}

fn ai_chip(ui: &mut egui::Ui, sc: &Scheme, ai: &str) {
    let (t, role) = match ai {
        "real" => ("Claude: real", Role::Error),
        "false_positive" => ("Claude: false pos.", Role::Success),
        "accepted" => ("Claude: accept", Role::Neutral),
        "unsure" => ("Claude: unsure", Role::Tertiary),
        _ => return,
    };
    chip(ui, sc, t, role);
}

fn finding_list(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, w: f32, h: f32) {
    let sel_n = app.selected.len();
    // selection bar / hint
    ui.horizontal(|ui| {
        ui.set_min_height(36.0);
        let all = !app.findings.is_empty() && app.findings.iter().all(|f| app.selected.contains(&f.id));
        let mut a = all;
        if ui.checkbox(&mut a, "").on_hover_text("Select all shown (Ctrl+A)").changed() {
            app.selected = if a { app.findings.iter().map(|f| f.id.clone()).collect() } else { Default::default() };
        }
        if sel_n > 0 {
            ui.label(RichText::new(format!("{sel_n} selected")).strong().color(sc.on_surface));
            ui.spacing_mut().item_spacing.x = 6.0;
            for (v, txt) in [(Verdict::Real, "Real"), (Verdict::FalsePositive, "False pos."), (Verdict::Accepted, "Accept"), (Verdict::Clear, "Clear")] {
                let b = egui::Button::new(RichText::new(txt).color(sc.on_secondary_container))
                    .fill(sc.secondary_container)
                    .corner_radius(CornerRadius::same(16))
                    .min_size(vec2(0.0, 30.0));
                if ui.add(b).on_hover_text(format!("{} (key {})", v.label(), v.key())).clicked() {
                    app.ask_verdict(v);
                }
            }
        } else {
            ui.label(RichText::new("j/k move · space select · R real · F false positive · A accept · O open on GitHub").small().color(sc.on_surface_variant));
        }
    });
    let mut click: Option<(String, egui::Modifiers)> = None;
    let mut toggle = None;
    let scroll_to = std::mem::take(&mut app.scroll_to_cursor);
    egui::ScrollArea::vertical().id_salt("findings").auto_shrink([false, false]).max_height(h - 44.0).show_rows(ui, ROW_H, app.findings.len(), |ui, range| {
        if app.findings.is_empty() {
            ui.add_space(24.0);
            ui.label(RichText::new(if app.query.is_default() { "✅  Nothing left to review." } else { "Nothing matches these filters." }).size(15.0).color(sc.on_surface_variant));
        }
        for i in range {
            let f = &app.findings[i];
            let cur = app.cursor.as_deref() == Some(f.id.as_str());
            let sel = app.selected.contains(&f.id);
            let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), Sense::click());
            if cur && scroll_to {
                ui.scroll_to_rect(rect, None);
            }
            let p = ui.painter();
            let bg = if cur {
                sc.secondary_container
            } else if sel {
                theme::mix(sc.surface, sc.primary, 0.10)
            } else if resp.hovered() {
                theme::mix(sc.surface, sc.on_surface, 0.04)
            } else {
                Color32::TRANSPARENT
            };
            p.rect_filled(rect.shrink2(vec2(0.0, 1.0)), CornerRadius::same(10), bg);
            let y = rect.center().y;
            let mut checked = sel;
            if ui.put(Rect::from_center_size(pos2(rect.left() + 16.0, y), vec2(22.0, 22.0)), egui::Checkbox::without_text(&mut checked)).changed() {
                toggle = Some(f.id.clone());
            }
            let s = Severity::of(&f.severity);
            let mut pu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(rect.left() + 36.0, y - 10.0), vec2(70.0, 20.0))));
            sev_pill(&mut pu, s, 64.0);
            let fg = if cur { sc.on_secondary_container } else { sc.on_surface };
            let x0 = rect.left() + 112.0;
            let col1 = (w - 112.0) * 0.40;
            let col2 = (w - 112.0) * 0.35;
            put_text(ui, pos2(x0, y - 8.0), &triage::location(f), FontId::monospace(12.5), fg, col1 - 10.0);
            put_text(ui, pos2(x0, y + 9.0), &f.repo_full_name, FontId::proportional(11.5), sc.on_surface_variant, col1 - 10.0);
            put_text(ui, pos2(x0 + col1, y - 8.0), &rule_short(&f.rule_id), FontId::proportional(13.0), fg, col2 - 10.0);
            put_text(ui, pos2(x0 + col1, y + 9.0), &f.message, FontId::proportional(11.5), sc.on_surface_variant, col2 - 10.0);
            // verdict / Claude column
            let vx = x0 + col1 + col2;
            let (vt, vc) = match f.verdict.as_str() {
                "" => match f.ai_verdict.as_str() {
                    "" => ("not reviewed".to_string(), sc.outline),
                    a => (format!("Claude: {}", if a == "false_positive" { "false pos." } else { triage::verdict_label(a) }), sc.on_surface_variant),
                },
                v => (format!("✔ {}", triage::verdict_label(v)), sc.primary),
            };
            put_text(ui, pos2(vx, y), &vt, FontId::proportional(12.0), vc, rect.right() - vx - 8.0);
            if resp.clicked() {
                click = Some((f.id.clone(), ui.input(|i| i.modifiers)));
            }
        }
    });
    if let Some(id) = toggle
        && !app.selected.remove(&id)
    {
        app.selected.insert(id);
    }
    if let Some((id, m)) = click {
        if m.command {
            if !app.selected.remove(&id) {
                app.selected.insert(id.clone());
            }
        } else if m.shift
            && let Some(a) = app.cursor.as_ref().and_then(|c| app.findings.iter().position(|f| &f.id == c))
            && let Some(b) = app.findings.iter().position(|f| f.id == id)
        {
            let (lo, hi) = (a.min(b), a.max(b));
            for f in &app.findings[lo..=hi] {
                app.selected.insert(f.id.clone());
            }
        }
        app.open_finding(&id);
    }
}

fn finding_detail(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let Some(f) = app.detail.clone() else {
        card(sc).show(ui, |ui| {
            ui.set_width(DETAIL_W - 32.0);
            ui.set_min_height(ui.available_height() - 4.0);
            ui.label(RichText::new("Pick a finding to see the details.").color(sc.on_surface_variant));
        });
        return;
    };
    let s = Severity::of(&f.severity);
    card(sc).show(ui, |ui| {
        ui.set_width(DETAIL_W - 32.0);
        ui.set_min_height(ui.available_height() - 4.0);
        egui::ScrollArea::vertical().id_salt("detail").auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                sev_pill(ui, s, 70.0);
                if !f.tool.is_empty() {
                    chip(ui, sc, &f.tool, Role::Neutral);
                }
                if !f.category.is_empty() {
                    chip(ui, sc, &f.category, Role::Neutral);
                }
                if f.state == "fixed" {
                    chip(ui, sc, "fixed", Role::Success);
                }
            });
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(&f.message).size(16.5).strong().color(sc.on_surface)).wrap());
            ui.label(mono(&f.rule_id).small().color(sc.on_surface_variant));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(mono(triage::location(&f)).color(sc.on_surface));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new(&f.repo_full_name).small().color(sc.on_surface_variant));
                if let Some(url) = file_url(app, &f)
                    && ui.add(sc.text_button("🔗 Open on GitHub", sc.primary)).on_hover_text(&url).clicked()
                {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                }
            });
            if !f.package.is_empty() {
                ui.add_space(6.0);
                egui::Frame::new().fill(sc.surface_container_high).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("📦 {}  {}", f.package, f.installed_version)).strong().color(sc.on_surface));
                    let fix = if f.fixed_version.is_empty() { "no fixed version published yet".to_string() } else { format!("upgrade to {} or later", f.fixed_version) };
                    ui.label(RichText::new(fix).color(if f.fixed_version.is_empty() { sc.error } else { sc.on_surface_variant }));
                    if f.advisory_id.starts_with("GHSA-") && ui.add(sc.text_button(&format!("🔗 {}", f.advisory_id), sc.primary)).clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(format!("https://github.com/advisories/{}", f.advisory_id)));
                    }
                });
            }
            if !f.snippet.is_empty() {
                ui.add_space(8.0);
                field_label(ui, sc, "CODE");
                let mut text: &str = f.snippet.as_str();
                ui.add(egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(2).margin(Margin::same(10)));
            }
            if !f.ai_verdict.is_empty() {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    field_label(ui, sc, "CLAUDE'S REVIEW");
                    ai_chip(ui, sc, &f.ai_verdict);
                });
                if !f.ai_reason.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&f.ai_reason).color(sc.on_surface)).wrap());
                }
            }
            if !f.description.is_empty() {
                ui.add_space(8.0);
                field_label(ui, sc, "ABOUT THIS RULE");
                ui.add(egui::Label::new(RichText::new(&f.description).color(sc.on_surface_variant)).wrap());
            }
            ui.add_space(10.0);
            field_label(ui, sc, "YOUR VERDICT");
            if !f.verdict.is_empty() {
                ui.horizontal(|ui| {
                    chip(ui, sc, triage::verdict_label(&f.verdict), Role::Primary);
                    if !f.reason.is_empty() {
                        ui.label(RichText::new(&f.reason).italics().color(sc.on_surface_variant));
                    }
                });
            }
            ui.horizontal_wrapped(|ui| {
                for v in Verdict::ALL {
                    if v == Verdict::Clear && f.verdict.is_empty() {
                        continue;
                    }
                    let b = if v == Verdict::Real { sc.filled(v.label()) } else { sc.tonal(v.label()) };
                    if ui.add(b).on_hover_text(format!("key {}", v.key())).clicked() {
                        app.selected.clear();
                        app.ask_verdict(v);
                    }
                }
            });
        });
    });
}

fn rule_groups(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, w: f32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        fixed(ui, 88.0, 20.0, |ui| ui.label(RichText::new("SEVERITY").small().strong().color(sc.on_surface_variant)));
        fixed(ui, w - 558.0, 20.0, |ui| ui.label(RichText::new("RULE").small().strong().color(sc.on_surface_variant)));
        fixed(ui, 150.0, 20.0, |ui| ui.label(RichText::new("FINDINGS · REPOS · FILES").small().strong().color(sc.on_surface_variant)));
        fixed(ui, 130.0, 20.0, |ui| ui.label(RichText::new("CLAUDE SAYS").small().strong().color(sc.on_surface_variant)));
    });
    let mut show = None;
    let mut bulk: Option<Group> = None;
    egui::ScrollArea::vertical().id_salt("groups").auto_shrink([false, false]).show(ui, |ui| {
        if app.groups.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new("No rules match these filters.").color(sc.on_surface_variant));
        }
        for g in &app.groups {
            let (rect, resp) = ui.allocate_exact_size(vec2(w, 54.0), Sense::hover());
            if resp.hovered() {
                ui.painter().rect_filled(rect, CornerRadius::same(12), theme::mix(sc.surface, sc.on_surface, 0.04));
            }
            let y = rect.center().y;
            let mut pu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(rect.left() + 4.0, y - 10.0), vec2(72.0, 20.0))));
            sev_pill(&mut pu, Severity::of(&g.severity), 66.0);
            let x = rect.left() + 88.0;
            put_text(ui, pos2(x, y - 9.0), &g.rule_id, FontId::proportional(13.5), sc.on_surface, w - 570.0);
            put_text(ui, pos2(x, y + 10.0), &g.message, FontId::proportional(11.5), sc.on_surface_variant, w - 570.0);
            let cx = rect.left() + w - 470.0;
            ui.painter().text(pos2(cx, y), Align2::LEFT_CENTER, format!("{} · {} · {}", g.count, g.repos, g.files), FontId::proportional(13.5), sc.on_surface);
            let reviewed = g.ai_real + g.ai_false_positive + g.ai_accepted + g.ai_unsure;
            let mut au = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(cx + 150.0, y - 8.0), vec2(120.0, 8.0))));
            chart::ai_bar(&mut au, sc, [g.ai_real, g.ai_false_positive, g.ai_accepted, g.ai_unsure], g.count, 110.0)
                .on_hover_text(format!("real {} · false positive {} · accepted {} · unsure {} · not reviewed {}", g.ai_real, g.ai_false_positive, g.ai_accepted, g.ai_unsure, (g.count - reviewed).max(0)));
            let said: Vec<String> = [(g.ai_real, "real"), (g.ai_false_positive, "false pos."), (g.ai_unsure, "unsure"), (g.ai_accepted, "accept")]
                .iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, t)| format!("{n} {t}"))
                .collect();
            let said = if said.is_empty() { "not reviewed".to_string() } else { said.join(" · ") };
            put_text(ui, pos2(cx + 150.0, y + 14.0), &said, FontId::proportional(11.0), sc.on_surface_variant, 140.0);
            let br = Rect::from_min_size(pos2(rect.right() - 186.0, y - 17.0), vec2(186.0, 34.0));
            let mut bu = ui.new_child(egui::UiBuilder::new().max_rect(br).layout(egui::Layout::right_to_left(egui::Align::Center)));
            if bu.add(sc.tonal("Verdict all…")).on_hover_text("One verdict for every finding of this rule that matches the filters").clicked() {
                bulk = Some(g.clone());
            }
            if bu.add(sc.text_button("Show", sc.primary)).clicked() {
                show = Some(g.rule_id.clone());
            }
        }
    });
    if let Some(r) = show {
        let mut q = app.query.clone();
        q.rule_id = r;
        app.by_rule = false;
        app.set_query(q);
    }
    if let Some(g) = bulk {
        app.ask_group_verdict(&g);
    }
}

// ---------- packages ----------

fn packages(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("Packages").size(24.0).strong().color(sc.on_surface));
            let repos: std::collections::HashSet<&str> = app.packages.iter().flat_map(|p| p.repos.iter().map(String::as_str)).collect();
            ui.label(RichText::new(format!("{} vulnerable packages in {} repositories · {} upgrades", app.packages.len(), repos.len(), app.upgrades.len())).color(sc.on_surface_variant));
        });
        ui.add_space((ui.available_width() - 360.0).max(0.0));
        segmented(ui, sc, &mut app.pkg_tab, &[(PkgTab::Vulnerable, "Vulnerable"), (PkgTab::Upgrades, "Upgrades"), (PkgTab::WhereUsed, "Where used")]);
    });
    ui.add_space(10.0);
    let w = ui.available_width();
    match app.pkg_tab {
        PkgTab::Vulnerable => {
            header_row(ui, sc, &[("SEVERITY", 90.0), ("PACKAGE", 200.0), ("INSTALLED", 150.0), ("FIX", 110.0), ("REPOSITORIES  (click a row: where else is it used?)", w - 560.0)]);
            let mut go = None;
            egui::ScrollArea::vertical().id_salt("pk").auto_shrink([false, false]).show(ui, |ui| {
                for p in &app.packages {
                    let (rect, resp) = ui.allocate_exact_size(vec2(w, 48.0), Sense::click());
                    if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(12), theme::mix(sc.surface, sc.on_surface, 0.04));
                    }
                    let y = rect.center().y;
                    let mut pu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(rect.left() + 4.0, y - 10.0), vec2(80.0, 20.0))));
                    sev_pill(&mut pu, Severity::of(&p.severity), 70.0);
                    let mut x = rect.left() + 90.0;
                    put_text(ui, pos2(x, y - 8.0), &p.package, FontId::proportional(14.5), sc.on_surface, 190.0);
                    put_text(ui, pos2(x, y + 10.0), &format!("{} finding{}{}", p.findings, if p.findings == 1 { "" } else { "s" }, if p.no_fix > 0 { format!(", {} without a fix", p.no_fix) } else { String::new() }), FontId::proportional(11.5), sc.on_surface_variant, 190.0);
                    x += 200.0;
                    put_text(ui, pos2(x, y), &p.installed_versions.join(", "), FontId::monospace(12.5), sc.on_surface, 140.0);
                    x += 150.0;
                    let (fix, fc) = match &p.upgrade_to {
                        Some(v) => (format!("⬆ {v}"), Color32::from_rgb(0x2E, 0x9E, 0x4F)),
                        None => ("no fix".into(), sc.error),
                    };
                    put_text(ui, pos2(x, y), &fix, FontId::monospace(12.5), fc, 100.0);
                    x += 110.0;
                    put_text(ui, pos2(x, y - 8.0), &format!("{} repo{}", p.repo_count, if p.repo_count == 1 { "" } else { "s" }), FontId::proportional(13.0), sc.on_surface, w - 570.0);
                    put_text(ui, pos2(x, y + 10.0), &p.repos.join(", "), FontId::proportional(11.5), sc.on_surface_variant, w - 570.0);
                    if resp.clicked() {
                        go = Some(p.package.clone());
                    }
                }
                if app.packages.is_empty() {
                    ui.label(RichText::new("No vulnerable dependencies. 📦").color(sc.on_surface_variant));
                }
            });
            if let Some(p) = go {
                app.inv_query = p;
                app.pkg_tab = PkgTab::WhereUsed;
                app.search_inventory();
            }
        }
        PkgTab::Upgrades => {
            header_row(ui, sc, &[("SEVERITY", 90.0), ("REPOSITORY", 220.0), ("PACKAGE", 190.0), ("UPGRADE", 200.0), ("LOCKFILE", w - 720.0)]);
            egui::ScrollArea::vertical().id_salt("up").auto_shrink([false, false]).show(ui, |ui| {
                for u in &app.upgrades {
                    let (rect, _) = ui.allocate_exact_size(vec2(w, 40.0), Sense::hover());
                    let y = rect.center().y;
                    let mut pu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(rect.left() + 4.0, y - 10.0), vec2(80.0, 20.0))));
                    sev_pill(&mut pu, Severity::of(&u.severity), 70.0);
                    let mut x = rect.left() + 90.0;
                    put_text(ui, pos2(x, y), &u.repo_full_name, FontId::proportional(13.5), sc.on_surface, 210.0);
                    x += 220.0;
                    put_text(ui, pos2(x, y), &u.package, FontId::proportional(13.5), sc.on_surface, 180.0);
                    x += 190.0;
                    let to = u.upgrade_to.as_deref().map(|v| format!("{} -> {v}", u.installed_version)).unwrap_or_else(|| format!("{} (no fix)", u.installed_version));
                    put_text(ui, pos2(x, y), &to, FontId::monospace(12.5), if u.upgrade_to.is_some() { sc.on_surface } else { sc.error }, 190.0);
                    x += 200.0;
                    let extra = if u.no_fix > 0 { format!("  · {} stay open", u.no_fix) } else { String::new() };
                    put_text(ui, pos2(x, y), &format!("{}{extra}", u.file_path), FontId::monospace(12.0), sc.on_surface_variant, rect.right() - x - 6.0);
                }
                if app.upgrades.is_empty() {
                    ui.label(RichText::new("No upgrades to make.").color(sc.on_surface_variant));
                }
            });
        }
        PkgTab::WhereUsed => where_used(app, ui, sc, w),
    }
}

fn header_row(ui: &mut egui::Ui, sc: &Scheme, cols: &[(&str, f32)]) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (t, w) in cols {
            fixed(ui, *w, 20.0, |ui| ui.label(RichText::new(*t).small().strong().color(sc.on_surface_variant)));
        }
    });
}

fn where_used(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, w: f32) {
    ui.horizontal(|ui| {
        let r = ui.add_sized(vec2(320.0, 38.0), egui::TextEdit::singleline(&mut app.inv_query).hint_text("🔍  Package name, e.g. lodash").margin(Margin::symmetric(14, 9)));
        if (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) || ui.add(sc.filled("Find")).clicked() {
            app.search_inventory();
        }
        ui.label(RichText::new("Every repo and lockfile from the last scan, vulnerable or not").small().color(sc.on_surface_variant));
    });
    ui.add_space(8.0);
    let Some((inv, q)) = &app.inventory else {
        ui.label(RichText::new("Search for a package to see every repository, lockfile and version that has it.").color(sc.on_surface_variant));
        return;
    };
    let repos: std::collections::HashSet<&str> = inv.packages.iter().map(|r| r.repo.as_str()).collect();
    let exact: Vec<_> = inv.packages.iter().filter(|r| r.package.eq_ignore_ascii_case(q)).collect();
    let versions: std::collections::BTreeSet<&str> = exact.iter().map(|r| r.version.as_str()).collect();
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("\"{q}\"")).size(16.0).strong().color(sc.on_surface));
        ui.label(
            RichText::new(format!(
                "{} rows in {} repositories{}",
                inv.packages.len(),
                repos.len(),
                if exact.is_empty() { String::new() } else { format!(" · exact match in {} lockfiles, {} versions", exact.len(), versions.len()) }
            ))
            .color(sc.on_surface_variant),
        );
        if inv.truncated {
            chip(ui, sc, "truncated at 500", Role::Tertiary);
        }
    });
    ui.add_space(6.0);
    header_row(ui, sc, &[("PACKAGE", 200.0), ("VERSION", 120.0), ("ECOSYSTEM", 100.0), ("REPOSITORY", 230.0), ("FILE", w - 760.0), ("LICENSE", 110.0)]);
    let vulnerable: std::collections::HashSet<(String, String)> =
        app.upgrades.iter().map(|u| (u.package.clone(), u.installed_version.clone())).collect();
    egui::ScrollArea::vertical().id_salt("inv").auto_shrink([false, false]).show(ui, |ui| {
        let mut last = String::new();
        for r in &inv.packages {
            let (rect, _) = ui.allocate_exact_size(vec2(w, 34.0), Sense::hover());
            let y = rect.center().y;
            let mut x = rect.left();
            if r.package != last {
                put_text(ui, pos2(x, y), &r.package, FontId::proportional(14.0), sc.on_surface, 190.0);
                last = r.package.clone();
            }
            x += 200.0;
            let bad = vulnerable.contains(&(r.package.clone(), r.version.clone()));
            put_text(ui, pos2(x, y), &format!("{}{}", r.version, if bad { "  ⚠" } else { "" }), FontId::monospace(12.5), if bad { chart::sev_color(Severity::High) } else { sc.on_surface }, 110.0);
            x += 120.0;
            put_text(ui, pos2(x, y), &r.ecosystem, FontId::proportional(12.5), sc.on_surface_variant, 90.0);
            x += 100.0;
            put_text(ui, pos2(x, y), &r.repo, FontId::proportional(13.0), sc.on_surface, 220.0);
            x += 230.0;
            put_text(ui, pos2(x, y), &r.file_path, FontId::monospace(12.0), sc.on_surface_variant, w - 770.0);
            x += w - 760.0;
            put_text(ui, pos2(x, y), r.license.as_deref().unwrap_or("-"), FontId::proportional(12.0), sc.on_surface_variant, 100.0);
            ui.painter().line_segment([pos2(rect.left(), rect.bottom()), pos2(rect.right(), rect.bottom())], Stroke::new(1.0f32, theme::mix(sc.surface, sc.outline_variant, 0.5)));
        }
        if inv.packages.is_empty() {
            ui.label(RichText::new("No repository uses a package with that name.").color(sc.on_surface_variant));
        }
    });
}

// ---------- dismissal rules ----------

fn rules(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    ui.label(RichText::new("Dismissal rules").size(24.0).strong().color(sc.on_surface));
    ui.label(RichText::new("Remembered dismissals: new findings of the rule in that repository are closed with the same verdict.").color(sc.on_surface_variant));
    ui.add_space(10.0);
    let w = ui.available_width();
    let now = chrono::Utc::now();
    header_row(ui, sc, &[("REPOSITORY", 210.0), ("RULE", w - 690.0), ("VERDICT", 140.0), ("APPLIED", 150.0), ("", 190.0)]);
    let mut del = None;
    egui::ScrollArea::vertical().id_salt("rules").auto_shrink([false, false]).show(ui, |ui| {
        for r in &app.rules {
            let (rect, resp) = ui.allocate_exact_size(vec2(w, 56.0), Sense::hover());
            if resp.hovered() {
                ui.painter().rect_filled(rect, CornerRadius::same(12), theme::mix(sc.surface, sc.on_surface, 0.04));
            }
            let y = rect.center().y;
            let mut x = rect.left() + 4.0;
            put_text(ui, pos2(x, y), &r.repo_full_name, FontId::proportional(13.5), sc.on_surface, 200.0);
            x += 206.0;
            put_text(ui, pos2(x, y - 9.0), &r.rule_id, FontId::proportional(13.5), sc.on_surface, w - 700.0);
            put_text(ui, pos2(x, y + 10.0), &format!("\"{}\"", r.reason), FontId::proportional(11.5), sc.on_surface_variant, w - 700.0);
            x += w - 690.0;
            let mut cu = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_size(pos2(x, y - 12.0), vec2(140.0, 24.0))));
            chip(&mut cu, sc, triage::verdict_label(&r.verdict), if r.verdict == "accepted" { Role::Tertiary } else { Role::Success });
            x += 140.0;
            put_text(ui, pos2(x, y - 9.0), &format!("{}x", r.applied_count), FontId::proportional(13.5), sc.on_surface, 140.0);
            let last = if r.last_applied_at.is_empty() { "not yet".into() } else { format!("last {}", triage::ago(&r.last_applied_at, now)) };
            put_text(ui, pos2(x, y + 10.0), &last, FontId::proportional(11.5), sc.on_surface_variant, 140.0);
            let br = Rect::from_min_size(pos2(rect.right() - 120.0, y - 17.0), vec2(116.0, 34.0));
            if ui.put(br, sc.text_button("🗑 Stop", sc.error)).on_hover_text("New findings of this rule will show up again").clicked() {
                del = Some(r.clone());
            }
        }
        if app.rules.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("None yet. Tick \"remember\" when you dismiss findings of one rule in one repository.").color(sc.on_surface_variant));
        }
    });
    if let Some(rule) = del {
        app.dialog_error = None;
        app.dialog = Some(Dialog::DeleteRule { rule });
    }
}

// ---------- dialogs ----------

fn err_box(ui: &mut egui::Ui, sc: &Scheme, e: &Option<String>) {
    if let Some(e) = e {
        ui.add_space(6.0);
        egui::Frame::new().fill(sc.error_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("⚠ {e}")).color(sc.on_error_container));
        });
    }
}

pub fn dialogs(app: &mut App, ctx: &egui::Context) {
    let Some(mut d) = app.dialog.take() else { return };
    let sc = theme::scheme(ctx);
    let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut submit = false;
    let err = app.dialog_error.clone();
    let busy = app.busy > 0;
    match &mut d {
        Dialog::Verdict { target, verdict, reason, remember, confirm } => {
            let (n, what) = match target {
                Target::Ids(ids) => (ids.len() as i64, String::new()),
                Target::Filter(_, n, label) => (*n, label.clone()),
            };
            let fs: Vec<&Finding> = match target {
                Target::Ids(ids) => app.findings.iter().filter(|f| ids.contains(&f.id)).collect(),
                _ => vec![],
            };
            let scope = triage::remember_scope(&fs, *verdict);
            let title = if n == 1 { "Verdict".to_string() } else { format!("Verdict for {n} findings") };
            dialog(ctx, &title, |ui| {
                ui.set_width(480.0);
                if !what.is_empty() {
                    ui.label(RichText::new(format!("Every finding of {what} that matches the current filters.")).color(sc.on_surface_variant));
                } else if let [f] = fs.as_slice() {
                    ui.label(RichText::new(format!("{} · {}", triage::location(f), rule_short(&f.rule_id))).monospace().color(sc.on_surface_variant));
                }
                ui.add_space(8.0);
                segmented(ui, &sc, verdict, &[(Verdict::Real, "Real"), (Verdict::FalsePositive, "False positive"), (Verdict::Accepted, "Accepted risk")]);
                ui.add_space(8.0);
                field_label(ui, &sc, if verdict.dismisses() { "REASON (required)" } else { "NOTE" });
                let hint = if *verdict == Verdict::Accepted { "e.g. only reachable from the admin VPN, fix planned for Q1" } else { "e.g. test fixture, never deployed" };
                ui.add(egui::TextEdit::multiline(reason).hint_text(hint).desired_rows(2).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 8)));
                if verdict.dismisses() {
                    ui.add_space(6.0);
                    if matches!(target, Target::Ids(_)) {
                        let ok = scope.is_ok();
                        let label = match &scope {
                            Ok((rule, _)) => format!("Remember: dismiss new {} findings in this repo too", rule_short(rule)),
                            Err(_) => "Remember this dismissal for new findings".into(),
                        };
                        if !ok {
                            *remember = false;
                        }
                        let r = ui.add_enabled(ok, egui::Checkbox::new(remember, label));
                        if let Err(why) = &scope {
                            r.on_disabled_hover_text(*why);
                        } else {
                            r.on_hover_text("Applies to every open finding of this rule in this repository, now and later. Listed under Dismissal rules.");
                        }
                    }
                    ui.add_space(6.0);
                    field_label(ui, &sc, "STEP-UP");
                    ui.add(egui::TextEdit::singleline(confirm).password(true).hint_text("re-auth token (rat_...) or account password").desired_width(f32::INFINITY).margin(Margin::symmetric(12, 8)));
                    ui.label(RichText::new("1Claw asks for a fresh confirmation before a finding is dismissed. Sent once as X-Auth-Confirm, never saved.").small().color(sc.on_surface_variant));
                }
                err_box(ui, &sc, &err);
                ui.add_space(10.0);
                right_row(ui, 40.0, |ui| {
                    let ok = triage::check_verdict(*verdict, reason).is_ok() && !busy;
                    if ui.add_enabled(ok, sc.filled(&format!("Mark {}", verdict.label().to_lowercase()))).clicked() {
                        submit = true;
                    }
                    if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                        close = true;
                    }
                });
            });
            if submit {
                app.dialog_error = None;
                app.send_verdict(target.clone(), *verdict, reason.clone(), *remember, std::mem::take(confirm));
            }
        }
        Dialog::Export { repo_id, repo, kind, path } => {
            let name = if *kind == Export::Sarif { "SARIF" } else { "SBOM" };
            dialog(ctx, &format!("Export {name}"), |ui| {
                ui.set_width(460.0);
                let what = match kind {
                    Export::Sarif => "Open findings as SARIF 2.1.0, for GitHub code scanning or any tool that imports it. Dismissed findings and code snippets are left out.",
                    Export::Sbom => "Every dependency from the last default-branch scan as a CycloneDX 1.5 SBOM.",
                };
                ui.label(RichText::new(repo.as_str()).strong().color(sc.on_surface));
                ui.label(RichText::new(what).color(sc.on_surface_variant));
                ui.add_space(8.0);
                field_label(ui, &sc, "SAVE TO");
                ui.add(egui::TextEdit::singleline(path).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 8)));
                err_box(ui, &sc, &err);
                ui.add_space(10.0);
                right_row(ui, 40.0, |ui| {
                    if ui.add_enabled(!busy && !path.trim().is_empty(), sc.filled("💾 Save")).clicked() {
                        submit = true;
                    }
                    if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                        close = true;
                    }
                });
            });
            if submit {
                if let Some(dir) = config::expand(path).parent() {
                    app.settings.export_dir = config::tilde(dir);
                    app.settings.save();
                }
                app.export(repo_id.clone(), *kind, path.clone());
            }
        }
        Dialog::DeleteRule { rule } => {
            dialog(ctx, "Stop this dismissal?", |ui| {
                ui.set_width(440.0);
                ui.label(RichText::new(&rule.rule_id).monospace().color(sc.on_surface));
                ui.label(RichText::new(format!("in {}", rule.repo_full_name)).color(sc.on_surface_variant));
                ui.add_space(6.0);
                ui.label(RichText::new("Findings it already dismissed stay dismissed. New findings of this rule show up for review again.").color(sc.on_surface_variant));
                err_box(ui, &sc, &err);
                ui.add_space(10.0);
                right_row(ui, 40.0, |ui| {
                    if ui.add_enabled(!busy, sc.danger("Stop remembering")).clicked() {
                        submit = true;
                    }
                    if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                        close = true;
                    }
                });
            });
            if submit {
                let id = rule.id.clone();
                app.bg(move |c, tx| {
                    let _ = tx.send(match c.delete_dismissal_rule(&id) {
                        Ok(()) => crate::app::Msg::Done("Dismissal rule removed".into()),
                        Err(e) => crate::app::Msg::Error(e),
                    });
                    if let Ok(r) = c.dismissal_rules() {
                        let _ = tx.send(crate::app::Msg::Rules(r));
                    }
                });
            }
        }
        Dialog::RemoveLink { link } => {
            let who = link.runtime_name.clone().or(link.agent_name.clone()).unwrap_or_default();
            dialog(ctx, "Remove link?", |ui| {
                ui.set_width(420.0);
                ui.label(RichText::new(format!("{who} will no longer be able to read the open findings of {}.", link.repo_full_name)).color(sc.on_surface_variant));
                err_box(ui, &sc, &err);
                ui.add_space(10.0);
                right_row(ui, 40.0, |ui| {
                    if ui.add_enabled(!busy, sc.danger("Remove")).clicked() {
                        submit = true;
                    }
                    if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                        close = true;
                    }
                });
            });
            if submit {
                let id = link.id.clone();
                app.bg(move |c, tx| {
                    let _ = tx.send(match c.delete_link(&id) {
                        Ok(()) => crate::app::Msg::Done("Link removed".into()),
                        Err(e) => crate::app::Msg::Error(e),
                    });
                    if let Ok(l) = c.links(None) {
                        let _ = tx.send(crate::app::Msg::Links(l));
                    }
                });
            }
        }
        Dialog::Settings { triage: t, models } => {
            dialog(ctx, "Scan settings", |ui| {
                ui.set_width(460.0);
                ui.label(RichText::new("How Claude's review of findings is spent for the whole organization. Owner or admin only.").color(sc.on_surface_variant));
                ui.add_space(8.0);
                ui.checkbox(&mut t.enabled, "Review findings with Claude");
                ui.add_enabled_ui(t.enabled, |ui| {
                    egui::Grid::new("triage").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
                        ui.label(RichText::new("Model").color(sc.on_surface_variant));
                        let ms: Vec<(&str, &str)> = models.iter().map(|m| (m.as_str(), m.as_str())).collect();
                        combo(ui, "s_model", &mut t.model, 200.0, &ms);
                        ui.end_row();
                        ui.label(RichText::new("Dependencies").color(sc.on_surface_variant));
                        combo(ui, "s_deps", &mut t.dependencies, 200.0, &[("skip_fixable", "skip ones with a fix"), ("all", "all"), ("none", "none")]);
                        ui.end_row();
                        ui.label(RichText::new("Ask again if unsure").color(sc.on_surface_variant));
                        combo(ui, "s_reask", &mut t.reask_unsure, 200.0, &[("once", "once"), ("always", "always"), ("never", "never")]);
                        ui.end_row();
                        ui.label(RichText::new("Requests per scan").color(sc.on_surface_variant));
                        ui.add(egui::DragValue::new(&mut t.max_per_run).range(0..=500));
                        ui.end_row();
                    });
                    ui.checkbox(&mut t.group_by_rule, "Review a rule with 4+ hits in a repo once").on_hover_text("Critical and high findings are always reviewed one at a time");
                    ui.checkbox(&mut t.secrets, "Let Claude advise on possible secrets").on_hover_text("Matched values are removed from what is sent");
                });
                err_box(ui, &sc, &err);
                ui.add_space(10.0);
                right_row(ui, 40.0, |ui| {
                    if ui.add_enabled(!busy, sc.filled("Save")).clicked() {
                        submit = true;
                    }
                    if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                        close = true;
                    }
                });
            });
            if submit {
                // only what changed, unset values keep their defaults on the server
                let old = app.scan_settings.as_ref().and_then(|s| serde_json::to_value(&s.triage).ok()).unwrap_or_default();
                let mut body = serde_json::to_value(&*t).unwrap_or_default();
                if let Some(o) = body.as_object_mut() {
                    o.retain(|k, v| old.get(k) != Some(v));
                }
                app.bg(move |c, tx| {
                    let _ = tx.send(match c.put_settings(body) {
                        Ok(s) => {
                            let _ = tx.send(crate::app::Msg::ScanSettings(s));
                            crate::app::Msg::Done("Scan settings saved".into())
                        }
                        Err(e) => crate::app::Msg::Error(e),
                    });
                });
            }
        }
    }
    // a finished action clears app.dialog through Msg::Done; keep it open otherwise
    if !close && app.dialog.is_none() {
        app.dialog = Some(d);
    } else if close {
        app.dialog_error = None;
    }
}
