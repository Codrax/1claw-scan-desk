use crate::api::{
    Client, Credentials, DismissalRule, Export, Finding, Findings, Group, Installation, Inventory, KeyKind, Link, Package, Repo, RepoPatch, Run, ScanSettings,
    Status, Trends, Upgrade,
};
use crate::config::{self, Settings};
use crate::theme::{self, Role, chip, dialog, field_label};
use crate::triage::{self, Query, Verdict};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum Page {
    Overview,
    Repos,
    Findings,
    Packages,
    Rules,
}

#[derive(Clone, Copy, PartialEq)]
pub enum PkgTab {
    Vulnerable,
    Upgrades,
    WhereUsed,
}

/// what a verdict applies to
#[derive(Clone)]
pub enum Target {
    Ids(Vec<String>),
    /// a rule group: the bulk call's filter, how many it covers, a label
    Filter(Value, i64, String),
}

pub enum Dialog {
    Verdict { target: Target, verdict: Verdict, reason: String, remember: bool, confirm: String },
    Export { repo_id: String, repo: String, kind: Export, path: String },
    DeleteRule { rule: DismissalRule },
    RemoveLink { link: Link },
    Settings { triage: crate::api::Triage, models: Vec<String> },
}

pub enum Msg {
    Connected(Result<(Client, Status), String>),
    Repos(Vec<Repo>),
    Installations(Vec<Installation>),
    Runs(Vec<Run>),
    Trends(Trends),
    TopRules(Vec<Group>),
    Groups(Vec<Group>),
    Findings(Findings, u64),
    Detail(Finding),
    Packages(Vec<Package>),
    Upgrades(Vec<Upgrade>),
    Inventory(Inventory, String),
    Rules(Vec<DismissalRule>),
    Links(Vec<Link>),
    ScanSettings(ScanSettings),
    RunQueued(Run, String),
    Verdicted { ids: Vec<String>, verdict: Option<String>, text: String },
    RepoSaved(Repo),
    /// a dialog's action went through
    Done(String),
    Info(String),
    Error(String),
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub at: Instant,
}

pub struct Account {
    pub open: bool,
    pub key: String,
    pub error: Option<String>,
    pub busy: bool,
}

pub struct App {
    pub settings: Settings,
    pub client: Option<Arc<Mutex<Client>>>,
    pub account: Account,
    pub tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub ctx: egui::Context,
    pub busy: usize,

    pub status: Option<Status>,
    pub repos: Vec<Repo>,
    pub installations: Vec<Installation>,
    pub runs: Vec<Run>,
    pub trends: Option<Trends>,
    pub top_rules: Vec<Group>,
    pub groups: Vec<Group>,
    pub findings: Vec<Finding>,
    pub total: i64,
    pub packages: Vec<Package>,
    pub upgrades: Vec<Upgrade>,
    pub inventory: Option<(Inventory, String)>,
    pub rules: Vec<DismissalRule>,
    pub links: Vec<Link>,
    pub scan_settings: Option<ScanSettings>,

    pub page: Page,
    pub pkg_tab: PkgTab,
    pub by_rule: bool,
    pub query: Query,
    seq: u64,
    pub selected: BTreeSet<String>,
    /// the finding shown in the detail pane
    pub cursor: Option<String>,
    pub scroll_to_cursor: bool,
    pub detail: Option<Finding>,
    pub repo_sel: Option<String>,
    pub repo_draft: Option<Repo>,
    pub inv_query: String,
    /// run ids queued from here, so we can say when they finish
    pub watching: HashSet<String>,
    last_poll: Instant,
    pub dialog: Option<Dialog>,
    pub dialog_error: Option<String>,
    pub toast: Option<Toast>,
    sized: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let settings = Settings::load();
        theme::apply(&cc.egui_ctx, settings.seed, settings.dark);
        let (tx, rx) = channel();
        let query = Query::inbox();
        let mut app = Self {
            settings,
            client: None,
            account: Account { open: false, key: String::new(), error: None, busy: false },
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
            busy: 0,
            status: None,
            repos: vec![],
            installations: vec![],
            runs: vec![],
            trends: None,
            top_rules: vec![],
            groups: vec![],
            findings: vec![],
            total: 0,
            packages: vec![],
            upgrades: vec![],
            inventory: None,
            rules: vec![],
            links: vec![],
            scan_settings: None,
            page: Page::Overview,
            pkg_tab: PkgTab::Vulnerable,
            by_rule: false,
            query,
            seq: 0,
            selected: BTreeSet::new(),
            cursor: None,
            scroll_to_cursor: false,
            detail: None,
            repo_sel: None,
            repo_draft: None,
            inv_query: String::new(),
            watching: HashSet::new(),
            last_poll: Instant::now(),
            dialog: None,
            dialog_error: None,
            toast: None,
            sized: false,
        };
        let env_key = std::env::var("ONECLAW_API_KEY").ok().filter(|k| !k.trim().is_empty());
        match env_key.or_else(|| (app.settings.remember && !app.settings.api_key.is_empty()).then(|| app.settings.api_key.clone())) {
            Some(k) => app.connect(k, false),
            None => app.account.open = true,
        }
        app
    }

    pub fn info(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: false, at: Instant::now() });
    }

    pub fn error(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: true, at: Instant::now() });
    }

    pub fn repo(&self, id: &str) -> Option<&Repo> {
        self.repos.iter().find(|r| r.id == id)
    }

    pub fn repo_name(&self, id: &str) -> String {
        self.repo(id).map(|r| r.full_name.clone()).unwrap_or_default()
    }

    pub fn connect(&mut self, key: String, from_form: bool) {
        if from_form {
            self.settings.api_key = if self.settings.remember { key.trim().to_string() } else { String::new() };
            self.settings.save();
        }
        self.account.busy = true;
        self.account.error = None;
        let creds = Credentials {
            base_url: self.settings.base_url(),
            kind: if key.trim().starts_with("ocv_") { KeyKind::Agent } else { self.settings.kind },
            api_key: key.trim().to_string(),
        };
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(creds);
            let r = c.login().and_then(|_| c.status());
            let _ = tx.send(Msg::Connected(r.map(|s| (c, s))));
            ctx.request_repaint();
        });
    }

    pub fn bg(&mut self, f: impl FnOnce(&mut Client, &Sender<Msg>) + Send + 'static) {
        let Some(c) = self.client.clone() else { return };
        self.busy += 1;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            f(&mut c.lock().unwrap(), &tx);
            let _ = tx.send(Msg::Info(String::new()));
            ctx.request_repaint();
        });
    }

    /// everything, after connecting or on Reload
    pub fn load_all(&mut self) {
        self.bg(|c, tx| {
            let send = |m| {
                let _ = tx.send(m);
            };
            match c.repos() {
                Ok(r) => send(Msg::Repos(r)),
                Err(e) => send(Msg::Error(format!("couldn't load repositories: {e}"))),
            }
            if let Ok(r) = c.runs(None, 60) {
                send(Msg::Runs(r));
            }
            if let Ok(t) = c.trends(None) {
                send(Msg::Trends(t));
            }
            if let Ok(g) = c.groups("state=open&limit=8") {
                send(Msg::TopRules(g));
            }
            if let Ok(i) = c.installations() {
                send(Msg::Installations(i));
            }
            if let Ok(r) = c.dismissal_rules() {
                send(Msg::Rules(r));
            }
            if let Ok(p) = c.packages() {
                send(Msg::Packages(p));
            }
            if let Ok(u) = c.upgrades(None) {
                send(Msg::Upgrades(u));
            }
            if let Ok(l) = c.links(None) {
                send(Msg::Links(l));
            }
            // owner/admin only, fine if it fails
            if let Ok(s) = c.settings() {
                send(Msg::ScanSettings(s));
            }
        });
        self.load_findings();
    }

    /// the findings list (and rule groups) for the current filters
    pub fn load_findings(&mut self) {
        self.seq += 1;
        let (seq, q) = (self.seq, self.query.to_query());
        self.bg(move |c, tx| {
            match c.findings(&format!("{q}{}limit=500", if q.is_empty() { "" } else { "&" })) {
                Ok(f) => {
                    let _ = tx.send(Msg::Findings(f, seq));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("couldn't load findings: {e}")));
                }
            }
            if let Ok(g) = c.groups(&q) {
                let _ = tx.send(Msg::Groups(g));
            }
        });
    }

    pub fn set_query(&mut self, q: Query) {
        if q != self.query {
            self.query = q;
            self.selected.clear();
            self.load_findings();
        }
    }

    /// jump to the findings list with a filter (from the overview, repos, ...)
    pub fn show_findings(&mut self, f: impl FnOnce(&mut Query)) {
        let mut q = Query::inbox();
        f(&mut q);
        self.by_rule = false;
        self.page = Page::Findings;
        self.set_query(q);
    }

    pub fn open_finding(&mut self, id: &str) {
        if self.cursor.as_deref() == Some(id) {
            return;
        }
        self.cursor = Some(id.to_string());
        self.detail = self.findings.iter().find(|f| f.id == id).cloned();
        let id = id.to_string();
        // the list may leave out the snippet, the single finding has it
        self.bg(move |c, tx| {
            if let Ok(f) = c.finding(&id) {
                let _ = tx.send(Msg::Detail(f));
            }
        });
    }

    pub fn scan_now(&mut self, repo_id: &str) {
        let (id, name) = (repo_id.to_string(), self.repo_name(repo_id));
        self.bg(move |c, tx| {
            let _ = tx.send(match c.queue_run(&id) {
                Ok(r) => Msg::RunQueued(r, name),
                Err(e) => Msg::Error(format!("couldn't queue a scan: {e}")),
            });
            if let Ok(r) = c.runs(None, 60) {
                let _ = tx.send(Msg::Runs(r));
            }
        });
    }

    pub fn active_run(&self, repo_id: &str) -> Option<&Run> {
        self.runs.iter().find(|r| r.repo_id == repo_id && !r.status.is_empty() && !triage::run_finished(&r.status))
    }

    /// while a run is queued or running, ask for the run list every few seconds
    fn poll(&mut self) {
        let pending = self.runs.iter().any(|r| !triage::run_finished(&r.status));
        if !pending || self.client.is_none() {
            return;
        }
        self.ctx.request_repaint_after(Duration::from_millis(500));
        if self.last_poll.elapsed() < Duration::from_secs(3) || self.busy > 0 {
            return;
        }
        self.last_poll = Instant::now();
        self.bg(|c, tx| {
            if let Ok(r) = c.runs(None, 60) {
                let _ = tx.send(Msg::Runs(r));
            }
        });
    }

    fn runs_arrived(&mut self, runs: Vec<Run>) {
        let finished: Vec<Run> = runs.iter().filter(|r| self.watching.contains(&r.id) && triage::run_finished(&r.status)).cloned().collect();
        self.runs = runs;
        if finished.is_empty() {
            return;
        }
        for r in &finished {
            self.watching.remove(&r.id);
        }
        let r = &finished[0];
        let name = if r.repo_full_name.is_empty() { self.repo_name(&r.repo_id) } else { r.repo_full_name.clone() };
        if triage::run_failed(&r.status) {
            self.error(format!("{name}: scan {}{}", r.status, if r.error.is_empty() { String::new() } else { format!(" ({})", r.error) }));
        } else {
            self.info(format!("{name}: scan done · {} new, {} fixed", r.counts.new, r.counts.fixed));
        }
        // counts, trend and the list all changed
        self.bg(|c, tx| {
            if let Ok(r) = c.repos() {
                let _ = tx.send(Msg::Repos(r));
            }
            if let Ok(t) = c.trends(None) {
                let _ = tx.send(Msg::Trends(t));
            }
            if let Ok(g) = c.groups("state=open&limit=8") {
                let _ = tx.send(Msg::TopRules(g));
            }
        });
        self.load_findings();
    }

    /// open the verdict dialog for the selection (or the finding under the cursor)
    pub fn ask_verdict(&mut self, v: Verdict) {
        let ids: Vec<String> = if self.selected.is_empty() { self.cursor.iter().cloned().collect() } else { self.selected.iter().cloned().collect() };
        if ids.is_empty() {
            return;
        }
        if v == Verdict::Real || v == Verdict::Clear {
            // no reason or step-up needed, skip the dialog
            self.send_verdict(Target::Ids(ids), v, String::new(), false, String::new());
            return;
        }
        self.dialog_error = None;
        self.dialog = Some(Dialog::Verdict { target: Target::Ids(ids), verdict: v, reason: String::new(), remember: false, confirm: String::new() });
    }

    pub fn ask_group_verdict(&mut self, g: &Group) {
        let mut q = self.query.clone();
        q.rule_id = g.rule_id.clone();
        q.severity = g.severity.clone();
        let label = format!("{} ({})", g.rule_id, g.severity);
        self.dialog_error = None;
        self.dialog = Some(Dialog::Verdict { target: Target::Filter(q.to_filter(), g.count, label), verdict: Verdict::FalsePositive, reason: String::new(), remember: false, confirm: String::new() });
    }

    pub fn send_verdict(&mut self, target: Target, v: Verdict, reason: String, remember: bool, confirm: String) {
        let scope = match &target {
            Target::Ids(ids) if remember => {
                let fs: Vec<&Finding> = self.findings.iter().filter(|f| ids.contains(&f.id)).collect();
                triage::remember_scope(&fs, v).ok()
            }
            _ => None,
        };
        let confirm = (!confirm.trim().is_empty()).then(|| confirm.trim().to_string());
        self.bg(move |c, tx| {
            let label = v.label().to_lowercase();
            let r: Result<(Vec<String>, String), String> = (|| match target {
                Target::Ids(ids) if ids.len() == 1 && scope.is_none() => {
                    c.verdict(&ids[0], v.api(), &reason, confirm.as_deref())?;
                    Ok((ids, format!("Marked {label}")))
                }
                Target::Ids(ids) => {
                    if let Some((rule, repo)) = &scope {
                        let (n, rem) = c.verdicts(&triage::bulk_body(v, &reason, &[], Some((rule, repo))), confirm.as_deref())?;
                        return Ok((ids, format!("{n} marked {label}{}", if rem { " · new ones will be too" } else { "" })));
                    }
                    let mut n = 0;
                    for b in triage::id_batches(&ids) {
                        n += c.verdicts(&triage::bulk_body(v, &reason, &b, None), confirm.as_deref())?.0;
                    }
                    Ok((ids, format!("{n} marked {label}")))
                }
                Target::Filter(filter, _, name) => {
                    let mut body = triage::bulk_body(v, &reason, &[], None);
                    body.as_object_mut().map(|o| o.remove("ids"));
                    body["filter"] = filter;
                    let (n, _) = c.verdicts(&body, confirm.as_deref())?;
                    Ok((vec![], format!("{n} findings of {name} marked {label}")))
                }
            })();
            let _ = tx.send(match r {
                Ok((ids, text)) => Msg::Verdicted { ids, verdict: v.api().map(str::to_string), text },
                Err(e) => Msg::Error(if e.starts_with("403") { format!("{e} (dismissals need a step-up: a re-auth token or your password)") } else { e }),
            });
        });
    }

    pub fn save_repo(&mut self) {
        let (Some(d), Some(orig)) = (self.repo_draft.clone(), self.repo_sel.as_deref().and_then(|id| self.repo(id)).cloned()) else { return };
        let p = RepoPatch {
            enabled: (d.enabled != orig.enabled).then_some(d.enabled),
            schedule: (d.schedule != orig.schedule).then(|| d.schedule.clone()),
            schedule_every_days: (d.schedule == "custom" && d.schedule_every_days != orig.schedule_every_days).then_some(d.schedule_every_days.max(1)),
            scan_on_push: (d.scan_on_push != orig.scan_on_push).then_some(d.scan_on_push),
            pr_checks: (d.pr_checks != orig.pr_checks).then_some(d.pr_checks),
            private_triage: (d.private_triage != orig.private_triage).then_some(d.private_triage),
        };
        if p.is_empty() {
            return;
        }
        let id = orig.id.clone();
        self.bg(move |c, tx| {
            let _ = tx.send(match c.patch_repo(&id, &p) {
                Ok(r) => Msg::RepoSaved(r),
                Err(e) => Msg::Error(format!("couldn't save: {e}")),
            });
        });
    }

    pub fn search_inventory(&mut self) {
        let q = self.inv_query.trim().to_string();
        if q.chars().count() < 2 {
            self.info("Type at least two characters");
            return;
        }
        self.bg(move |c, tx| {
            let _ = tx.send(match c.inventory(&q) {
                Ok(i) => Msg::Inventory(i, q),
                Err(e) => Msg::Error(e),
            });
        });
    }

    pub fn export(&mut self, repo_id: String, kind: Export, path: String) {
        self.bg(move |c, tx| {
            let r = c.export(&repo_id, kind).and_then(|text| {
                let p = config::expand(&path);
                if let Some(dir) = p.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                std::fs::write(&p, text.as_bytes()).map_err(|e| format!("{}: {e}", config::tilde(&p)))?;
                Ok(format!("Saved {} ({} KB)", config::tilde(&p), text.len().div_ceil(1024)))
            });
            let _ = tx.send(match r {
                Ok(t) => Msg::Done(t),
                Err(e) => Msg::Error(e),
            });
        });
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Connected(Ok((client, status))) => {
                self.client = Some(Arc::new(Mutex::new(client)));
                self.account = Account { open: false, key: String::new(), error: None, busy: false };
                if !status.enabled {
                    self.error("1Claw Scan isn't enabled for this organization yet");
                }
                self.status = Some(status);
                self.load_all();
            }
            Msg::Connected(Err(e)) => {
                self.account.busy = false;
                self.account.error = Some(if e.starts_with("403") { "1Claw Scan is in beta and this account isn't on it (403)".into() } else { e });
                self.account.open = true;
            }
            Msg::Repos(r) => {
                self.repos = r;
                self.repos.sort_by(|a, b| triage::Counts::of_repo(b).score().cmp(&triage::Counts::of_repo(a).score()).then(a.full_name.cmp(&b.full_name)));
                if self.repo_sel.is_none() {
                    self.repo_sel = self.repos.first().map(|r| r.id.clone());
                }
                self.repo_draft = self.repo_sel.as_deref().and_then(|id| self.repo(id)).cloned();
            }
            Msg::Installations(i) => self.installations = i,
            Msg::Runs(r) => self.runs_arrived(r),
            Msg::Trends(t) => self.trends = Some(t),
            Msg::TopRules(g) => self.top_rules = g,
            Msg::Groups(g) => self.groups = g,
            Msg::Findings(f, seq) => {
                if seq != self.seq {
                    return;
                }
                self.findings = f.findings;
                self.total = f.total;
                triage::sort_findings(&mut self.findings);
                self.selected.retain(|id| self.findings.iter().any(|f| &f.id == id));
                let keep = self.cursor.as_ref().is_some_and(|c| self.findings.iter().any(|f| &f.id == c));
                if !keep {
                    self.cursor = None;
                    self.detail = None;
                    if let Some(id) = self.findings.first().map(|f| f.id.clone()) {
                        self.open_finding(&id);
                    }
                }
            }
            Msg::Detail(f) => {
                if self.cursor.as_deref() == Some(f.id.as_str()) {
                    self.detail = Some(f);
                }
            }
            Msg::Packages(p) => self.packages = p,
            Msg::Upgrades(u) => self.upgrades = u,
            Msg::Inventory(i, q) => self.inventory = Some((i, q)),
            Msg::Rules(r) => self.rules = r,
            Msg::Links(l) => self.links = l,
            Msg::ScanSettings(s) => self.scan_settings = Some(s),
            Msg::RunQueued(r, name) => {
                if !r.id.is_empty() {
                    self.watching.insert(r.id.clone());
                }
                self.last_poll = Instant::now();
                self.info(format!("Scan of {name} queued"));
            }
            Msg::Verdicted { ids, verdict, text } => {
                self.dialog = None;
                self.dialog_error = None;
                self.info(text);
                // update in place, then drop what no longer matches the filter
                let idx = self.cursor.as_ref().and_then(|c| self.findings.iter().position(|f| &f.id == c));
                for f in self.findings.iter_mut().filter(|f| ids.contains(&f.id)) {
                    f.verdict = verdict.clone().unwrap_or_default();
                }
                let q = self.query.clone();
                let before = self.findings.len();
                self.findings.retain(|f| q.matches(f));
                self.total -= (before - self.findings.len()) as i64;
                self.selected.clear();
                if let Some(d) = self.detail.as_mut().filter(|d| ids.contains(&d.id)) {
                    d.verdict = verdict.unwrap_or_default();
                }
                // keep the cursor where it was so triage can go on with the next row
                if let Some(i) = idx
                    && !self.cursor.as_ref().is_some_and(|c| self.findings.iter().any(|f| &f.id == c))
                {
                    self.cursor = None;
                    if let Some(id) = self.findings.get(i.min(self.findings.len().saturating_sub(1))).map(|f| f.id.clone()) {
                        self.open_finding(&id);
                        self.scroll_to_cursor = true;
                    } else {
                        self.detail = None;
                    }
                }
                if ids.is_empty() {
                    self.load_findings();
                }
                self.bg(|c, tx| {
                    if let Ok(r) = c.repos() {
                        let _ = tx.send(Msg::Repos(r));
                    }
                    if let Ok(g) = c.groups("state=open&limit=8") {
                        let _ = tx.send(Msg::TopRules(g));
                    }
                    if let Ok(r) = c.dismissal_rules() {
                        let _ = tx.send(Msg::Rules(r));
                    }
                });
            }
            Msg::RepoSaved(r) => {
                self.info(format!("Saved {}", r.full_name));
                // the PATCH answer may leave out the counts, keep ours
                if let Some(old) = self.repos.iter_mut().find(|x| x.id == r.id) {
                    let counts = (old.open_critical, old.open_high, old.open_medium, old.open_low, old.open_info);
                    *old = Repo { open_critical: counts.0, open_high: counts.1, open_medium: counts.2, open_low: counts.3, open_info: counts.4, ..r };
                    self.repo_draft = Some(old.clone());
                }
            }
            Msg::Done(t) => {
                self.dialog = None;
                self.dialog_error = None;
                self.info(t);
            }
            Msg::Info(s) if s.is_empty() => self.busy = self.busy.saturating_sub(1),
            Msg::Info(s) => self.info(s),
            Msg::Error(e) => {
                if self.dialog.is_some() {
                    self.dialog_error = Some(e);
                } else {
                    self.error(e);
                }
            }
        }
    }

    // --- chrome ---

    fn top_bar(&mut self, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        egui::TopBottomPanel::top("top")
            .show_separator_line(false)
            .exact_height(60.0)
            .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(16, 0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    theme::icon_tile(ui, &sc, "🛡", 36.0);
                    ui.label(RichText::new("Scan Desk").size(19.0).color(sc.on_surface));
                    ui.label(RichText::new("for 1Claw").color(sc.on_surface_variant));
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button(RichText::new("🎨").size(16.0).color(sc.on_surface_variant), |ui| self.palette_menu(ui, ctx));
                        if self.client.is_some() {
                            let b = egui::Button::new(RichText::new("✔  1Claw connected").color(sc.on_success_container))
                                .fill(sc.success_container)
                                .corner_radius(CornerRadius::same(18))
                                .min_size(egui::vec2(0.0, 34.0));
                            if ui.add(b).clicked() {
                                self.account.open = true;
                            }
                            if ui.add(sc.text_button("⟳ Reload", sc.primary)).on_hover_text("Fetch everything again").clicked() {
                                self.load_all();
                            }
                            if let Some(s) = self.scan_settings.clone()
                                && ui.add(sc.text_button("⚙ Scan settings", sc.primary)).on_hover_text("How Claude reviews findings (owner/admin)").clicked()
                            {
                                self.dialog_error = None;
                                self.dialog = Some(Dialog::Settings { triage: s.triage, models: s.triage_models });
                            }
                        } else if ui.add(sc.filled("🔑  Connect 1Claw").min_size(egui::vec2(0.0, 36.0))).clicked() {
                            self.account.open = true;
                        }
                        if self.busy > 0 || self.account.busy {
                            ui.add(egui::Spinner::new().color(sc.primary));
                        }
                    });
                });
            });
    }

    fn palette_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        ui.label(RichText::new("Color").small().color(sc.on_surface_variant));
        let default = Settings::default().seed;
        ui.horizontal(|ui| {
            let mut seeds: Vec<([u8; 3], &str)> = vec![(default, "Deep orange")];
            seeds.extend(theme::SEEDS.iter().filter(|(s, _)| *s != default).cloned());
            for (seed, name) in seeds {
                let c = Color32::from_rgb(seed[0], seed[1], seed[2]);
                if theme::swatch(ui, c, seed == self.settings.seed, sc.on_surface).on_hover_text(name).clicked() {
                    self.settings.seed = seed;
                    theme::apply(ctx, self.settings.seed, self.settings.dark);
                    self.settings.save();
                }
            }
        });
        ui.horizontal(|ui| {
            for (dark, lab) in [(false, "☀ Light"), (true, "🌙 Dark")] {
                if ui.selectable_label(self.settings.dark == dark, lab).clicked() {
                    self.settings.dark = dark;
                    theme::apply(ctx, self.settings.seed, dark);
                    self.settings.save();
                }
            }
        });
    }

    fn account_dialog(&mut self, ctx: &egui::Context) {
        if !self.account.open {
            return;
        }
        let sc = theme::scheme(ctx);
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut go = None;
        let mut disconnect = false;
        dialog(ctx, "1Claw account", |ui| {
            ui.set_width(430.0);
            if self.client.is_some() {
                ui.horizontal(|ui| {
                    chip(ui, &sc, "connected", Role::Success);
                    let gh = self.status.as_ref().is_some_and(|s| s.github_configured);
                    ui.label(RichText::new(format!("{} repositories · {} GitHub orgs", self.repos.len(), self.installations.len())).color(sc.on_surface_variant));
                    if !gh {
                        chip(ui, &sc, "GitHub not set up", Role::Error);
                    }
                });
                ui.add_space(14.0);
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(sc.filled("Done")).clicked() {
                        close = true;
                    }
                    if ui.add(sc.text_button("Disconnect", sc.error)).clicked() {
                        disconnect = true;
                    }
                });
                return;
            }
            ui.label(RichText::new("Scan Desk reads your 1Claw Scan findings and records verdicts with a 1Claw API key.").color(sc.on_surface_variant));
            ui.add_space(10.0);
            field_label(ui, &sc, "API key");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.account.key)
                    .password(true)
                    .hint_text("1ck_...")
                    .margin(Margin::symmetric(14, 10))
                    .desired_width(f32::INFINITY),
            );
            ui.checkbox(&mut self.settings.remember, "Remember me")
                .on_hover_text("Keeps the key in the settings file (plain text, readable only by you). The CLI uses it too.");
            egui::CollapsingHeader::new(RichText::new("Advanced").color(sc.on_surface_variant)).show(ui, |ui| {
                field_label(ui, &sc, "API base URL");
                ui.add(egui::TextEdit::singleline(&mut self.settings.base_url).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
            });
            if let Some(e) = &self.account.error {
                ui.add_space(6.0);
                egui::Frame::new().fill(sc.error_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("⚠ {e}")).color(sc.on_error_container));
                });
            }
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ok = !self.account.key.trim().is_empty() && !self.account.busy;
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(ok, sc.filled(if self.account.busy { "Connecting..." } else { "Connect" })).clicked() || enter) && ok {
                    go = Some(self.account.key.clone());
                }
                if ui.add(sc.text_button("Not now", sc.primary)).clicked() {
                    close = true;
                }
            });
        });
        if let Some(k) = go {
            self.connect(k, true);
        }
        if disconnect {
            self.client = None;
            self.repos.clear();
            self.findings.clear();
            self.runs.clear();
            self.detail = None;
            self.settings.api_key.clear();
            self.settings.save();
        }
        if close {
            self.account.open = false;
            self.settings.save();
        }
    }

    fn snackbar(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else { return };
        if t.at.elapsed() >= Duration::from_secs(if t.error { 8 } else { 5 }) {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let sc = theme::scheme(ctx);
        let (bg, fg) = if t.error { (sc.error_container, sc.on_error_container) } else { (sc.on_surface, sc.surface) };
        let mut dismiss = false;
        egui::Area::new(egui::Id::new("snackbar"))
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(16, 12)).shadow(ctx.style().visuals.popup_shadow).show(ui, |ui| {
                    ui.set_max_width(620.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&t.text).color(fg));
                        ui.add_space(12.0);
                        if ui.add(sc.text_button("Dismiss", if t.error { sc.error } else { sc.primary_container })).clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        if dismiss {
            self.toast = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        if !self.sized {
            self.sized = true;
            let r = ctx.screen_rect();
            if r.width() < 800.0 || r.height() < 500.0 {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1240.0, 780.0)));
            }
        }
        self.poll();

        self.top_bar(ctx);
        crate::ui::show(self, ctx);
        crate::ui::dialogs(self, ctx);
        self.account_dialog(ctx);
        self.snackbar(ctx);
    }
}
