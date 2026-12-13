// The pure parts: severities and counts, finding filters (as API query and
// locally), verdict rules, trend math, CI gate. No network, all tested.
#![cfg_attr(not(feature = "gui"), allow(dead_code))]

use crate::api::{Finding, Repo, Week};
use serde_json::{Value, json};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub const ALL: [Severity; 5] = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" | "moderate" | "med" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" | "note" | "informational" => Some(Severity::Info),
            _ => None,
        }
    }

    /// unknown strings sort last, like info
    pub fn of(s: &str) -> Severity {
        Severity::parse(s).unwrap_or(Severity::Info)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Info",
        }
    }

    pub fn blocking(self) -> bool {
        matches!(self, Severity::Critical | Severity::High)
    }

    /// weight for "most affected" rankings
    pub fn weight(self) -> i64 {
        match self {
            Severity::Critical => 10,
            Severity::High => 5,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Counts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub info: i64,
}

impl Counts {
    pub fn of_repo(r: &Repo) -> Counts {
        Counts { critical: r.open_critical, high: r.open_high, medium: r.open_medium, low: r.open_low, info: r.open_info }
    }

    pub fn of_repos<'a>(repos: impl IntoIterator<Item = &'a Repo>) -> Counts {
        repos.into_iter().map(Counts::of_repo).fold(Counts::default(), |a, b| a.add(&b))
    }

    pub fn of_findings<'a>(fs: impl IntoIterator<Item = &'a Finding>) -> Counts {
        let mut c = Counts::default();
        for f in fs {
            *c.get_mut(Severity::of(&f.severity)) += 1;
        }
        c
    }

    pub fn add(&self, o: &Counts) -> Counts {
        Counts { critical: self.critical + o.critical, high: self.high + o.high, medium: self.medium + o.medium, low: self.low + o.low, info: self.info + o.info }
    }

    pub fn get(&self, s: Severity) -> i64 {
        match s {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }

    fn get_mut(&mut self, s: Severity) -> &mut i64 {
        match s {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Info => &mut self.info,
        }
    }

    /// the trends endpoint leaves info out, so the backlog does too
    pub fn backlog(&self) -> i64 {
        self.critical + self.high + self.medium + self.low
    }

    pub fn score(&self) -> i64 {
        Severity::ALL.iter().map(|s| s.weight() * self.get(*s)).sum()
    }

    /// "2 critical, 5 high" style, skipping zeros
    pub fn summary(&self) -> String {
        let parts: Vec<String> = Severity::ALL.iter().filter(|s| self.get(**s) > 0).map(|s| format!("{} {}", self.get(*s), s.as_str())).collect();
        if parts.is_empty() { "nothing open".into() } else { parts.join(", ") }
    }
}

/// repos by weighted open findings, worst first, repos with nothing open dropped
pub fn most_affected(repos: &[Repo], n: usize) -> Vec<(&Repo, Counts)> {
    let mut v: Vec<(&Repo, Counts)> = repos.iter().map(|r| (r, Counts::of_repo(r))).filter(|(_, c)| c.backlog() > 0).collect();
    v.sort_by(|a, b| b.1.score().cmp(&a.1.score()).then(b.1.backlog().cmp(&a.1.backlog())).then(a.0.full_name.cmp(&b.0.full_name)));
    v.truncate(n);
    v
}

// ---------- filters ----------

/// the filters of GET /v1/scan/findings (and /groups); empty = not set
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Query {
    pub repo_id: String,
    pub severity: String,
    /// open / fixed
    pub state: String,
    /// needs_review / real / false_positive / accepted
    pub review: String,
    /// Claude's verdict: real / false_positive / accepted / unsure / none
    pub ai: String,
    pub rule_id: String,
    pub tool: String,
    pub q: String,
}

impl Query {
    /// the default view: open findings nobody has judged yet
    pub fn inbox() -> Query {
        Query { state: "open".into(), review: "needs_review".into(), ..Default::default() }
    }

    fn pairs(&self) -> Vec<(&'static str, &str)> {
        [
            ("repo_id", self.repo_id.as_str()),
            ("severity", self.severity.as_str()),
            ("state", self.state.as_str()),
            ("review", self.review.as_str()),
            ("ai", self.ai.as_str()),
            ("rule_id", self.rule_id.as_str()),
            ("tool", self.tool.as_str()),
            ("q", self.q.trim()),
        ]
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .collect()
    }

    pub fn to_query(&self) -> String {
        self.pairs().iter().map(|(k, v)| format!("{k}={}", urlencoding::encode(v))).collect::<Vec<_>>().join("&")
    }

    /// the same filter as the `filter` object of the bulk verdict call
    pub fn to_filter(&self) -> Value {
        Value::Object(self.pairs().into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
    }

    /// does a finding pass? Used to drop rows locally after a verdict so the
    /// list doesn't need a full reload.
    pub fn matches(&self, f: &Finding) -> bool {
        let eq = |want: &str, have: &str| want.is_empty() || want.eq_ignore_ascii_case(have);
        let review_ok = match self.review.as_str() {
            "" => true,
            "needs_review" => f.verdict.is_empty(),
            r => f.verdict == r,
        };
        let ai_ok = match self.ai.as_str() {
            "" => true,
            "none" => f.ai_verdict.is_empty(),
            a => f.ai_verdict == a,
        };
        let state = if f.state.is_empty() { "open" } else { f.state.as_str() };
        let q = self.q.trim().to_lowercase();
        let text_ok = q.is_empty() || [&f.file_path, &f.message, &f.rule_id].iter().any(|t| t.to_lowercase().contains(&q));
        eq(&self.repo_id, &f.repo_id)
            && (self.severity.is_empty() || Severity::parse(&self.severity) == Some(Severity::of(&f.severity)))
            && eq(&self.state, state)
            && review_ok
            && ai_ok
            && eq(&self.rule_id, &f.rule_id)
            && eq(&self.tool, &f.tool)
            && text_ok
    }

    pub fn is_default(&self) -> bool {
        *self == Query::inbox()
    }
}

/// most severe first, then repo, file and line
pub fn sort_findings(fs: &mut [Finding]) {
    fs.sort_by(|a, b| {
        Severity::of(&a.severity)
            .cmp(&Severity::of(&b.severity))
            .then_with(|| a.repo_full_name.cmp(&b.repo_full_name))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
    });
}

// ---------- verdicts ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Real,
    FalsePositive,
    Accepted,
    Clear,
}

impl Verdict {
    pub const ALL: [Verdict; 4] = [Verdict::Real, Verdict::FalsePositive, Verdict::Accepted, Verdict::Clear];

    /// what the CLI accepts after --as
    pub fn parse(s: &str) -> Option<Verdict> {
        match s.trim().to_ascii_lowercase().replace(['-', ' ', '\''], "_").as_str() {
            "real" | "true_positive" | "tp" | "confirmed" => Some(Verdict::Real),
            "false_positive" | "fp" | "not_a_bug" => Some(Verdict::FalsePositive),
            "accepted" | "accept" | "wont_fix" | "won_t_fix" | "risk_accepted" => Some(Verdict::Accepted),
            "clear" | "none" | "null" | "reset" => Some(Verdict::Clear),
            _ => None,
        }
    }

    pub fn api(self) -> Option<&'static str> {
        match self {
            Verdict::Real => Some("real"),
            Verdict::FalsePositive => Some("false_positive"),
            Verdict::Accepted => Some("accepted"),
            Verdict::Clear => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Real => "Real",
            Verdict::FalsePositive => "False positive",
            Verdict::Accepted => "Accepted risk",
            Verdict::Clear => "Clear verdict",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Verdict::Real => "R",
            Verdict::FalsePositive => "F",
            Verdict::Accepted => "A",
            Verdict::Clear => "C",
        }
    }

    /// false_positive and accepted need a reason and a strong step-up
    pub fn dismisses(self) -> bool {
        matches!(self, Verdict::FalsePositive | Verdict::Accepted)
    }
}

/// human label for a verdict string coming from the API ("" = needs review)
pub fn verdict_label(v: &str) -> &'static str {
    match v {
        "" => "needs review",
        "real" => "real",
        "false_positive" => "false positive",
        "accepted" => "accepted",
        "unsure" => "unsure",
        _ => "other",
    }
}

pub fn is_secret(f: &Finding) -> bool {
    let c = f.category.to_ascii_lowercase();
    c.contains("secret") || f.tool.eq_ignore_ascii_case("gitleaks") || f.tool.eq_ignore_ascii_case("trufflehog")
}

/// "remember this dismissal" works on one rule in one repo, never on secrets
/// or critical/high findings. Returns (rule_id, repo_id) when allowed.
pub fn remember_scope(fs: &[&Finding], v: Verdict) -> Result<(String, String), &'static str> {
    if !v.dismisses() {
        return Err("only false positive and accepted can be remembered");
    }
    let Some(first) = fs.first() else { return Err("nothing selected") };
    if fs.iter().any(|f| f.rule_id != first.rule_id || f.repo_id != first.repo_id) {
        return Err("the selection spans more than one rule or repository");
    }
    if fs.iter().any(|f| Severity::of(&f.severity).blocking()) {
        return Err("critical and high findings are never auto-dismissed");
    }
    if fs.iter().any(|f| is_secret(f)) {
        return Err("secrets are never auto-dismissed");
    }
    Ok((first.rule_id.clone(), first.repo_id.clone()))
}

/// body for POST /v1/scan/findings/verdicts. With `remember` the ids are
/// replaced by a filter naming the rule and repo, which the API requires.
pub fn bulk_body(v: Verdict, reason: &str, ids: &[String], remember: Option<(&str, &str)>) -> Value {
    let mut b = json!({ "verdict": v.api() });
    if !reason.trim().is_empty() {
        b["reason"] = json!(reason.trim());
    }
    match remember {
        Some((rule, repo)) => {
            b["filter"] = json!({ "rule_id": rule, "repo_id": repo, "state": "open" });
            b["remember"] = json!(true);
        }
        None => b["ids"] = json!(ids),
    }
    b
}

/// the API takes at most 500 ids per call
pub fn id_batches(ids: &[String]) -> Vec<Vec<String>> {
    ids.chunks(500).map(|c| c.to_vec()).collect()
}

pub fn check_verdict(v: Verdict, reason: &str) -> Result<(), &'static str> {
    if v.dismisses() && reason.trim().is_empty() {
        Err("a false positive or accepted verdict needs a reason")
    } else {
        Ok(())
    }
}

// ---------- trends ----------

#[derive(Clone, Debug, PartialEq)]
pub struct WeekPoint {
    pub week: String,
    pub opened: i64,
    pub fixed: i64,
    /// open findings at the end of that week
    pub backlog: i64,
}

/// Rebuilds the backlog curve from weekly opened/fixed counts, walking back
/// from what is open now: backlog_before = backlog_after - opened + fixed.
/// (Dismissals also close findings and the API doesn't count them per week, so
/// older points can drift a bit; never below zero.)
pub fn backlog_series(weeks: &[Week], open_now: i64) -> Vec<WeekPoint> {
    let mut ws: Vec<&Week> = weeks.iter().collect();
    ws.sort_by(|a, b| a.week.cmp(&b.week));
    let mut out = vec![];
    let mut after = open_now;
    for w in ws.iter().rev() {
        out.push(WeekPoint { week: w.week.clone(), opened: w.opened, fixed: w.fixed, backlog: after.max(0) });
        after = after - w.opened + w.fixed;
    }
    out.reverse();
    out
}

/// "+12" / "-4" / "±0" for the change over the series
pub fn net_change(series: &[WeekPoint]) -> i64 {
    series.iter().map(|p| p.opened - p.fixed).sum()
}

pub fn fix_rate(opened: i64, fixed: i64) -> Option<f64> {
    (opened > 0).then(|| fixed as f64 / opened as f64)
}

// ---------- runs + CI gate ----------

pub fn run_finished(status: &str) -> bool {
    matches!(status, "succeeded" | "success" | "completed" | "complete" | "done" | "finished" | "failed" | "error" | "cancelled" | "canceled" | "skipped")
}

pub fn run_failed(status: &str) -> bool {
    matches!(status, "failed" | "error" | "cancelled" | "canceled")
}

/// open critical/high findings that weren't open before the scan (and that
/// nobody has dismissed in the meantime)
pub fn new_blocking<'a>(before: &HashSet<String>, after: &'a [Finding]) -> Vec<&'a Finding> {
    after
        .iter()
        .filter(|f| Severity::of(&f.severity).blocking() && !before.contains(&f.id))
        .filter(|f| !matches!(f.verdict.as_str(), "false_positive" | "accepted") && f.state != "fixed")
        .collect()
}

// ---------- links + text ----------

/// link to the line on GitHub; prefers the scanned commit over the branch
pub fn github_url(repo: &str, git_ref: &str, path: &str, line: Option<i64>) -> Option<String> {
    if repo.is_empty() || path.is_empty() {
        return None;
    }
    let r = if git_ref.is_empty() { "HEAD" } else { git_ref };
    let path: String = path.trim_start_matches("./").split('/').map(|p| urlencoding::encode(p).into_owned()).collect::<Vec<_>>().join("/");
    let anchor = line.filter(|l| *l > 0).map(|l| format!("#L{l}")).unwrap_or_default();
    Some(format!("https://github.com/{repo}/blob/{r}/{path}{anchor}"))
}

pub fn location(f: &Finding) -> String {
    match f.line {
        Some(l) if l > 0 => format!("{}:{l}", f.file_path),
        _ => f.file_path.clone(),
    }
}

/// "5m ago", "3h ago", "2d ago" from an RFC 3339 time
pub fn ago(ts: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    let Ok(t) = chrono::DateTime::parse_from_rfc3339(ts) else { return if ts.is_empty() { "never".into() } else { ts.into() } };
    let s = (now - t.with_timezone(&chrono::Utc)).num_seconds().max(0);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

/// repo by full name, short name or id
pub fn find_repo<'a>(repos: &'a [Repo], want: &str) -> Option<&'a Repo> {
    let w = want.trim();
    repos
        .iter()
        .find(|r| r.id == w || r.full_name.eq_ignore_ascii_case(w))
        .or_else(|| {
            let mut short = repos.iter().filter(|r| r.full_name.rsplit('/').next().is_some_and(|n| n.eq_ignore_ascii_case(w)));
            match (short.next(), short.next()) {
                (Some(r), None) => Some(r),
                _ => None,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, sev: &str, rule: &str, repo: &str) -> Finding {
        Finding { id: id.into(), severity: sev.into(), rule_id: rule.into(), repo_id: repo.into(), repo_full_name: format!("acme/{repo}"), file_path: "src/a.js".into(), ..Default::default() }
    }

    fn repo(name: &str, c: i64, h: i64, m: i64, l: i64) -> Repo {
        Repo { id: name.into(), full_name: format!("acme/{name}"), open_critical: c, open_high: h, open_medium: m, open_low: l, ..Default::default() }
    }

    #[test]
    fn severity_parse_and_order() {
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("moderate"), Some(Severity::Medium));
        assert_eq!(Severity::of("weird"), Severity::Info);
        assert!(Severity::Critical < Severity::Low);
        assert!(Severity::High.blocking() && !Severity::Medium.blocking());
    }

    #[test]
    fn counts_sum_and_score() {
        let rs = [repo("a", 1, 2, 3, 4), repo("b", 0, 1, 0, 0)];
        let c = Counts::of_repos(&rs);
        assert_eq!(c, Counts { critical: 1, high: 3, medium: 3, low: 4, info: 0 });
        assert_eq!(c.backlog(), 11);
        assert_eq!(c.score(), 10 + 15 + 6 + 4);
        assert_eq!(c.summary(), "1 critical, 3 high, 3 medium, 4 low");
        assert_eq!(Counts::default().summary(), "nothing open");
        let fs = [f("1", "high", "r", "a"), f("2", "high", "r", "a"), f("3", "info", "r", "a")];
        assert_eq!(Counts::of_findings(&fs).high, 2);
    }

    #[test]
    fn most_affected_ranks_by_weight() {
        let rs = [repo("many-lows", 0, 0, 0, 9), repo("one-crit", 1, 0, 0, 0), repo("clean", 0, 0, 0, 0)];
        let top = most_affected(&rs, 5);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].0.full_name, "acme/one-crit");
    }

    #[test]
    fn query_string_and_filter() {
        let mut q = Query::inbox();
        q.severity = "high".into();
        q.q = " eval( ".into();
        assert_eq!(q.to_query(), "severity=high&state=open&review=needs_review&q=eval%28");
        assert_eq!(q.to_filter()["severity"], "high");
        assert!(Query::inbox().is_default());
    }

    #[test]
    fn query_matches_locally() {
        let q = Query::inbox();
        let mut a = f("1", "high", "js/eval", "r");
        assert!(q.matches(&a));
        a.verdict = "false_positive".into();
        assert!(!q.matches(&a));
        let q2 = Query { review: "false_positive".into(), severity: "high".into(), q: "A.JS".into(), ..Default::default() };
        assert!(q2.matches(&a));
        let q3 = Query { ai: "none".into(), ..Default::default() };
        assert!(q3.matches(&a));
        a.state = "fixed".into();
        assert!(!Query::inbox().matches(&a));
    }

    #[test]
    fn sorting_puts_critical_first() {
        let mut v = vec![f("1", "low", "r", "a"), f("2", "critical", "r", "b"), f("3", "high", "r", "a")];
        sort_findings(&mut v);
        assert_eq!(v.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["2", "3", "1"]);
    }

    #[test]
    fn verdict_parsing() {
        assert_eq!(Verdict::parse("false-positive"), Some(Verdict::FalsePositive));
        assert_eq!(Verdict::parse("won't fix"), Some(Verdict::Accepted));
        assert_eq!(Verdict::parse("tp"), Some(Verdict::Real));
        assert_eq!(Verdict::parse("clear").unwrap().api(), None);
        assert_eq!(Verdict::parse("maybe"), None);
        assert!(check_verdict(Verdict::FalsePositive, " ").is_err());
        assert!(check_verdict(Verdict::Real, "").is_ok());
    }

    #[test]
    fn remember_rules() {
        let a = f("1", "medium", "js/xss", "r1");
        let b = f("2", "low", "js/xss", "r1");
        let c = f("3", "low", "js/other", "r1");
        let h = f("4", "high", "js/xss", "r1");
        assert_eq!(remember_scope(&[&a, &b], Verdict::FalsePositive), Ok(("js/xss".into(), "r1".into())));
        assert!(remember_scope(&[&a, &c], Verdict::FalsePositive).is_err());
        assert!(remember_scope(&[&a, &h], Verdict::Accepted).is_err());
        assert!(remember_scope(&[&a], Verdict::Real).is_err());
        let mut s = f("5", "low", "generic-api-key", "r1");
        s.category = "secret".into();
        assert!(remember_scope(&[&s], Verdict::FalsePositive).is_err());
    }

    #[test]
    fn bulk_bodies() {
        let ids = vec!["a".to_string(), "b".to_string()];
        let b = bulk_body(Verdict::FalsePositive, " test fixture ", &ids, None);
        assert_eq!(b["verdict"], "false_positive");
        assert_eq!(b["reason"], "test fixture");
        assert_eq!(b["ids"].as_array().unwrap().len(), 2);
        let r = bulk_body(Verdict::Accepted, "x", &ids, Some(("rule", "repo")));
        assert!(r.get("ids").is_none());
        assert_eq!(r["filter"]["rule_id"], "rule");
        assert_eq!(r["remember"], true);
        let c = bulk_body(Verdict::Clear, "", &ids, None);
        assert!(c["verdict"].is_null() && c.get("reason").is_none());
        let many: Vec<String> = (0..1201).map(|i| i.to_string()).collect();
        assert_eq!(id_batches(&many).iter().map(Vec::len).collect::<Vec<_>>(), [500, 500, 201]);
    }

    #[test]
    fn backlog_walks_back_from_now() {
        let weeks = vec![
            Week { week: "2026-11-30".into(), opened: 5, fixed: 2 },
            Week { week: "2026-11-23".into(), opened: 10, fixed: 0 },
            Week { week: "2026-12-07".into(), opened: 1, fixed: 6 },
        ];
        let s = backlog_series(&weeks, 20);
        assert_eq!(s.iter().map(|p| p.week.as_str()).collect::<Vec<_>>(), ["2026-11-23", "2026-11-30", "2026-12-07"]);
        // end of last week = now; before it 20 - 1 + 6 = 25; before that 25 - 5 + 2 = 22
        assert_eq!(s.iter().map(|p| p.backlog).collect::<Vec<_>>(), [22, 25, 20]);
        assert_eq!(net_change(&s), 8);
        assert_eq!(backlog_series(&weeks, 0)[0].backlog, 2);
        assert_eq!(fix_rate(0, 3), None);
        assert_eq!(fix_rate(4, 2), Some(0.5));
    }

    #[test]
    fn gate_finds_new_high() {
        let before: HashSet<String> = ["1".to_string()].into();
        let mut dismissed = f("4", "high", "r", "a");
        dismissed.verdict = "accepted".into();
        let after = [f("1", "critical", "r", "a"), f("2", "high", "r", "a"), f("3", "medium", "r", "a"), dismissed];
        let n = new_blocking(&before, &after);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].id, "2");
        assert!(run_finished("succeeded") && run_finished("failed") && !run_finished("running"));
        assert!(run_failed("error") && !run_failed("succeeded"));
    }

    #[test]
    fn github_links() {
        assert_eq!(github_url("acme/shop", "abc123", "./src/my file.js", Some(12)).unwrap(), "https://github.com/acme/shop/blob/abc123/src/my%20file.js#L12");
        assert_eq!(github_url("acme/shop", "", "a.txt", None).unwrap(), "https://github.com/acme/shop/blob/HEAD/a.txt");
        assert!(github_url("", "", "a", None).is_none());
    }

    #[test]
    fn ago_and_repo_lookup() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T12:00:00Z").unwrap().with_timezone(&chrono::Utc);
        assert_eq!(ago("2026-12-13T11:30:00Z", now), "30m ago");
        assert_eq!(ago("2026-12-10T12:00:00Z", now), "3d ago");
        assert_eq!(ago("", now), "never");
        let rs = [repo("shop-api", 0, 0, 0, 0), repo("web", 0, 0, 0, 0)];
        assert_eq!(find_repo(&rs, "shop-api").unwrap().full_name, "acme/shop-api");
        assert_eq!(find_repo(&rs, "ACME/web").unwrap().id, "web");
        assert!(find_repo(&rs, "nope").is_none());
    }
}
