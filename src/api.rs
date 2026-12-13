// Blocking client for the 1Claw Scan endpoints (/v1/scan/*).
//
// The spec only documents some response bodies (groups, trends, packages,
// upgrades, inventory, dismissal rules, links). Repos, runs, findings and
// installations are parsed leniently: every field has a default and the
// list wrappers accept a couple of likely key names.
#![allow(dead_code)]

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub const DEFAULT_BASE_URL: &str = "https://api.1claw.co";
/// where a GitHub org gets connected (needs a browser + GitHub OAuth)
pub const CONNECT_URL: &str = "https://1claw.co/scan";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum KeyKind {
    User,
    Agent,
}

#[derive(Clone, Debug)]
pub struct Credentials {
    pub base_url: String,
    pub kind: KeyKind,
    pub api_key: String,
}

/// null -> default, for fields the server may send as null
fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Status {
    pub enabled: bool,
    pub github_configured: bool,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default, PartialEq)]
#[serde(default)]
pub struct Triage {
    pub enabled: bool,
    pub model: String,
    pub dependencies: String,
    pub group_by_rule: bool,
    pub reask_unsure: String,
    pub max_per_run: i64,
    pub secrets: bool,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct ScanSettings {
    pub triage: Triage,
    pub triage_models: Vec<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Installation {
    pub id: String,
    #[serde(alias = "account", alias = "login", alias = "org")]
    pub account_login: String,
    pub account_type: String,
    #[serde(alias = "kind")]
    pub app: String,
    #[serde(alias = "repos")]
    pub repo_count: i64,
    pub created_at: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Repo {
    #[serde(alias = "repo_id")]
    pub id: String,
    #[serde(alias = "name")]
    pub full_name: String,
    #[serde(deserialize_with = "nullable")]
    pub default_branch: String,
    pub private: bool,
    pub enabled: bool,
    #[serde(deserialize_with = "nullable")]
    pub schedule: String,
    #[serde(deserialize_with = "nullable")]
    pub schedule_every_days: i64,
    pub scan_on_push: bool,
    pub pr_checks: bool,
    pub private_triage: bool,
    pub open_critical: i64,
    pub open_high: i64,
    pub open_medium: i64,
    pub open_low: i64,
    pub open_info: i64,
    #[serde(deserialize_with = "nullable")]
    pub last_scanned_at: String,
    #[serde(deserialize_with = "nullable")]
    pub html_url: String,
    #[serde(deserialize_with = "nullable")]
    pub installation_id: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct RunCounts {
    pub new: i64,
    pub fixed: i64,
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    pub triage: Value,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Run {
    pub id: String,
    pub repo_id: String,
    #[serde(deserialize_with = "nullable")]
    pub repo_full_name: String,
    #[serde(alias = "state")]
    pub status: String,
    #[serde(deserialize_with = "nullable")]
    pub trigger: String,
    #[serde(deserialize_with = "nullable")]
    pub pr_number: i64,
    #[serde(deserialize_with = "nullable")]
    pub commit_sha: String,
    #[serde(deserialize_with = "nullable")]
    pub created_at: String,
    #[serde(deserialize_with = "nullable")]
    pub started_at: String,
    #[serde(deserialize_with = "nullable")]
    pub finished_at: String,
    #[serde(deserialize_with = "nullable")]
    pub error: String,
    #[serde(deserialize_with = "nullable")]
    pub counts: RunCounts,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub repo_id: String,
    #[serde(deserialize_with = "nullable")]
    pub repo_full_name: String,
    #[serde(deserialize_with = "nullable")]
    pub tool: String,
    #[serde(deserialize_with = "nullable")]
    pub rule_id: String,
    #[serde(deserialize_with = "nullable")]
    pub severity: String,
    #[serde(deserialize_with = "nullable")]
    pub category: String,
    #[serde(deserialize_with = "nullable")]
    pub file_path: String,
    pub line: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    pub message: String,
    /// longer rule text, when the scanner has one
    #[serde(deserialize_with = "nullable", alias = "rule_description", alias = "help")]
    pub description: String,
    #[serde(deserialize_with = "nullable")]
    pub snippet: String,
    #[serde(deserialize_with = "nullable")]
    pub package: String,
    #[serde(deserialize_with = "nullable")]
    pub installed_version: String,
    #[serde(deserialize_with = "nullable")]
    pub fixed_version: String,
    #[serde(deserialize_with = "nullable")]
    pub advisory_id: String,
    #[serde(deserialize_with = "nullable")]
    pub ai_verdict: String,
    #[serde(deserialize_with = "nullable")]
    pub ai_reason: String,
    /// a person's verdict: real / false_positive / accepted, empty = needs review
    #[serde(deserialize_with = "nullable", alias = "review", alias = "human_verdict")]
    pub verdict: String,
    #[serde(deserialize_with = "nullable", alias = "verdict_reason")]
    pub reason: String,
    #[serde(deserialize_with = "nullable", alias = "status")]
    pub state: String,
    #[serde(deserialize_with = "nullable", alias = "created_at")]
    pub first_seen_at: String,
    #[serde(deserialize_with = "nullable")]
    pub commit_sha: String,
    #[serde(deserialize_with = "nullable")]
    pub html_url: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Findings {
    pub findings: Vec<Finding>,
    pub total: i64,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Group {
    pub tool: String,
    pub rule_id: String,
    pub severity: String,
    pub category: String,
    pub message: String,
    pub count: i64,
    pub repos: i64,
    pub files: i64,
    pub ai_real: i64,
    pub ai_false_positive: i64,
    pub ai_accepted: i64,
    pub ai_unsure: i64,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Upgrade {
    pub repo_id: String,
    pub repo_full_name: String,
    pub file_path: String,
    pub package: String,
    pub installed_version: String,
    pub upgrade_to: Option<String>,
    pub findings: i64,
    pub critical: i64,
    pub high: i64,
    pub no_fix: i64,
    pub severity: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Package {
    pub package: String,
    pub repos: Vec<String>,
    pub repo_count: i64,
    pub installed_versions: Vec<String>,
    pub upgrade_to: Option<String>,
    pub findings: i64,
    pub critical: i64,
    pub high: i64,
    pub no_fix: i64,
    pub severity: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
#[serde(default)]
pub struct InventoryRow {
    pub package: String,
    pub ecosystem: String,
    pub version: String,
    pub repo_id: String,
    pub repo: String,
    pub file_path: String,
    pub license: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Inventory {
    pub truncated: bool,
    pub packages: Vec<InventoryRow>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct TrendTotals {
    pub opened_7d: i64,
    pub fixed_7d: i64,
    pub opened_30d: i64,
    pub fixed_30d: i64,
    pub median_days_to_fix_high: Option<f64>,
    pub open_high: i64,
    pub open_high_over_30d: i64,
    pub oldest_open_high_days: Option<f64>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Week {
    pub week: String,
    pub opened: i64,
    pub fixed: i64,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Trends {
    pub totals: TrendTotals,
    pub weeks: Vec<Week>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct DismissalRule {
    pub id: String,
    pub repo_id: String,
    pub repo_full_name: String,
    pub tool: String,
    pub rule_id: String,
    pub verdict: String,
    pub reason: String,
    pub created_by: String,
    pub created_at: String,
    pub applied_count: i64,
    #[serde(deserialize_with = "nullable")]
    pub last_applied_at: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct Link {
    pub id: String,
    pub repo_id: String,
    pub repo_full_name: String,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub runtime_id: Option<String>,
    pub runtime_name: Option<String>,
    pub created_at: String,
}

/// what to send to PATCH /v1/scan/repos/{id}; None = leave alone
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct RepoPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_every_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_on_push: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_checks: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_triage: Option<bool>,
}

impl RepoPatch {
    pub fn is_empty(&self) -> bool {
        *self == RepoPatch::default()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

pub struct Client {
    http: reqwest::blocking::Client,
    creds: Credentials,
    token: Option<(String, Instant)>,
}

impl Client {
    pub fn new(creds: Credentials) -> Self {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("scan-desk/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("http client");
        Self { http, creds, token: None }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.creds.base_url.trim_end_matches('/'), path)
    }

    pub fn login(&mut self) -> Result<(), String> {
        let endpoint = match self.creds.kind {
            KeyKind::User => "/v1/auth/api-key-token",
            KeyKind::Agent => "/v1/auth/agent-token",
        };
        let resp = self
            .http
            .post(self.url(endpoint))
            .json(&json!({ "api_key": self.creds.api_key }))
            .send()
            .map_err(|e| format!("network error: {e}"))?;
        let tok: TokenResponse = read_json(resp)?;
        let ttl = tok.expires_in.unwrap_or(900).saturating_sub(30).max(30);
        self.token = Some((tok.access_token, Instant::now() + Duration::from_secs(ttl)));
        Ok(())
    }

    fn bearer(&mut self) -> Result<String, String> {
        match &self.token {
            Some((t, exp)) if Instant::now() < *exp => Ok(t.clone()),
            _ => {
                self.login()?;
                Ok(self.token.as_ref().unwrap().0.clone())
            }
        }
    }

    fn send(&mut self, method: reqwest::Method, path: &str, body: Option<&Value>, confirm: Option<&str>) -> Result<reqwest::blocking::Response, String> {
        for attempt in 0..2 {
            let token = self.bearer()?;
            let mut req = self.http.request(method.clone(), self.url(path)).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(b);
            }
            if let Some(c) = confirm.filter(|c| !c.is_empty()) {
                req = req.header("X-Auth-Confirm", c);
            }
            let resp = req.send().map_err(|e| format!("network error: {e}"))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.token = None;
                continue;
            }
            return Ok(resp);
        }
        unreachable!()
    }

    fn get<T: for<'de> Deserialize<'de>>(&mut self, path: &str) -> Result<T, String> {
        let r = self.send(reqwest::Method::GET, path, None, None)?;
        read_json(r)
    }

    fn get_value(&mut self, path: &str) -> Result<Value, String> {
        self.get(path)
    }

    pub fn status(&mut self) -> Result<Status, String> {
        self.get("/v1/scan/status")
    }

    pub fn settings(&mut self) -> Result<ScanSettings, String> {
        self.get("/v1/scan/settings")
    }

    /// send only what changed
    pub fn put_settings(&mut self, triage: Value) -> Result<ScanSettings, String> {
        let r = self.send(reqwest::Method::PUT, "/v1/scan/settings", Some(&json!({ "triage": triage })), None)?;
        read_json(r)
    }

    pub fn installations(&mut self) -> Result<Vec<Installation>, String> {
        list(self.get_value("/v1/scan/installations")?, &["installations", "items", "data"])
    }

    /// repo count after the sync
    pub fn sync_installation(&mut self, id: &str) -> Result<i64, String> {
        let r = self.send(reqwest::Method::POST, &format!("/v1/scan/installations/{}/sync", enc(id)), None, None)?;
        let v: Value = read_json(r)?;
        Ok(["repo_count", "repos", "count"].iter().find_map(|k| v.get(*k).and_then(Value::as_i64)).or(v.as_i64()).unwrap_or(0))
    }

    pub fn repos(&mut self) -> Result<Vec<Repo>, String> {
        list(self.get_value("/v1/scan/repos")?, &["repos", "repositories", "items", "data"])
    }

    pub fn patch_repo(&mut self, id: &str, p: &RepoPatch) -> Result<Repo, String> {
        let body = serde_json::to_value(p).unwrap_or_default();
        let r = self.send(reqwest::Method::PATCH, &format!("/v1/scan/repos/{}", enc(id)), Some(&body), None)?;
        let v: Value = read_json(r)?;
        one(v, &["repo", "repository"])
    }

    pub fn queue_run(&mut self, repo_id: &str) -> Result<Run, String> {
        let r = self.send(reqwest::Method::POST, &format!("/v1/scan/repos/{}/runs", enc(repo_id)), None, None)?;
        let v: Value = read_json(r)?;
        one(v, &["run"])
    }

    pub fn runs(&mut self, repo_id: Option<&str>, limit: usize) -> Result<Vec<Run>, String> {
        let q = repo_id.map(|r| format!("&repo_id={}", enc(r))).unwrap_or_default();
        list(self.get_value(&format!("/v1/scan/runs?limit={limit}{q}"))?, &["runs", "items", "data"])
    }

    /// `query` is the already built query string from triage::Query
    pub fn findings(&mut self, query: &str) -> Result<Findings, String> {
        let v = self.get_value(&format!("/v1/scan/findings{}", qs(query)))?;
        let findings: Vec<Finding> = list(v.clone(), &["findings", "items", "data"])?;
        let total = v.get("total").and_then(Value::as_i64).unwrap_or(findings.len() as i64);
        Ok(Findings { findings, total })
    }

    /// every page of a query (the API caps a page at 500)
    pub fn all_findings(&mut self, query: &str, max: usize) -> Result<Vec<Finding>, String> {
        let mut out = vec![];
        loop {
            let sep = if query.is_empty() { "" } else { "&" };
            let page = self.findings(&format!("{query}{sep}limit=500&offset={}", out.len()))?;
            let n = page.findings.len();
            out.extend(page.findings);
            if n < 500 || out.len() as i64 >= page.total || out.len() >= max {
                return Ok(out);
            }
        }
    }

    pub fn finding(&mut self, id: &str) -> Result<Finding, String> {
        let v = self.get_value(&format!("/v1/scan/findings/{}", enc(id)))?;
        one(v, &["finding"])
    }

    pub fn groups(&mut self, query: &str) -> Result<Vec<Group>, String> {
        list(self.get_value(&format!("/v1/scan/findings/groups{}", qs(query)))?, &["groups"])
    }

    /// one finding; verdict None clears it
    pub fn verdict(&mut self, id: &str, verdict: Option<&str>, reason: &str, confirm: Option<&str>) -> Result<(), String> {
        let mut body = json!({ "verdict": verdict });
        if !reason.trim().is_empty() {
            body["reason"] = json!(reason.trim());
        }
        let r = self.send(reqwest::Method::POST, &format!("/v1/scan/findings/{}/verdict", enc(id)), Some(&body), confirm)?;
        check(r).map(|_| ())
    }

    /// bulk verdict, body built by triage::bulk_body. Returns (updated, remembered)
    pub fn verdicts(&mut self, body: &Value, confirm: Option<&str>) -> Result<(i64, bool), String> {
        let r = self.send(reqwest::Method::POST, "/v1/scan/findings/verdicts", Some(body), confirm)?;
        let v: Value = read_json(r)?;
        Ok((v.get("updated").and_then(Value::as_i64).unwrap_or(0), v.get("remembered").and_then(Value::as_bool).unwrap_or(false)))
    }

    pub fn upgrades(&mut self, repo_id: Option<&str>) -> Result<Vec<Upgrade>, String> {
        let q = repo_id.map(|r| format!("?repo_id={}", enc(r))).unwrap_or_default();
        list(self.get_value(&format!("/v1/scan/upgrades{q}"))?, &["upgrades"])
    }

    pub fn packages(&mut self) -> Result<Vec<Package>, String> {
        list(self.get_value("/v1/scan/packages")?, &["packages"])
    }

    pub fn inventory(&mut self, q: &str) -> Result<Inventory, String> {
        self.get(&format!("/v1/scan/inventory?q={}", enc(q.trim())))
    }

    pub fn trends(&mut self, repo_id: Option<&str>) -> Result<Trends, String> {
        let q = repo_id.map(|r| format!("?repo_id={}", enc(r))).unwrap_or_default();
        self.get(&format!("/v1/scan/trends{q}"))
    }

    pub fn dismissal_rules(&mut self) -> Result<Vec<DismissalRule>, String> {
        list(self.get_value("/v1/scan/dismissal-rules")?, &["rules"])
    }

    pub fn delete_dismissal_rule(&mut self, id: &str) -> Result<(), String> {
        let r = self.send(reqwest::Method::DELETE, &format!("/v1/scan/dismissal-rules/{}", enc(id)), None, None)?;
        check(r).map(|_| ())
    }

    pub fn links(&mut self, repo_id: Option<&str>) -> Result<Vec<Link>, String> {
        let q = repo_id.map(|r| format!("?repo_id={}", enc(r))).unwrap_or_default();
        list(self.get_value(&format!("/v1/scan/links{q}"))?, &["links"])
    }

    pub fn delete_link(&mut self, id: &str) -> Result<(), String> {
        let r = self.send(reqwest::Method::DELETE, &format!("/v1/scan/links/{}", enc(id)), None, None)?;
        check(r).map(|_| ())
    }

    /// SARIF or CycloneDX, returned as the raw (pretty printed) JSON text
    pub fn export(&mut self, repo_id: &str, kind: Export) -> Result<String, String> {
        let v = self.get_value(&format!("/v1/scan/repos/{}/{}", enc(repo_id), kind.path()))?;
        serde_json::to_string_pretty(&v).map_err(|e| e.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Export {
    Sarif,
    Sbom,
}

impl Export {
    pub fn path(self) -> &'static str {
        match self {
            Export::Sarif => "sarif",
            Export::Sbom => "sbom",
        }
    }

    pub fn file_name(self, repo: &str) -> String {
        let base = repo.rsplit('/').next().unwrap_or(repo);
        match self {
            Export::Sarif => format!("{base}.sarif"),
            Export::Sbom => format!("{base}.cdx.json"),
        }
    }
}

/// a list that is either the body itself or sits under one of `keys`
fn list<T: for<'de> Deserialize<'de>>(v: Value, keys: &[&str]) -> Result<Vec<T>, String> {
    let arr = if v.is_array() { v } else { keys.iter().find_map(|k| v.get(*k).filter(|x| x.is_array()).cloned()).unwrap_or(Value::Array(vec![])) };
    serde_json::from_value(arr).map_err(|e| format!("bad response: {e}"))
}

/// an object that is either the body or wrapped as {"run": {...}}
fn one<T: for<'de> Deserialize<'de>>(v: Value, keys: &[&str]) -> Result<T, String> {
    let inner = keys.iter().find_map(|k| v.get(*k).filter(|x| x.is_object()).cloned()).unwrap_or(v);
    serde_json::from_value(inner).map_err(|e| format!("bad response: {e}"))
}

fn qs(q: &str) -> String {
    if q.is_empty() { String::new() } else { format!("?{q}") }
}

pub fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, String> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let text = resp.text().unwrap_or_default();
    let msg = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            ["detail", "title", "error", "message"]
                .iter()
                .find_map(|k| v.get(*k).and_then(|m| m.as_str().map(str::to_string)))
        })
        .unwrap_or_else(|| text.chars().take(200).collect());
    Err(format!("{} {}", status.as_u16(), msg).trim().to_string())
}

fn read_json<T: for<'de> Deserialize<'de>>(resp: reqwest::blocking::Response) -> Result<T, String> {
    let r = check(resp)?;
    let text = r.text().map_err(|e| format!("bad response: {e}"))?;
    // 204s and empty bodies read as null
    serde_json::from_str(if text.trim().is_empty() { "null" } else { &text }).map_err(|e| format!("bad response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_with_or_without_wrapper() {
        let a: Vec<Repo> = list(json!([{ "id": "r1", "full_name": "acme/x" }]), &["repos"]).unwrap();
        let b: Vec<Repo> = list(json!({ "repos": [{ "id": "r1", "full_name": "acme/x", "schedule": null }] }), &["repos"]).unwrap();
        assert_eq!(a[0].full_name, b[0].full_name);
        let r: Run = one(json!({ "run": { "id": "u", "status": "queued" } }), &["run"]).unwrap();
        assert_eq!(r.status, "queued");
    }

    #[test]
    fn finding_parses_nulls_and_aliases() {
        let f: Finding = serde_json::from_value(json!({
            "id": "f", "severity": "high", "line": null, "snippet": null, "review": "false_positive", "ai_verdict": null
        }))
        .unwrap();
        assert_eq!(f.verdict, "false_positive");
        assert!(f.line.is_none() && f.snippet.is_empty());
    }

    #[test]
    fn export_names() {
        assert_eq!(Export::Sarif.file_name("acme/shop-api"), "shop-api.sarif");
        assert_eq!(Export::Sbom.file_name("acme/shop-api"), "shop-api.cdx.json");
    }
}
