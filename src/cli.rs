// Headless commands. No args opens the app.
//
//   scan-desk findings --repo shop-api --severity high
//   scan-desk scan shop-api --wait          (exit 1 on new critical/high, for CI)
//   scan-desk verdict 7f3c... --as false_positive --note "test fixture"
//   scan-desk where lodash

use crate::api::{Client, Credentials, Export, Finding, KeyKind, Repo};
use crate::config::{self, Settings};
use crate::triage::{self, Counts, Query, Severity, Verdict};
use serde_json::json;
use std::collections::HashSet;
use std::time::{Duration, Instant};

const HELP: &str = "scan-desk: triage 1Claw Scan findings

usage:
  scan-desk                                   open the app
  scan-desk repos [--json]                    repositories with open findings per severity
  scan-desk findings [options]                findings, most severe first
      --repo R          only this repository (name, owner/name or id)
      --severity S      critical, high, medium, low or info
      --rule ID         only this rule
      --review V        needs_review (default), real, false_positive, accepted, any
      --state S         open (default), fixed, any
      -q TEXT           text in the path, message or rule id
      --limit N         at most N rows (default 200)
      --json            print JSON instead of a table
  scan-desk scan REPO [--wait] [--timeout SECS]
                                              queue a scan; with --wait, wait for it and
                                              exit 1 if it opened new critical/high findings
  scan-desk verdict ID... --as V [--note TEXT] [--remember]
                                              record a verdict: real, false_positive,
                                              accepted (won't fix) or clear
  scan-desk where PACKAGE [--json]            which repos and lockfiles use a package
  scan-desk packages [--json]                 vulnerable packages across all repos
  scan-desk upgrades [--repo R] [--json]      dependency upgrades that fix advisories
  scan-desk rules                             remembered dismissals
  scan-desk sarif REPO [-o FILE]              open findings as SARIF 2.1.0
  scan-desk sbom REPO [-o FILE]               dependencies as a CycloneDX 1.5 SBOM

Uses ONECLAW_API_KEY (or the key saved with 'remember me'), ONECLAW_BASE_URL overrides
the API url. false_positive and accepted need a reason and a step-up: put a re-auth
token (rat_...) or the account password in ONECLAW_AUTH_CONFIRM.
Exit codes: 0 ok, 1 new critical/high findings (scan --wait), 2 error.";

const WITH_VALUE: [&str; 13] = ["-o", "--output", "--repo", "--severity", "--rule", "--review", "--state", "-q", "--limit", "--as", "--note", "--timeout", "--reason"];

fn flag(args: &[String], names: &[&str]) -> Option<String> {
    args.iter().position(|a| names.contains(&a.as_str())).and_then(|i| args.get(i + 1).cloned())
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn positional(args: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if WITH_VALUE.contains(&a.as_str()) {
            skip = true;
        } else if !a.starts_with('-') || a == "-" {
            out.push(a.clone());
        }
    }
    out
}

fn fail(e: &str) -> i32 {
    eprintln!("scan-desk: {e}");
    2
}

pub fn client(s: &Settings) -> Result<Client, String> {
    let key = std::env::var("ONECLAW_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())
        .or_else(|| (!s.api_key.is_empty()).then(|| s.api_key.clone()))
        .ok_or("no api key: set ONECLAW_API_KEY or use 'remember me' in the app")?;
    let kind = if key.trim().starts_with("ocv_") { KeyKind::Agent } else { KeyKind::User };
    let mut c = Client::new(Credentials { base_url: s.base_url(), kind, api_key: key.trim().to_string() });
    c.login()?;
    Ok(c)
}

fn repo(c: &mut Client, want: &str) -> Result<Repo, String> {
    let repos = c.repos()?;
    triage::find_repo(&repos, want).cloned().ok_or_else(|| {
        let names: Vec<&str> = repos.iter().map(|r| r.full_name.as_str()).collect();
        format!("no repository '{want}' (have: {})", if names.is_empty() { "none".into() } else { names.join(", ") })
    })
}

fn cut(s: &str, n: usize) -> String {
    let s = s.replace('\n', " ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

fn print_json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

pub fn run(args: &[String]) -> Option<i32> {
    let cmd = args.get(1)?.as_str();
    let rest = &args[2..];
    let s = Settings::load();
    let r = match cmd {
        "-h" | "--help" | "help" => {
            println!("{HELP}");
            Ok(0)
        }
        "repos" => repos(&s, rest),
        "findings" => findings(&s, rest),
        "scan" => scan(&s, rest),
        "verdict" => verdict(&s, rest),
        "where" => where_used(&s, rest),
        "packages" => packages(&s, rest),
        "upgrades" => upgrades(&s, rest),
        "rules" => rules(&s),
        "sarif" => export(&s, rest, Export::Sarif),
        "sbom" => export(&s, rest, Export::Sbom),
        _ if cmd.starts_with('-') || !cfg!(feature = "gui") => {
            eprintln!("{HELP}");
            Ok(2)
        }
        _ => return None,
    };
    Some(r.unwrap_or_else(|e| fail(&e)))
}

fn repos(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let mut c = client(s)?;
    let mut rs = c.repos()?;
    rs.sort_by(|a, b| Counts::of_repo(b).score().cmp(&Counts::of_repo(a).score()).then(a.full_name.cmp(&b.full_name)));
    if has(rest, "--json") {
        let v: Vec<_> = rs
            .iter()
            .map(|r| json!({ "id": r.id, "full_name": r.full_name, "enabled": r.enabled, "schedule": r.schedule,
                "open_critical": r.open_critical, "open_high": r.open_high, "open_medium": r.open_medium, "open_low": r.open_low,
                "last_scanned_at": r.last_scanned_at }))
            .collect();
        print_json(&v);
        return Ok(0);
    }
    let now = chrono::Utc::now();
    let w = rs.iter().map(|r| r.full_name.len()).max().unwrap_or(4).max(4);
    println!("{:<w$}  {:>4} {:>4} {:>4} {:>4}  {:<10} LAST SCAN", "REPO", "CRIT", "HIGH", "MED", "LOW", "SCHEDULE");
    for r in &rs {
        let sched = if !r.enabled { "off".to_string() } else if r.schedule.is_empty() { "on_demand".into() } else { r.schedule.clone() };
        println!(
            "{:<w$}  {:>4} {:>4} {:>4} {:>4}  {:<10} {}",
            r.full_name,
            r.open_critical,
            r.open_high,
            r.open_medium,
            r.open_low,
            sched,
            triage::ago(&r.last_scanned_at, now)
        );
    }
    let total = Counts::of_repos(&rs);
    eprintln!("{} repositories, {}", rs.len(), total.summary());
    Ok(0)
}

fn findings(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let mut c = client(s)?;
    let mut q = Query::inbox();
    if let Some(r) = flag(rest, &["--repo"]) {
        q.repo_id = repo(&mut c, &r)?.id;
    }
    if let Some(sev) = flag(rest, &["--severity"]) {
        q.severity = Severity::parse(&sev).ok_or(format!("unknown severity '{sev}'"))?.as_str().into();
    }
    q.rule_id = flag(rest, &["--rule"]).unwrap_or_default();
    q.q = flag(rest, &["-q"]).unwrap_or_default();
    if let Some(r) = flag(rest, &["--review"]) {
        q.review = if r == "any" || r == "all" { String::new() } else { r };
    }
    if let Some(st) = flag(rest, &["--state"]) {
        q.state = if st == "any" || st == "all" { String::new() } else { st };
    }
    let limit: usize = flag(rest, &["--limit"]).and_then(|l| l.parse().ok()).unwrap_or(200);
    let mut fs = c.all_findings(&q.to_query(), limit)?;
    fs.truncate(limit);
    triage::sort_findings(&mut fs);
    if has(rest, "--json") {
        print_json(&fs);
        return Ok(0);
    }
    for f in &fs {
        println!(
            "{:<8} {:<26} {:<36} {:<28} {}  {}",
            Severity::of(&f.severity).as_str().to_uppercase(),
            cut(&f.repo_full_name, 26),
            cut(&triage::location(f), 36),
            cut(&f.rule_id, 28),
            cut(&f.message, 60),
            f.id
        );
    }
    eprintln!("{} finding{} ({})", fs.len(), if fs.len() == 1 { "" } else { "s" }, Counts::of_findings(&fs).summary());
    Ok(0)
}

fn open_findings(c: &mut Client, repo_id: &str) -> Result<Vec<Finding>, String> {
    let q = Query { repo_id: repo_id.into(), state: "open".into(), ..Default::default() };
    c.all_findings(&q.to_query(), 5000)
}

fn scan(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let p = positional(rest);
    let [name] = p.as_slice() else { return Err("usage: scan-desk scan REPO [--wait]".into()) };
    let mut c = client(s)?;
    let r = repo(&mut c, name)?;
    let wait = has(rest, "--wait");
    let before: HashSet<String> = if wait { open_findings(&mut c, &r.id)?.into_iter().map(|f| f.id).collect() } else { HashSet::new() };
    let run = c.queue_run(&r.id)?;
    eprintln!("queued a scan of {} (run {}, {})", r.full_name, if run.id.is_empty() { "?" } else { &run.id }, if run.status.is_empty() { "queued" } else { &run.status });
    if !wait {
        return Ok(0);
    }
    let timeout = Duration::from_secs(flag(rest, &["--timeout"]).and_then(|t| t.parse().ok()).unwrap_or(1800));
    let start = Instant::now();
    let mut last = String::new();
    let done = loop {
        std::thread::sleep(Duration::from_secs(3));
        let runs = c.runs(Some(&r.id), 10)?;
        let cur = runs.iter().find(|x| !run.id.is_empty() && x.id == run.id).or(runs.first()).cloned().unwrap_or_default();
        if cur.status != last {
            eprintln!("  {}", if cur.status.is_empty() { "waiting" } else { &cur.status });
            last = cur.status.clone();
        }
        if triage::run_finished(&cur.status) {
            break cur;
        }
        if start.elapsed() > timeout {
            return Err(format!("gave up after {}s, the run is still {}", timeout.as_secs(), cur.status));
        }
    };
    if triage::run_failed(&done.status) {
        return Err(format!("the scan {}{}", done.status, if done.error.is_empty() { String::new() } else { format!(": {}", done.error) }));
    }
    let after = open_findings(&mut c, &r.id)?;
    let new = triage::new_blocking(&before, &after);
    eprintln!("{}: {} new, {} fixed, {} open", r.full_name, done.counts.new, done.counts.fixed, Counts::of_findings(&after).summary());
    if new.is_empty() {
        eprintln!("no new critical or high findings");
        return Ok(0);
    }
    for f in &new {
        println!("{:<8} {:<40} {:<28} {}", Severity::of(&f.severity).as_str().to_uppercase(), cut(&triage::location(f), 40), cut(&f.rule_id, 28), cut(&f.message, 70));
    }
    eprintln!("{} new critical/high finding{}", new.len(), if new.len() == 1 { "" } else { "s" });
    Ok(1)
}

fn verdict(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let ids = positional(rest);
    if ids.is_empty() {
        return Err("usage: scan-desk verdict ID... --as real|false_positive|accepted|clear [--note TEXT]".into());
    }
    let v = flag(rest, &["--as"]).ok_or("--as is required (real, false_positive, accepted or clear)")?;
    let v = Verdict::parse(&v).ok_or(format!("unknown verdict '{v}'"))?;
    let note = flag(rest, &["--note", "--reason"]).unwrap_or_default();
    triage::check_verdict(v, &note)?;
    let confirm = std::env::var("ONECLAW_AUTH_CONFIRM").ok().filter(|c| !c.trim().is_empty());
    if v.dismisses() && confirm.is_none() {
        eprintln!("(no ONECLAW_AUTH_CONFIRM set; 1Claw will likely ask for a step-up)");
    }
    let mut c = client(s)?;
    if has(rest, "--remember") {
        let fs: Vec<Finding> = ids.iter().map(|id| c.finding(id)).collect::<Result<_, _>>()?;
        let refs: Vec<&Finding> = fs.iter().collect();
        let (rule, repo) = triage::remember_scope(&refs, v)?;
        let (n, remembered) = c.verdicts(&triage::bulk_body(v, &note, &[], Some((&rule, &repo))), confirm.as_deref())?;
        eprintln!("{n} finding(s) of {rule} marked {}{}", v.label().to_lowercase(), if remembered { ", and new ones will be too" } else { "" });
        return Ok(0);
    }
    if let [id] = ids.as_slice() {
        c.verdict(id, v.api(), &note, confirm.as_deref())?;
        eprintln!("{id}: {}", v.label().to_lowercase());
        return Ok(0);
    }
    let mut total = 0;
    for batch in triage::id_batches(&ids) {
        total += c.verdicts(&triage::bulk_body(v, &note, &batch, None), confirm.as_deref())?.0;
    }
    eprintln!("{total} of {} finding(s) marked {}", ids.len(), v.label().to_lowercase());
    Ok(0)
}

fn where_used(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let p = positional(rest);
    let [pkg] = p.as_slice() else { return Err("usage: scan-desk where PACKAGE".into()) };
    if pkg.trim().chars().count() < 2 {
        return Err("give at least two characters".into());
    }
    let mut c = client(s)?;
    let inv = c.inventory(pkg)?;
    if has(rest, "--json") {
        print_json(&inv.packages);
        return Ok(0);
    }
    for r in &inv.packages {
        println!("{:<28} {:<14} {:<10} {:<28} {}", cut(&r.package, 28), cut(&r.version, 14), r.ecosystem, cut(&r.repo, 28), r.file_path);
    }
    let repos: HashSet<&str> = inv.packages.iter().map(|r| r.repo.as_str()).collect();
    eprintln!("{} row(s) in {} repo(s){}", inv.packages.len(), repos.len(), if inv.truncated { ", truncated at 500" } else { "" });
    Ok(0)
}

fn packages(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let mut c = client(s)?;
    let ps = c.packages()?;
    if has(rest, "--json") {
        print_json(&ps);
        return Ok(0);
    }
    for p in &ps {
        println!(
            "{:<8} {:<28} {:>3} repos  {:<20} -> {:<12} {}",
            p.severity.to_uppercase(),
            cut(&p.package, 28),
            p.repo_count,
            cut(&p.installed_versions.join(","), 20),
            p.upgrade_to.as_deref().unwrap_or("no fix"),
            p.repos.join(", ")
        );
    }
    eprintln!("{} vulnerable package(s)", ps.len());
    Ok(0)
}

fn upgrades(s: &Settings, rest: &[String]) -> Result<i32, String> {
    let mut c = client(s)?;
    let id = match flag(rest, &["--repo"]) {
        Some(r) => Some(repo(&mut c, &r)?.id),
        None => None,
    };
    let us = c.upgrades(id.as_deref())?;
    if has(rest, "--json") {
        print_json(&us);
        return Ok(0);
    }
    for u in &us {
        println!(
            "{:<8} {:<26} {:<24} {:>10} -> {:<10} {:<26} {}",
            u.severity.to_uppercase(),
            cut(&u.repo_full_name, 26),
            cut(&u.package, 24),
            u.installed_version,
            u.upgrade_to.as_deref().unwrap_or("no fix"),
            cut(&u.file_path, 26),
            if u.no_fix > 0 { format!("{} stay open", u.no_fix) } else { String::new() }
        );
    }
    eprintln!("{} upgrade(s)", us.len());
    Ok(0)
}

fn rules(s: &Settings) -> Result<i32, String> {
    let mut c = client(s)?;
    let rs = c.dismissal_rules()?;
    for r in &rs {
        println!("{:<26} {:<30} {:<15} applied {:>3}x  {}  {}", cut(&r.repo_full_name, 26), cut(&r.rule_id, 30), r.verdict, r.applied_count, cut(&r.reason, 40), r.id);
    }
    eprintln!("{} remembered dismissal(s)", rs.len());
    Ok(0)
}

fn export(s: &Settings, rest: &[String], kind: Export) -> Result<i32, String> {
    let p = positional(rest);
    let [name] = p.as_slice() else { return Err(format!("usage: scan-desk {} REPO [-o FILE]", kind.path())) };
    let mut c = client(s)?;
    let r = repo(&mut c, name)?;
    let text = c.export(&r.id, kind)?;
    match flag(rest, &["-o", "--output"]) {
        Some(out) if out != "-" => {
            std::fs::write(config::expand(&out), &text).map_err(|e| format!("{out}: {e}"))?;
            eprintln!("wrote {} of {} to {out} ({} bytes)", if kind == Export::Sarif { "SARIF" } else { "the SBOM" }, r.full_name, text.len());
        }
        _ => println!("{text}"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positionals_skip_flag_values() {
        let a: Vec<String> = ["a1", "--as", "fp", "b2", "--note", "test data", "--remember"].map(String::from).to_vec();
        assert_eq!(positional(&a), ["a1", "b2"]);
        assert_eq!(flag(&a, &["--note"]).as_deref(), Some("test data"));
        assert!(has(&a, "--remember"));
    }

    #[test]
    fn cut_long_text() {
        assert_eq!(cut("abcdef", 4), "abc…");
        assert_eq!(cut("a\nb", 10), "a b");
    }
}
