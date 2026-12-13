# 1claw-scan-desk

A fast desktop triage console for [1Claw](https://1claw.co) Scan, the repository security scanner. See what's open across all your repos, go through findings with the keyboard and record verdicts in bulk, queue scans and watch them finish, find where a package is used, and export SARIF or an SBOM. The same binary is a CLI that can fail a CI job when a scan opens a new critical or high finding.

![Overview](docs/screenshots/overview.png)

## What it does

- **Overview.** Open findings by severity, the backlog over the last 8 weeks (opened, fixed and what was open at the end of each week), median days to fix a critical/high, the rules that fire the most, the most affected repositories and the last scan runs. Click any of them to jump to the matching findings.
- **Findings.** A filterable list: repository, severity, your verdict (needs review by default), Claude's verdict, open/fixed, and a text search over path, message and rule. The detail pane shows the file and line, a link to that line on GitHub, the code snippet, the rule description, the package and fixed version for dependency findings, and what Claude said about it.
- **Keyboard triage.** `j`/`k` or the arrows move, `space` selects, `ctrl+a` selects all, then `R` real, `F` false positive, `A` accepted risk, `C` clears, `O` opens the file on GitHub. After a verdict the cursor stays put, so you can keep going down the list.
- **Bulk verdicts.** Select many and give them one verdict, or switch to **By rule** and give every finding of a rule the same verdict. False positive and accepted need a reason and a step-up (see below).
- **Remember this dismissal.** When the selection is one rule in one repository, you can tell Scan to dismiss new findings of that rule there too. Never offered for secrets or critical/high findings, since the API refuses those.
- **Repositories.** Open findings per severity, schedule and last scan. Change a repo's scan settings (enabled, schedule, every N days, scan on push, pull request checks, Claude review for private repos), hit **Scan now** and watch the run go from queued to running to done. The app polls while a run is active and refreshes the counts when it finishes.
- **Packages.** Vulnerable packages across all repos with the version that clears them, dependency upgrades per lockfile, and **where used**: every repo, lockfile and version of a package from the last scan, vulnerable or not.
- **Dismissal rules.** The remembered dismissals, how often each was applied, and a button to stop one.
- **Exports.** SARIF 2.1.0 and CycloneDX 1.5 SBOM per repository, saved to a file.
- **Also:** connected GitHub orgs with a sync button, agents and runtimes linked to a repo (and removing a link), and the org's Claude triage settings. Connecting a new GitHub org happens on 1claw.co; the app only links to it.

| | |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![Triage](docs/screenshots/triage.png) |
| Findings with the detail pane | Accepted risk for 4 findings, remembered for the repo |
| ![By rule](docs/screenshots/byrule.png) | ![Repositories](docs/screenshots/repos.png) |
| Grouped by rule, with how Claude judged each group | Repository settings |
| ![Scanning](docs/screenshots/scanning.png) | ![Where used](docs/screenshots/where.png) |
| Scan now, the run is shown until it finishes | Where is lodash used |
| ![Packages](docs/screenshots/packages.png) | ![Rules](docs/screenshots/rules.png) |
| Vulnerable packages across repos | Dismissal rules (light theme) |

*(screenshots use a fake local 1Claw server)*

## CLI

The same binary works from a terminal or CI:

```sh
scan-desk repos                                        # open findings per severity, schedule, last scan
scan-desk findings --repo shop-api --severity high     # needs review by default
scan-desk findings --review any --state any --json     # everything, as JSON
scan-desk scan shop-api --wait                         # exit 1 if the run opened a new critical/high
scan-desk verdict 7f26... 1a4f... --as false_positive --note "plugin names come from config"
scan-desk verdict 5790... --as accepted --note "behind the VPN" --remember
scan-desk where lodash                                 # every repo + lockfile + version
scan-desk packages                                     # vulnerable packages, fix versions
scan-desk upgrades --repo web-storefront
scan-desk rules                                        # remembered dismissals
scan-desk sarif shop-api -o shop-api.sarif
scan-desk sbom shop-api -o sbom.cdx.json
```

A repo can be given as `owner/name`, just `name` when it's unique, or its id. `--as` takes `real`, `false_positive` (or `fp`), `accepted` (or `wont_fix`) and `clear`. Exit codes: `0` ok, `1` new critical/high findings (`scan --wait`), `2` error.

```
$ scan-desk scan shop-api --wait
queued a scan of acme/shop-api (run 261f40df-..., queued)
  running
  succeeded
acme/shop-api: 1 new, 0 fixed, 1 critical, 6 high, 4 medium, 1 low open
HIGH     src/routes/wishlist.js:27                javascript.express.security… User input is written straight into the response…
1 new critical/high finding
$ echo $?
1
```

`--wait` lists the open findings before it queues the scan and compares after, so a finding counts as new only if it wasn't open before (and nobody dismissed it in the meantime).

A CI job that fails when a push brings in something serious:

```yaml
- run: cargo install --git https://github.com/Codrax/1claw-scan-desk --no-default-features
- run: scan-desk scan ${{ github.event.repository.name }} --wait --timeout 900
  env:
    ONECLAW_API_KEY: ${{ secrets.ONECLAW_API_KEY }}
```

`--no-default-features` builds the CLI without the GUI, so the runner needs no graphics libraries.

### Step-up for dismissals

1Claw wants a fresh confirmation before a finding is marked false positive or accepted (a "strong step-up", purpose `scan.finding.triage`). The app has a field for it in the verdict dialog; the CLI reads `ONECLAW_AUTH_CONFIRM`. Either way the value is sent once as the `X-Auth-Confirm` header and never saved. Use a re-auth token (`rat_...`) made with that purpose; the account password should also work while no passkey or TOTP is enrolled (that is how the other strong step-ups in the spec behave). Marking a finding real, or clearing a verdict, needs nothing.

## 1Claw endpoints it uses

| What | Endpoint |
|---|---|
| sign in | `POST /v1/auth/api-key-token` (or `agent-token` for `ocv_` keys) |
| is Scan on | `GET /v1/scan/status` |
| triage settings | `GET /v1/scan/settings`, `PUT /v1/scan/settings` (only changed fields) |
| GitHub orgs | `GET /v1/scan/installations`, `POST /v1/scan/installations/{id}/sync` |
| repositories | `GET /v1/scan/repos`, `PATCH /v1/scan/repos/{id}` |
| scans | `POST /v1/scan/repos/{id}/runs`, `GET /v1/scan/runs?repo_id=&limit=` |
| findings | `GET /v1/scan/findings` (filters, `limit=500`, `offset`), `GET /v1/scan/findings/{id}` |
| by rule | `GET /v1/scan/findings/groups` |
| verdicts | `POST /v1/scan/findings/{id}/verdict`, `POST /v1/scan/findings/verdicts` (ids in batches of 500, or a filter with `remember`) |
| trend | `GET /v1/scan/trends` |
| packages | `GET /v1/scan/packages`, `GET /v1/scan/upgrades`, `GET /v1/scan/inventory?q=` |
| dismissal rules | `GET /v1/scan/dismissal-rules`, `DELETE /v1/scan/dismissal-rules/{id}` |
| linked agents | `GET /v1/scan/links`, `DELETE /v1/scan/links/{id}` |
| exports | `GET /v1/scan/repos/{id}/sarif`, `GET /v1/scan/repos/{id}/sbom` |

Where the spec was thin, I guessed and parse leniently:

- The spec doesn't describe the bodies of the repos, runs, findings and installations lists. Field names follow the ones it does describe (the agent-facing `/v1/scan/linked/*` endpoints: `open_critical`, `file_path`, `line`, `snippet`, `ai_verdict`...). A person's verdict is read from `verdict` or `review`, a finding's state from `state` or `status`, and run statuses like `succeeded`/`failed`/`completed` all count as finished.
- The backlog line is rebuilt from the weekly opened/fixed counts, walking back from what is open now. Dismissals also close findings and the trend endpoint doesn't count them per week, so older points can be a little off.
- `remember` sends a filter for the rule and repository (`state=open`), as the API requires, so it also applies to open findings of that rule you didn't select. The dialog says so.

## Building

```sh
cargo build --release                        # CLI + app
cargo build --release --no-default-features  # CLI only
```

The app needs `libxkbcommon-dev libgl1-mesa-dev libwayland-dev` on Linux. Settings live in the config dir (`settings.json`, 0600). The API key is only saved with "remember me". `ONECLAW_API_KEY` and `ONECLAW_BASE_URL` override the saved values.

```
src/
  triage.rs    severities and counts, filters (as API query and locally), verdict rules,
               remember scope, bulk bodies, backlog series, CI gate, GitHub links (unit tested)
  api.rs       1Claw Scan client, lenient response types
  cli.rs       repos / findings / scan / verdict / where / packages / upgrades / rules / sarif / sbom
  config.rs    settings file
  app.rs       app state, background workers, run polling (feature "gui")
  ui.rs        pages and dialogs
  chart.rs     backlog chart, severity bars
  theme.rs     Material You theme shared with the other 1claw-* apps
```

MIT licensed.
