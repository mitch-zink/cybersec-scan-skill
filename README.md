# cybersec-scan-skill

A Claude Code skill that scans a code project for security problems and writes one HTML report.
It combines deterministic scanners with an AI reviewer. It never changes your code.

## What it finds

| Area | Check | Tool | Output |
|---|---|---|---|
| Dependencies | Known vulnerabilities (CVEs), medium and above | osv-scanner | One finding per package version: worst advisory first, one upgrade target that fixes all (same release line), CVSS severity, `prod`/`dev` scope (npm, Poetry, uv), CISA KEV flag, EPSS score |
| Secrets, current files | Keys, tokens and passwords, including in docs and markdown | gitleaks | Rule, file, line. Secret values are never stored |
| Secrets, git history | Keys committed and later removed | gitleaks (history) | Marked "rotate": history still holds the value. Not repeated when the key is still in current files. Files over `secret_max_mb` (default 1) are skipped |
| Secret noise filter | Shell variables, placeholders, identifiers and non-secret names (idempotency keys, versions, site keys) are dropped and counted. Public-by-design keys (Supabase anon JWT, Firebase, Stripe test) stay at low severity | built-in | Count in the coverage notes |
| Code rules | Taint flows from request data to SQL, shell and fetch; SQL and shell built from strings; path traversal; SSRF; weak hashes; unsafe deserialization; TLS checks off; raw HTML; Supabase service key in client code; CORS `*` | semgrep (17 rules in `rules/semgrep.yml`) | Rule, file, line, OWASP 2025 mapping |
| Supabase config | Edge functions with `verify_jwt = false` | built-in | Function name and line |
| GitHub Actions | Template injection, excessive permissions, unpinned actions and more | zizmor | One finding per audit and file, with every line |
| Containers and IaC | Dockerfile, Terraform, Kubernetes, Helm misconfiguration | trivy config | Check ID, file, lines |
| Database (Postgres or Supabase migrations) | RLS off (R1), open `true` policies (R2), unguarded SECURITY DEFINER functions (R5), sign-in-only policies (R6), `user_metadata` in policies (R7), no fixed `search_path` (R8), views without `security_invoker` (R9) | SQL replay | Final state of every table, view and function |
| Database, live (opt-in) | Same rules on the real catalog (L1-L4); anon key can read rows of a tenant table (L5) | live mode, read-only | Replaces replay results it disproves |
| Supabase advisors (opt-in, live) | All Supabase Security and Performance Advisor lints: RLS, `WITH CHECK (true)` policies, exposed `auth.users`, definer views, dynamic SQL in definer functions, mutable `search_path`, `auth_rls_initplan`, unindexed foreign keys, duplicate and unused indexes, multiple permissive policies | Token: Management API lints plus [splinter.sql](https://github.com/supabase/splinter) 2026.11.0 through the read-only SQL endpoint (the API runs an older splinter). DB URL only: splinter.sql through `psql` | Direct exposures: one finding per object. Other lints: one finding per rule with the object list |
| Database health (opt-in, live) | Query optimizer health: cache hit ratio, sequential scans on large tables, slow queries (`pg_stat_statements`), long-running queries, dead tuples, connection use | Read-only SQL endpoint (token), else `psql` (`CYBERSEC_DB_URL`) | Table or query, numbers, and the fix |
| Supabase settings (opt-in, live) | Auth: email confirm off, no CAPTCHA, leaked-password check off, short passwords, no MFA, long OTP or JWT expiry, refresh rotation off, test OTP numbers, OAuth dynamic registration, wildcard, http and localhost redirect URLs. Project: database open to any IP, SSL not enforced, extra schemas in the Data API, high max rows, PITR off, public buckets, edge functions with `verify_jwt` off | Management API, GET only (`SUPABASE_ACCESS_TOKEN`) | One finding per setting; lists hold the objects. A field missing from the API gives a note, not a silent pass |
| Logic, auth and tenant bugs | Broken access control, injection, auth bypass, cross-tenant leaks | AI reviewer, in batches | Finding with cited lines, the control it checked, and a fix hint |

Test, fixture, mock, example and documentation files are skipped for code review by default. The secrets scan reads docs and markdown.

## What it does not do

- It does not prove a bug can be exploited. It reports that code matches a pattern, a known vulnerability, or a live state.
- It does not attack running services. Live mode only reads: one row per table with the public anon key, and catalog queries in a read-only transaction.
- It does not change project files. Fixes are written as patch files for you to review (`git apply --check` only).
- It does not run the code it scans.
- The AI reviewer covers the files it reads. The coverage section says how many files it read and what it skipped.

## Install

```bash
git clone https://github.com/mitch-zink/cybersec-scan-skill ~/cybersec-scan-skill
~/cybersec-scan-skill/scripts/install.sh          # links the skill into ~/.claude/skills
brew install osv-scanner gitleaks semgrep zizmor trivy   # the scanners (each one is optional)
python3 ~/cybersec-scan-skill/scripts/cyber_state.py prereqs
```

Python 3.11 or later. No Python packages to install.

## Use

In a project folder, start Claude Code and run:

```
/cybersec-scan full
```

The skill runs in this order:

1. `tools`: runs every scanner and the SQL replay. Writes `report.html` right away.
2. AI review in batches of at most 300 KB (files with their direct imports): `batch-next`, read, `merge`, `batch-done`, until complete. More than 3 batches: run `scripts/run-full.sh <repo>`, which starts a fresh Claude process for each batch (`CYBERSEC_BATCH_BUDGET_USD`, default 5).
3. `save`: stores the scan state only when every file in scope was read at its current content.

Results land in the project under `.cybersec/`:

| File | What it is |
|---|---|
| `.cybersec/report.html` | Current report. Open it in a browser. Works offline |
| `.cybersec/reports/<date>-tools/` | Tool run, with `findings.json` and `sql_tables.json` (table inventory) |
| `.cybersec/last_findings.json` | All current findings with their ids, scope and verdicts |
| `.cybersec/config.toml` | Settings: `skip_tests`, `osv_enrich`, `secret_max_mb`, `timeout_<tool>`, `[sql] public_default_grants`, `[live]` |
| `.cybersec/verdicts.json` | Your verdicts. Written only by you |

Commands (`CS = python3 ~/.claude/skills/cybersec-scan/scripts/cyber_state.py`):

| Command | What it does |
|---|---|
| `CS tools . [--no-history] [--fail-on high]` | All scanners. Exit 6 when a new finding is at or above the level |
| `CS live .` | Tools plus live database checks (see below) |
| `CS incr .` | Changed files and their importers since the last saved state |
| `CS batch-reset .` / `batch-next .` / `batch-done .` | Full review loop |
| `CS sarif . out.sarif` | SARIF 2.1.0 for code scanning |
| `CS stats . --md` | Verdict counts and precision per source |
| `CS notify .` | Slack alert for new high or critical findings |
| `CS verdict . <id> real\|false_positive\|accepted_risk "reason"` | Your triage |

## Live mode (Supabase)

Off by default. Set it in `.cybersec/config.toml`:

```toml
[live]
enabled = true
url_env = "VITE_SUPABASE_URL"          # read from the environment, else from .env
anon_key_env = "VITE_SUPABASE_ANON_KEY"
db_url_env = "CYBERSEC_DB_URL"         # optional: a read-only Postgres login for catalog checks
```

Supabase checks run in live mode too:

| Credential | What runs |
|---|---|
| `SUPABASE_ACCESS_TOKEN` (personal access token; project ref comes from the URL or `[supabase] project_ref`) | Everything: advisors (API + splinter.sql), settings, health and catalog checks. SQL goes through the read-only endpoint (`supabase_read_only_user`, read-only transaction). No DB URL needed |
| `CYBERSEC_DB_URL` (read-only login) | When no token is set: splinter.sql, health and catalog checks through `psql` with `default_transaction_read_only=on`. No settings checks |

When the advisors run, they replace the catalog checks L1, L3 and L4.

The anon probe uses only the public anon key. Catalog checks need `psql` and a database URL; they run with `default_transaction_read_only=on`. Key and URL values are never written to findings or logs.

## Triage

Every finding has an id, a scope, and a verdict (`new` until you decide).

- `false_positive`: hidden from the report. The hidden count stays visible.
- `accepted_risk`: shown, marked as accepted.
- `real`: shown, marked as confirmed.

A verdict stays while the finding id stays. An AI finding id hashes class, file and enclosing function, so re-worded evidence and moved lines keep the verdict. A new class or file clears it. Verdicts from v2 ids carry over once (`migrated_from`).

The AI reviewer never sets a verdict. It can suggest one in its report. You decide.

## Daily scan (macOS)

1. List project folders in `~/.config/cybersec-scan/repos.txt`, one per line.
2. Optional Slack alert: put an incoming webhook URL in `~/.config/cybersec-scan/slack_webhook` and run `chmod 600` on it.
3. Run `scripts/install.sh --daily`. This loads a launchd job at 06:00.
4. Log: `~/Library/Logs/cybersec-scan.log`. Each run writes `RUN START repos=N` and `RUN END ok=a fail=b`.

The daily job runs `tools`, then an incremental AI review with a narrow tool allow list (the helper script, read-only git, writes under `.cybersec/` only), `--permission-mode dontAsk` and a spend cap (`CYBERSEC_DAILY_BUDGET_USD`, default 5). It never starts a full AI scan: a repo with no saved state gets `NEEDS_FULL` in the log and one alert.

Projects under `~/Documents` need Full Disk Access for `/bin/bash`:
System Settings > Privacy and Security > Full Disk Access > add `/bin/bash`.

## How it performs

`scripts/bench.py` is the scorecard. It exits 0 only when every gate passes.

| Gate | Meaning |
|---|---|
| `unit_tests`, `regressions` | All unit and regression tests pass (20 v2 defects plus agent-output checks) |
| `recall_all_planted` | Every planted bug in a seeded project is found |
| `no_false_alarm_safe_code` | Safe code and test files are not reported |
| `no_r2_on_service_role` | Policies limited to the server role are not flagged |
| `secrets_in_docs` | A key in `docs/*.md` is found |
| `osv_lockfile_not_skipped` | Lockfiles other than npm are read |
| `sql_no_r3`, `sql_do_loop` | No "missing write policy" noise; RLS turned on in a `FOREACH` loop is seen |

`python3 scripts/bench.py --ai` runs the AI reviewer on `tests/ai_bench` (10 planted tenant bugs, 6 safe twins). Gate: recall at least 9 of 10, at most 1 false alarm. It makes real Claude calls, so CI does not run it. Results are in `tests/RESULTS.md`.

Real-world precision is measured by triage: `CS stats . --md` prints real, false positive, accepted and unreviewed counts per source.
Measured on a dogfood run of a real production project (job-bot, 2026-11-28; hand review of each finding, live database as truth for SQL):

| Source | Findings | Real | False positive | Accepted risk | Precision |
|---|---|---|---|---|---|
| agent (AI review, 620 files) | 19 | 18 | 0 | 1 (duplicate) | 1.00 |
| gitleaks (current + history) | 24 | 19 | 0 | 5 (public or test keys) | 1.00 |
| semgrep (code rules) | 3 | 3 | 0 | 0 | 1.00 |
| sql (replay only, no live mode) | 25 | 10 | 6 | 9 | 0.62 |
| osv, zizmor | 33, 85 | facts from lockfiles and workflows | | | not hand-rated |

Before the dogfood rounds, secrets were 0 of 23 real and semgrep gave 13 findings. With live mode, the 6 SQL false positives drop out.

## Limits

- The SQL replay reads migration files as text. It expands `FOREACH ... IN ARRAY ARRAY[...]` loops with `format('%I')`, but not loops over catalog queries, and it cannot see tables made outside the migrations folder. Live mode covers both.
- Supabase default grants are modeled (`[sql] public_default_grants = true`). Set it to false for plain Postgres.
- `prod`/`dev` scope is not known for pnpm and yarn lockfiles (`unknown`).
- Dependency reachability is not checked.
- Two AI findings of one class in one function share a base id; a `-2` suffix keeps them apart.

## Project layout

```
SKILL.md                 instructions for the agent (the skill entry point)
docs/checklist.md        OWASP 2025 classes, multi-tenant checks, SQL rules
rules/semgrep.yml        code rules; rules/samples/ has a positive and a negative line for each
scripts/cyber_state.py   coordinator: discover, tools, batches, merge, verdicts, report commands
scripts/tools.py         scanner wrappers and the HTML report
scripts/sql_state.py     database migration replay and rules R1-R9
scripts/live.py          live anon probe and read-only catalog checks
scripts/batching.py      AI batch order and grouping
scripts/{symbols,lockscope,enrich,notify,sarif,config}.py   ids, scope, KEV/EPSS, Slack, SARIF, skip lists
scripts/bench.py         scorecard
scripts/run-full.sh      one Claude process per batch
scripts/run-daily.sh     daily runner; scripts/install.sh installs it
tests/                   unit, regression and v3 tests; ai_bench fixture
```

## Development

```bash
python3 tests/test_cyber_state.py && python3 tests/test_regressions.py && python3 tests/test_v3.py
python3 scripts/bench.py               # scorecard gates
```

CI runs all test suites and the bench gates on every pull request (`.github/workflows/test.yml`), with gitleaks 8.30.1 and semgrep 1.187.0 pinned.

## Inspiration and sources

| Source | What we took from it |
|---|---|
| [OWASP Top 10:2025](https://owasp.org/Top10/2025/) and [CWE](https://cwe.mitre.org/) | The classes the AI reviewer checks (A01-A10) and the class id on every finding |
| [Supabase Security Advisor](https://supabase.com/docs/guides/monitoring-and-debugging/advisors), its linter [splinter](https://github.com/supabase/splinter) and [`supabase inspect db`](https://supabase.com/docs/guides/database/inspect) | The database rules (R1-R9), the advisor lints in live mode (Management API or splinter.sql), and the database health checks |
| [OSV-Scanner](https://google.github.io/osv-scanner/) | Dependency CVEs and advisory groups |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Secrets in files and git history |
| [Semgrep](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode) | Code rules; taint mode for request data flows |
| [zizmor](https://docs.zizmor.sh/) | GitHub Actions audits |
| [Trivy](https://trivy.dev/) | Dockerfile, Terraform and Kubernetes checks |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/) | Which CVEs to fix first |
| [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | The export format for code scanning |
| [Claude Code skills](https://code.claude.com/docs/en/skills) | The skill format and the permission rules for unattended runs |

The multi-tenant checks (T1-T12) and the v3 fixes come from our own reviews of this tool and from dogfood runs on our own projects (`tests/RESULTS.md`).

## License

MIT. See LICENSE.
