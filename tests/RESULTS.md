# Test results, v3 (2026-11-28)

| Suite | Command | Result |
|---|---|---|
| Unit | `python3 tests/test_cyber_state.py` | 22 passed |
| Regressions (20 v2 defects) | `python3 tests/test_regressions.py` | 21 passed (20 v2 defects, all failed on v2, plus agent-output checks) |
| v3 steps | `python3 tests/test_v3.py` | 41 passed |
| Bench gates | `python3 scripts/bench.py` | 9 of 9 true |
| AI bench | `python3 scripts/bench.py --ai` | recall 10 of 10, 0 false alarms in 6 safe twins |

## Real runs (clones in a scratch folder; owner repos not written)

| Run | Before (v2) | After (v3) |
|---|---|---|
| job-bot `tools` | 506 findings, 97 s; SQL 370 (R3 100, R5 264, R1 5, R4 1) | 389 findings, 117 s; SQL 39 (R5 28, R9 9, R2 2; R1/R3/R4 0); zizmor 149; secrets in current files 7 to 25 (docs and plans now scanned) |
| job-bot SQL replay vs live | 14 tables "RLS off"; 5,504 statements not parsed | 0 tables RLS off (live: 0); 20 of 6,313 relevant statements not parsed (0.32%); public policies 349 (live 323) |
| job-bot live anon probe | n/a | 205 tables, 131 readable, 0 tenant tables returned rows |
| job-bot live catalog SQL (read-only) | n/a | L1 0, L2 3 (anon INSERT `true` on three tables with `user_id`), L3 0, L4 0; R5 28 to 8 functions an API role can call |
| poetry.lock with requests 2.19.0 | 0 findings | 7 (one per advisory group), CVSS severity, fixed versions, prod/dev, EPSS |
| streaming-ingest-poc full AI scan | n/a | 13 of 13 files, state saved, 0 rejected candidates, 0 permission denials, $0.48 |
| Daily job, repo with no state | could start a full AI scan | NEEDS_FULL, no full scan, one alert, repo files unchanged |
| Slack alert (local webhook) | none | one post on the first run, none on the second |
| job-bot full AI review (run-full.sh) | not possible (never completed) | Stopped by the owner at 27 of 42 batches: 620 of 1,321 files, 0 rejected candidates; found and fixed non-CWE classes in agent output |
| Unattended `claude -p` cost, tools mode | $1.03 (all user MCP servers loaded) | $0.056 with `--strict-mcp-config` |

## Defects found during the build

| ID | Defect | Fix |
|---|---|---|
| X11 | `gitleaks dir` returns absolute paths; ids held the temp path | Paths made repo-relative |
| - | Supabase default privileges (tables and functions) and `ALTER DEFAULT PRIVILEGES` not modeled | Modeled; trigger functions skipped |
| - | Short table names in function bodies resolved to the wrong schema | Schema-qualified resolution |
| - | Semgrep `/src/` include anchored at the git root | Unanchored `src/` |
| - | SKILL.md `CS` shorthand led to compound commands that permission rules deny | Plain helper calls |
| - | Read-only commands wrote `.cybersec/config.toml` | Only `tools` writes; `.cybersec/` ignores itself |

Repo-specific finding details are not recorded here. This repo is public.

## Dogfood round 2 (job-bot clone, tools only, no AI cost)

| Change | Before | After |
|---|---|---|
| OSV: one finding per package version, one upgrade target on the same release line | 98 | 33 |
| Zizmor: one finding per audit and file | 149 | 85 |
| Secrets: history copy dropped when the key is still in current files; test files skipped | 26 + 50 | 23 + 22 |
| Semgrep: `ssrf-request-py` pattern replaced by taint rule `taint-ssrf-py` | 28 | 13 |
| `tools` wall time: gitleaks reads files up to 1 MB; scanners run in parallel | 279 s | 82 s |
| Tool findings total | 390 | 215 |

## Dogfood round 3: precision by hand review (job-bot clone)

| Source | Checked | Real | Notes |
|---|---|---|---|
| AI review | 19 of 19 | 19 (1 duplicate root cause) | Code read for each: rate-limit bypass, repeatable retention discount, open redirect, IMAP SSRF, paywall only in the client, and more |
| Secrets, before | 23 current | 0 | Shell variables (`$SK`), header names (`Idempotency-Key`), Tailwind tokens, public client keys |
| Secrets, after the noise filter | 20 high | 19 | 43 matches dropped as not secrets (placeholder, identifier, non-secret name). Supabase anon JWTs, Firebase keys and Stripe test keys kept at low with a note. History matches are judged on the line from their commit |

## Dogfood round 4: semgrep precision (job-bot clone)

| Cause of false positives | Fix | Result |
|---|---|---|
| Taint source `await $REQ.json()` matched fetch responses | Source object must be `req` or `request` | |
| `fetch` with a fixed host (`https://...`, `${BASE}/...`) flagged as SSRF | Sink only when the URL start is not fixed | |
| `dangerouslySetInnerHTML` on `DOMPurify.sanitize` output | Skip sanitized values | |
| | | semgrep findings 13 to 3; all 3 are true pattern hits |

## Dogfood round 5: SQL replay R5 vs live (job-bot)

| Change | R5 hits | Also callable live (true) |
|---|---|---|
| Before | 28 | 8 |
| Replay models `FOR r IN SELECT ... FROM pg_proc ... LOOP GRANT/REVOKE` (filters: `prosecdef`, `proname IN`, `proname LIKE`) | 14 | 8 (no true hit lost) |

The 6 left were created after the last sweep; the live catalog says no API role can call them. Live mode removes them.

## Supabase-native checks: real query validation (job-bot, read-only)

| Check | Result on job-bot |
|---|---|
| Health queries (cache hit, seq scans, long-running, dead tuples, connections) | All ran. Table cache hit 0.855 (target 0.99); `market_title_stats_mv` 14,681 seq scans, 0 index scans, 159k rows |
| Slow queries (`extensions.pg_stat_statements`) | Ran. 10 found, for example a queue tick at 55 s mean over 2,808 calls |
| splinter.sql wrapper (first 2 lints, run as-is) | Columns parse into findings: 23 unindexed foreign keys, 0 exposed `auth.users` |
| No credential set | `advisors: NOT RUN (set SUPABASE_ACCESS_TOKEN, or CYBERSEC_DB_URL for splinter.sql)` |

## Supabase-native checks: first end-to-end live run (job-bot, 2026-11-28)

Read-only DSN through psql (splinter.sql 2026.11.0 plus 6 health checks).

| Round | Result | Fix |
|---|---|---|
| 1 | advisors: error. Health checks with 2+ rows returned nothing. | psql prints `json_agg` one row per line; the tool parsed only the last line. Now `jsonb_agg` (one line) and parse from the first `[` line. |
| 2 | 1,200 rows (438 `multiple_permissive_policies`, 322 SECDEF executable). | One row per rule with an object list. Direct exposures (RLS off, `WITH CHECK (true)`, dynamic SQL, exposed `auth.users`) stay one row per object. Performance lints rank one level lower. |
| 3 | 32 rows. 4 high: dynamic SQL in SECURITY DEFINER functions. | Checked by hand: all values go through `%L`/`%I`, and the sort direction is checked against a fixed list. Pattern-only lints are now `likely` with a hint on what to check. |

Real findings in round 3: 3 `rls_policy_always_true` (the same 3 anon INSERT policies the replay found), cache hit 0.855, 2 materialized views with only seq scans, 10 slow queries (worst: `refresh_ats_window_caches` 109 s mean).

## Dogfood round 6: real working tree (job-bot, 2026-11-28)

| False positive | Count | Fix |
|---|---|---|
| Secrets in git-ignored, untracked files (`.env`, `.env.*`, `.playwright-auth/`) | 83 high | Skip files that `git check-ignore` reports. Counted in the "dropped" note. |
| Paycom `clientkey=` in a job-board URL | 1 high | Public ids in URL query strings (`client_key`, `client_id`, `board_token`) are not secrets. `api_key=` in a URL is still reported. |
| AWS access key ID with no secret key near it | 5 high | Now low: an ID cannot be used without its secret key. High when a 40-char secret is within 3 lines. |
| Stale v2 history findings, carried because live mode skips history | 52 high | One history run replaced them (22 left, all real or low). |

Checked as real: 2 zizmor template injections (`inputs.*` in `run:`), the Stripe key in `.codex/config.toml` history, 13 Slack webhooks.

## Dogfood round 7: one token runs every Supabase check (job-bot, 2026-11-28)

`SUPABASE_ACCESS_TOKEN` only, no DB URL. Every part ran: advisors (API 1,176 lints + splinter 1,183, merged), settings, health, catalog.

| Check | Result | Hand check |
|---|---|---|
| API advisors vs splinter 2026.11.0 | API missed `rls_policy_always_true` (3) and dynamic SQL (4) | Both now run |
| `auth_redirect_wildcard_host` | 4 URLs `https://job-*-bot-...vercel.app` | Real: anyone can name a Vercel project to match the pattern |
| Redirect false positives | `com.zinklabs.jobagent://**`, `capacitor://localhost` | Fixed: app schemes and app shells are skipped |
| Duplicate of live L2 | `rls_policy_always_true` on the same 3 tables | Fixed: L2 kept (it knows the tenant column) |
| Settings | network open, SSL off, `storage` schema in the Data API, email autoconfirm, 118/118 functions `verify_jwt` off, PITR off, 3 public buckets | Values read from the API by hand: all match |
