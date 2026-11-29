"""Supabase-native checks (opt-in, read-only). Stdlib only.
With a personal access token (one key, every project it can see):
  Advisors: Management API lints, plus splinter.sql 2026.11.0 through the read-only SQL endpoint
            (the API runs an older splinter; both are merged on cache_key).
  Settings: auth, network, SSL, Data API schemas, backups, buckets, edge functions (supabase_config.py).
  Health:   cache hit, seq scans, slow queries, long-running queries, dead tuples, connection use.
With only a DB URL: splinter.sql and health through psql (default_transaction_read_only=on).
Tokens and URLs are never printed or stored; findings name only the project host."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import urllib.error
import urllib.request

import supabase_config

API_BASE = "https://api.supabase.com/v1/projects/{ref}/"
SPLINTER_URL = "https://raw.githubusercontent.com/supabase/splinter/2026.11.0/splinter.sql"
SPLINTER_SHA256 = "e652eb2be316eaf44ad523e8b0e6e76bb4952942be86692811064d0b72402b46"
CACHE = pathlib.Path.home() / ".cache" / "cybersec-scan"
LEVEL = {"ERROR": "high", "WARN": "medium", "INFO": "low"}
RO_ENV = {"PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=60000", "PGCONNECT_TIMEOUT": "10"}

HEALTH = {
    "cache_hit": ("select round(sum(heap_blks_hit)::numeric / nullif(sum(heap_blks_hit) + sum(heap_blks_read), 0), 4) as ratio "
                  "from pg_statio_user_tables having sum(heap_blks_hit) + sum(heap_blks_read) > 10000"),
    "seq_scans": ("select relname as t, seq_scan, coalesce(idx_scan, 0) as idx_scan, n_live_tup as rows from pg_stat_user_tables "
                  "where schemaname = 'public' and n_live_tup > 10000 and seq_scan > coalesce(idx_scan, 0) "
                  "and seq_tup_read / greatest(seq_scan, 1) > 1000 order by seq_tup_read desc limit 20"),
    "slow_queries": ("select left(regexp_replace(query, '\\s+', ' ', 'g'), 200) as q, calls, round(mean_exec_time::numeric, 1) as mean_ms "
                     "from extensions.pg_stat_statements where calls >= 10 and mean_exec_time > 500 "
                     "order by mean_exec_time * calls desc limit 10"),
    "long_running": ("select pid, round(extract(epoch from now() - query_start)) as secs, left(regexp_replace(query, '\\s+', ' ', 'g'), 120) as q "
                     "from pg_stat_activity where state <> 'idle' and backend_type = 'client backend' "
                     "and now() - query_start > interval '5 minutes' order by query_start limit 10"),
    "dead_tuples": ("select relname as t, n_dead_tup as dead, n_live_tup as live from pg_stat_user_tables "
                    "where schemaname = 'public' and n_live_tup > 10000 and n_dead_tup > 0.2 * n_live_tup "
                    "order by n_dead_tup desc limit 20"),
    "connections": ("select count(*) as used, current_setting('max_connections')::int as max from pg_stat_activity "
                    "having count(*) > 0.8 * current_setting('max_connections')::int"),
}


def project_ref(url):
    m = re.match(r"https://([a-z0-9]{20})\.supabase\.co", url or "")
    return m.group(1) if m else None


def _psql(dsn, script, timeout=180):
    env = dict(os.environ, **RO_ENV)
    r = subprocess.run(["psql", dsn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-f", "-"], input=script,
                       capture_output=True, text=True, timeout=timeout, env=env)
    if r.returncode != 0:
        raise RuntimeError("psql failed")
    lines = r.stdout.splitlines()
    start = next((i for i in range(len(lines) - 1, -1, -1) if lines[i].startswith("[")), None)
    return json.loads("\n".join(lines[start:])) if start is not None else []


def as_json(sql):
    """jsonb_agg prints on one line; json_agg puts a newline between rows."""
    return f"select coalesce(jsonb_agg(x), '[]') from ({sql}) x;"


def splinter_sql(cache=CACHE):
    """splinter.sql at the pinned release; refused if its SHA-256 differs."""
    p = cache / "splinter-2026.11.0.sql"
    if not p.exists():
        req = urllib.request.Request(SPLINTER_URL, headers={"User-Agent": "cybersec-scan"})
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
        cache.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    text = p.read_bytes()
    if hashlib.sha256(text).hexdigest() != SPLINTER_SHA256:
        p.unlink(missing_ok=True)
        raise RuntimeError("splinter.sql checksum mismatch")
    return text.decode()


def splinter_script(text):
    """Setup statements, then the final query wrapped in json_agg, in one read-only transaction."""
    m = re.search(r"end\s*\$\$;\s*\n\s*\(", text)
    if not m:
        raise RuntimeError("splinter.sql layout changed")
    cut = m.end() - 1
    return "begin read only;\n" + text[:cut] + "\n" + as_json(text[cut:]) + "\ncommit;\n"


def api(ref, token, path, body=None, timeout=60):
    """One Management API call. GET, or POST with a JSON body."""
    req = urllib.request.Request(API_BASE.format(ref=ref) + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "User-Agent": "cybersec-scan",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"null")


def api_sql(ref, token, sql, timeout=120):
    """Rows from the read-only SQL endpoint (role supabase_read_only_user, read-only transaction)."""
    return api(ref, token, "database/query/read-only", {"query": sql}, timeout) or []


def advisors_api(ref, token):
    lints = []
    for kind in ("security", "performance"):
        lints += (api(ref, token, f"advisors/{kind}") or {}).get("lints", [])
    return lints


def splinter_api(ref, token, text):
    """splinter.sql through the read-only endpoint: setup statements, then the final query as one jsonb value."""
    m = re.search(r"end\s*\$\$;\s*\n\s*\(", text)
    if not m:
        raise RuntimeError("splinter.sql layout changed")
    rows = api_sql(ref, token, text[:m.end() - 1] + "\n" + as_json(text[m.end() - 1:]).rstrip(";"), timeout=240)
    return list(rows[0].values())[0] if rows else []


# Security lints that are a direct exposure: one finding per object. All other lints: one finding per rule.
PER_OBJECT = {"rls_disabled_in_public", "policy_exists_rls_disabled", "security_definer_view", "auth_users_exposed",
              "sensitive_columns_exposed", "rls_policy_always_true", "anon_dynamic_sql_function_executable",
              "authenticated_dynamic_sql_function_executable", "rls_references_user_metadata"}
SEV = ["critical", "high", "medium", "low"]
# Lints that match a code pattern, not a proven exposure: confidence "likely", plus what to check.
PATTERN_ONLY = {
    "anon_dynamic_sql_function_executable": "Check that every caller value goes through format() %L or %I, or EXECUTE ... USING.",
    "authenticated_dynamic_sql_function_executable": "Check that every caller value goes through format() %L or %I, or EXECUTE ... USING.",
    "anon_security_definer_function_executable": "Check that each function checks auth.uid() or a role, or revoke EXECUTE from anon.",
    "authenticated_security_definer_function_executable": "Check that each function checks auth.uid() or a role before it reads or writes rows of other users.",
}


def _severity(x):
    sev = LEVEL.get(x.get("level"), "low")
    if "SECURITY" not in [c.upper() for c in x.get("categories") or []] and sev != "low":
        sev = SEV[SEV.index(sev) + 1]                    # performance lints rank one level below security lints
    return sev


def _object(x):
    m = x.get("metadata") or {}
    return ".".join(str(m[k]) for k in ("schema", "name") if m.get(k)) or x.get("cache_key") or x["name"]


def lint_findings(lints, host):
    out, groups = {}, {}
    for x in lints:
        x = dict(x, detail=(x.get("detail") or "").replace("\\`", "`"))   # splinter escapes backticks
        security = "SECURITY" in [c.upper() for c in x.get("categories") or []]
        base = {"source": "advisors", "rule": x["name"], "class": x["name"], "severity": _severity(x),
                "owasp": "A02" if security else "PERF",
                "confidence": "likely" if x["name"] in PATTERN_ONLY else "confirmed", "scope": "live",
                "file": f"db:{host}", "lines": "-"}
        hint = f"{PATTERN_ONLY.get(x['name'], '')} {x.get('description', '')} {x.get('remediation', '')}".strip()
        if x.get("level") == "ERROR" or x["name"] in PER_OBJECT:
            fp = x.get("cache_key") or f"{x['name']}|{x['detail']}"
            out[fp] = dict(base, table=_object(x), evidence=f"{x.get('title', x['name'])}: {x['detail']}"[:300], fp=fp, fix_hint=hint[:400])
        else:
            g = groups.setdefault(x["name"], dict(base, title=x.get("title", x["name"]), hint=hint, objects=set()))
            g["objects"].add(_object(x))
            if SEV.index(base["severity"]) < SEV.index(g["severity"]):
                g["severity"] = base["severity"]
    for name, g in groups.items():
        objs = sorted(g.pop("objects"))
        title, hint = g.pop("title"), g.pop("hint")
        out[f"group|{name}"] = dict(g, fp=f"group|{name}", objects=objs,
                                    evidence=f"{title}: {len(objs)} objects: {', '.join(objs)}"[:300],
                                    fix_hint=hint[:400])
    return list(out.values())


def health_findings(rows, host):
    f = []

    def add(rule, sev, detail, fix, key):
        f.append({"source": "dbhealth", "rule": rule, "class": rule, "severity": sev, "owasp": "PERF",
                  "confidence": "confirmed", "scope": "live", "file": f"db:{host}", "lines": "-",
                  "evidence": f"{rule}: {detail}"[:300], "fp": f"{rule}|{key}", "fix_hint": fix})
    for r in rows.get("cache_hit") or []:
        if r["ratio"] is not None and float(r["ratio"]) < 0.99:
            add("cache_hit", "medium", f"table cache hit ratio {r['ratio']} (target 0.99)",
                "Add memory (compute size) or cut large scans; see seq_scans and slow_queries.", "ratio")
    for r in rows.get("seq_scans") or []:
        add("seq_scans", "medium", f"{r['t']}: {r['seq_scan']} seq scans vs {r['idx_scan']} index scans on {r['rows']} rows",
            "Add an index for the filter columns of the queries on this table.", r["t"])
    for r in rows.get("slow_queries") or []:
        add("slow_queries", "medium", f"{r['mean_ms']} ms mean over {r['calls']} calls: {r['q']}",
            "Run EXPLAIN ANALYZE on this query; add indexes or rewrite it.", hashlib.sha1(r["q"].encode()).hexdigest()[:12])
    for r in rows.get("long_running") or []:
        add("long_running", "medium", f"pid {r['pid']} running {r['secs']} s: {r['q']}",
            "Check the query; set statement_timeout for the role that runs it.", hashlib.sha1(r["q"].encode()).hexdigest()[:12])
    for r in rows.get("dead_tuples") or []:
        add("dead_tuples", "low", f"{r['t']}: {r['dead']} dead vs {r['live']} live rows",
            "Tune autovacuum for this table or run VACUUM (ANALYZE).", r["t"])
    for r in rows.get("connections") or []:
        add("connections", "high", f"{r['used']} of {r['max']} connections in use",
            "Use the connection pooler (Supavisor) or raise compute size.", "connections")
    return f


def _health(query, host):
    rows, skipped = {}, []
    for name, sql in HEALTH.items():
        try:
            rows[name] = query(sql)
        except (urllib.error.URLError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            rows[name] = None                            # e.g. pg_stat_statements not enabled
            skipped.append(name)
    h = health_findings(rows, host)
    return h, f"Database health: {len(h)} findings" + (f"; not available: {', '.join(skipped)}." if skipped else ".")


def _creds(cfg, url):
    sc = cfg.get("supabase", {})
    return os.environ.get(sc.get("access_token_env", "SUPABASE_ACCESS_TOKEN"), ""), sc.get("project_ref") or project_ref(url)


def sql_runner(cfg, url, dsn):
    """Read-only query function for the live catalog: the API endpoint with a token, else psql. None if neither."""
    token, ref = _creds(cfg, url)
    if token and ref:
        return lambda q: api_sql(ref, token, q, 60)
    if dsn and shutil.which("psql"):
        return lambda q: _psql(dsn, as_json(q), timeout=60)
    return None


def run(root, cfg, url, dsn, host):
    """Returns (status by part, findings, notes). A token runs every check; a DB URL runs advisors and health."""
    st, out, notes = {}, [], []
    token, ref = _creds(cfg, url)
    use_api, psql_ok = bool(token and ref), bool(dsn and shutil.which("psql"))
    errs = (urllib.error.URLError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired)
    lints, how = [], []
    if use_api:
        for label, fn in (("Management API", lambda: advisors_api(ref, token)),
                          ("splinter.sql 2026.11.0", lambda: splinter_api(ref, token, splinter_sql()))):
            try:
                lints += fn()
                how.append(label)
            except errs as e:
                notes.append(f"Supabase advisors ({label}): error ({type(e).__name__}).")
    elif psql_ok:
        try:
            lints = _psql(dsn, splinter_script(splinter_sql()))
            how.append("splinter.sql 2026.11.0 via psql")
        except errs as e:
            notes.append(f"Supabase advisors: error ({type(e).__name__}: "
                         f"{str(e)[:80] if isinstance(e, RuntimeError) else 'see logs'}).")
    st["advisors"] = "ran" if how else ("error" if (use_api or psql_ok) else "missing")
    if how:
        lf = lint_findings(lints, host)
        out += lf
        notes.append(f"Supabase advisors ({' + '.join(how)}): {len(lints)} lints in {len(lf)} findings.")
    if use_api:
        cf, cn = supabase_config.findings(lambda path: api(ref, token, path), host, {x["name"] for x in lints})
        out += cf
        notes += cn + [f"Supabase settings (Management API): {len(cf)} findings."]
        st["settings"] = "ran"
    else:
        st["settings"] = "missing"
    query = sql_runner(cfg, url, dsn)
    if query:
        h, note = _health(query, host)
        out += h
        notes.append(note)
        st["dbhealth"] = "ran"
    else:
        st["dbhealth"] = "off"
    return st, out, notes
