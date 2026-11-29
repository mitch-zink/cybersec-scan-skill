"""v3 step tests (S7, S11-S18, S21-S23). Run: python3 tests/test_v3.py -v"""
import json
import subprocess
import os
import pathlib
import shutil
import tempfile
import unittest

from test_cyber_state import Fixture, cs, run_cli
from test_regressions import DATA, rules, sql_dir

import sql_state  # noqa: E402
import tools  # noqa: E402

CC = "Looked for an auth check or bound parameter; none found."
T = "CREATE TABLE public.t (id uuid, user_id uuid);\nALTER TABLE public.t ENABLE ROW LEVEL SECURITY;\n"


def sql_rules(text, rule):
    return rules(sql_state.findings(sql_dir(text))[0], rule)


class IdMigrationTests(Fixture):
    def test_id_migration(self):
        c = {"class": "CWE-89", "file": "app/search.py", "lines": "4-4", "evidence": "db.execute(", "control_checked": CC}
        legacy = cs._hid("agent", "CWE-89", "app/search.py", "db.execute(", n=4)
        run_cli("verdict", self.repo, legacy, "accepted_risk", "v2 verdict")
        p = os.path.join(self.tmp, "c.json")
        pathlib.Path(p).write_text(json.dumps([c]))
        f = json.loads(run_cli("merge", self.repo, p)[1])["findings"][0]
        self.assertEqual(f["verdict"], "accepted_risk")
        v = json.loads(pathlib.Path(self.repo, ".cybersec/verdicts.json").read_text())
        self.assertEqual(v[f["id"]]["migrated_from"], legacy)


class SqlParserTests(unittest.TestCase):
    def test_do_loop_expansion(self):
        d = sql_dir("CREATE TABLE public.agent_runs (id uuid, user_id uuid);\n"
                    "CREATE TABLE public.agent_memory (id uuid, user_id uuid);\n"
                    "DO $$ DECLARE t text; BEGIN\n"
                    "  FOREACH t IN ARRAY ARRAY['agent_runs','agent_memory'] LOOP\n"
                    "    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);\n"
                    "    EXECUTE format('REVOKE ALL ON public.%I FROM anon', t);\n"
                    "    EXECUTE format('CREATE POLICY %I ON public.%I FOR SELECT TO authenticated '\n"
                    "                   'USING (user_id = auth.uid())', t || '_own', t);\n"
                    "  END LOOP;\nEND $$;\n")
        rows = {r["table"]: r for r in sql_state.table_rows(d)}
        for t in ("agent_runs", "agent_memory"):
            r = rows["public." + t]
            self.assertTrue(r["rls"])
            self.assertNotIn("anon", r["roles"])
            self.assertEqual(r["policies"], [f"{t}_own:SELECT"])
        f, meta = sql_state.findings(d)
        self.assertEqual(rules(f, "R1"), [])
        self.assertEqual(meta["do_expanded"], 1)

    def test_alter_add_column_makes_tenant(self):
        f = sql_rules("CREATE TABLE public.x (id uuid);\nALTER TABLE public.x ADD COLUMN IF NOT EXISTS org_id uuid;\n", "R1")
        self.assertEqual(f[0]["severity"], "critical")

    def test_create_table_trailing_clause(self):
        f, meta = sql_state.findings(sql_dir("CREATE TABLE public.e (id uuid, org_id uuid) PARTITION BY RANGE (id);\n"))
        self.assertEqual(meta["unparsed"], 0)
        self.assertEqual(len(rules(f, "R1")), 1)


class SqlRuleTests(unittest.TestCase):
    def test_rule_r1(self):
        self.assertTrue(sql_rules("CREATE TABLE public.a (id uuid);\n", "R1"))
        self.assertFalse(sql_rules("CREATE TABLE public.a (id uuid);\nREVOKE ALL ON public.a FROM anon, authenticated;\n", "R1"))
        self.assertFalse(sql_rules("CREATE TABLE private.a (id uuid, org_id uuid);\n", "R1"))

    def test_rule_r2(self):
        self.assertTrue(sql_rules(T + "CREATE POLICY p ON public.t FOR SELECT TO anon USING (true);\n", "R2"))
        self.assertFalse(sql_rules(T + "CREATE POLICY p ON public.t AS RESTRICTIVE FOR SELECT TO anon USING (true);\n", "R2"))
        self.assertFalse(sql_rules(T + "CREATE POLICY p ON public.t FOR SELECT TO service_role USING (true);\n", "R2"))

    def test_rule_r3_removed_r4_removed(self):
        d = T + "GRANT SELECT ON public.t TO anon;\n"
        self.assertFalse(sql_rules(d, "R3") or sql_rules(d, "R4"))

    def test_rule_r5(self):
        base = T + "CREATE FUNCTION public.f() RETURNS SETOF public.t LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ {} $$;\n"
        self.assertTrue(sql_rules(base.format("SELECT * FROM public.t"), "R5"))
        self.assertFalse(sql_rules(base.format("SELECT * FROM public.t WHERE user_id = auth.uid()"), "R5"))
        self.assertFalse(sql_rules(base.format("SELECT * FROM public.t") +
                                   "REVOKE EXECUTE ON FUNCTION public.f() FROM public, anon, authenticated;\n", "R5"))
        trig = T + "CREATE FUNCTION public.g() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN INSERT INTO public.t VALUES (NEW.id, NEW.id); RETURN NEW; END $$;\n"
        self.assertFalse(sql_rules(trig, "R5"))

    def test_rule_r6(self):
        self.assertTrue(sql_rules(T + "CREATE POLICY p ON public.t FOR SELECT TO authenticated USING (auth.role() = 'authenticated');\n", "R6"))
        self.assertFalse(sql_rules(T + "CREATE POLICY p ON public.t FOR SELECT TO authenticated USING (user_id = auth.uid());\n", "R6"))

    def test_rule_r7(self):
        self.assertTrue(sql_rules(T + "CREATE POLICY p ON public.t USING ((auth.jwt() -> 'user_metadata' ->> 'org') = 'x');\n", "R7"))
        self.assertFalse(sql_rules(T + "CREATE POLICY p ON public.t USING ((auth.jwt() -> 'app_metadata' ->> 'org') = 'x');\n", "R7"))

    def test_rule_r8(self):
        f = "CREATE FUNCTION public.h() RETURNS int LANGUAGE sql SECURITY DEFINER {} AS $$ SELECT 1 $$;\n"
        self.assertTrue(sql_rules(f.format(""), "R8"))
        self.assertFalse(sql_rules(f.format("SET search_path = ''"), "R8"))
        self.assertFalse(sql_rules(f.format("") + "ALTER FUNCTION public.h() SET search_path = '';\n", "R8"))

    def test_rule_r9(self):
        self.assertTrue(sql_rules(T + "CREATE VIEW public.v AS SELECT * FROM public.t;\n", "R9"))
        self.assertFalse(sql_rules(T + "CREATE VIEW public.v WITH (security_invoker = true) AS SELECT * FROM public.t;\n", "R9"))
        self.assertFalse(sql_rules(T + "CREATE VIEW public.v AS SELECT * FROM public.t;\nALTER VIEW public.v SET (security_invoker = on);\n", "R9"))

    def test_pg_proc_revoke_loop(self):
        fn = "CREATE FUNCTION public.{n}() RETURNS SETOF public.t LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT * FROM public.t $$;\n"
        loop = ("DO $$ DECLARE r record; BEGIN FOR r IN SELECT p.oid::regprocedure::text AS sig FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.prosecdef = true "
                "LOOP EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, anon, authenticated', r.sig); END LOOP; END $$;\n")
        hits = sql_rules(T + fn.format(n="a") + loop + fn.format(n="b"), "R5")
        self.assertEqual([h["function"] for h in hits], ["public.b"])     # a revoked by the loop; b created later

    def test_default_privileges_revoke(self):
        d = ("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated;\n"
             "CREATE TABLE public.z (id uuid, org_id uuid);\n")
        self.assertFalse(sql_rules(d, "R1"))


class LiveTests(unittest.TestCase):
    def test_live_probe(self):
        import http.server
        import threading
        import live
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("apikey"))
                body = {"/rest/v1/t_open": b'[{"id":1}]', "/rest/v1/t_safe": b"[]"}.get(self.path.split("?")[0])
                self.send_response(200 if body else 401)
                self.end_headers()
                self.wfile.write(body or b'{"code":"42501"}')

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, f, stats = live.probe(f"http://127.0.0.1:{srv.server_port}", "anon-key", ["t_open", "t_safe", "t_denied"],
                                      {"t_open", "t_safe", "t_denied"}, "localhost", rate=100)
        finally:
            srv.shutdown()
        self.assertEqual(st, "ran")
        self.assertEqual([x["table"] for x in f], ["public.t_open"])
        self.assertEqual(stats, {"tables": 3, "readable": 2, "rows": 1})
        self.assertEqual(set(seen), {"anon-key"})
        self.assertNotIn("anon-key", json.dumps(f))

    def test_live_catalog_parse(self):
        import live
        d = tempfile.mkdtemp()
        log = os.path.join(d, "env.log")
        fake = pathlib.Path(d, "psql")
        fake.write_text(f"""#!/usr/bin/env python3
import os, sys
open({log!r}, "a").write(os.environ.get("PGOPTIONS", "") + "\\n")
q = sys.argv[sys.argv.index("-c") + 1]
if "has_function_privilege" in q:
    print('[{{"t":"f_callable","anon":true,"authed":true}},{{"t":"f_revoked","anon":false,"authed":false}}]')
elif "relrowsecurity" in q:
    print('[{{"t":"leaky","tenant":true}}]')
elif "pg_policies" in q:
    print('[{{"t":"doc_gaps","name":"anyone","cmd":"INSERT","roles":"{{anon}}"}}]')
else:
    print('[]')
""")
        fake.chmod(0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = d + os.pathsep + old
        try:
            st, f, callable_ = live.catalog("postgresql://ro@localhost/db", "localhost", {"f_callable", "f_revoked"})
        finally:
            os.environ["PATH"] = old
        self.assertEqual(st, "ran")
        self.assertEqual(sorted(x["rule"] for x in f), ["L1", "L2"])
        self.assertEqual(next(x for x in f if x["rule"] == "L1")["severity"], "critical")
        self.assertEqual(callable_, {"f_callable"})
        self.assertTrue(all("default_transaction_read_only=on" in ln for ln in open(log).read().splitlines()))


UV_LOCK = """version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]
[[package]]
name = "requests"
version = "2.19.0"
dependencies = [{ name = "urllib3" }]
[[package]]
name = "urllib3"
version = "1.0"
[[package]]
name = "pytest"
version = "8.0"
"""


class OsvTests(unittest.TestCase):
    def osv(self, enrich=False):
        d = tempfile.mkdtemp()
        shutil.copy(DATA / "poetry.lock", d)
        data = json.loads((DATA / "osv_requests.json").read_text())
        which, run = tools.shutil.which, tools._run
        tools.shutil.which, tools._run = (lambda t: "/x/" + t), (lambda *a, **k: ("ok", 1, data))
        try:
            return tools.osv_findings(d, {"skip_tests": True, "osv_enrich": enrich})[1], data
        finally:
            tools.shutil.which, tools._run = which, run

    def test_osv_groups(self):
        found, data = self.osv()
        by = {f["evidence"].split("@")[0]: f for f in found}
        self.assertEqual(sorted(by), ["pyyaml", "requests"])                 # one finding per package@version
        r = by["requests"]
        self.assertEqual((r["class"], r["severity"], r["scope"]), ("CVE-2018-18074", "high", "prod"))
        self.assertEqual(len(r["advisories"]), 5)
        self.assertIn("to 2.33.0 (fixes all 5)", r["fix_hint"])
        self.assertEqual((by["pyyaml"]["severity"], by["pyyaml"]["scope"]), ("critical", "dev"))
        self.assertIn("to 5.4 ", by["pyyaml"]["fix_hint"])
        self.assertEqual(r["fp"], "requests|poetry.lock")

    def test_lockscope_poetry(self):
        import lockscope
        self.assertEqual(lockscope.scope(DATA / "poetry.lock", "requests"), "prod")
        self.assertEqual(lockscope.scope(DATA / "poetry.lock", "PyYAML"), "dev")
        self.assertEqual(lockscope.scope(DATA / "poetry.lock", "nope"), "unknown")

    def test_lockscope_uv(self):
        import lockscope
        p = pathlib.Path(tempfile.mkdtemp(), "uv.lock")
        p.write_text(UV_LOCK)
        self.assertEqual([lockscope.scope(p, n) for n in ("requests", "urllib3", "pytest")], ["prod", "prod", "dev"])

    def test_enrich_cache(self):
        import datetime
        import enrich
        cache = pathlib.Path(tempfile.mkdtemp())
        (cache / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2018-18074"}]}))
        (cache / f"epss-{datetime.date.today().isoformat()}.json").write_text(json.dumps({"CVE-2018-18074": 0.07, "CVE-2020-1747": 0.9}))
        found = [{"class": "CVE-2018-18074", "severity": "high"}, {"class": "CVE-2020-1747", "severity": "critical"}]
        get, enrich._get = enrich._get, (lambda url: (_ for _ in ()).throw(OSError("offline")))
        try:
            enrich.apply(found, cache)
        finally:
            enrich._get = get
        self.assertEqual(found[0]["severity"], "critical")       # KEV raises it
        self.assertTrue(found[0]["kev"])
        self.assertEqual(found[1]["epss"], 0.9)
        self.assertEqual(enrich.LAST_NOTE, "")


class SideEffectTests(Fixture):
    def test_read_commands_write_nothing_and_output_is_ignored(self):
        import subprocess
        cs.discover(self.repo)
        self.assertFalse(pathlib.Path(self.repo, ".cybersec").exists())
        run_cli("tools", self.repo, "--no-history")
        st = subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, capture_output=True, text=True).stdout
        self.assertEqual(st, "")


class SecretFilterTests(unittest.TestCase):
    def test_secret_noise(self):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "a.md").write_text('curl -s -u "$SK:" https://api.example.com\nIdempotency-Key: refund-x-A-12345678\n'
                                'tokens: `bg-surface-900`\nk = "sk-live-1234567890abcdef1234"\n'
                                'u = "https://x.paycomonline.com/jobs?clientkey=A38173BC9D2E4F55"\n'
                                'v = "https://api.x.com/v1?api_key=A38173BC9D2E4F55"\n')
        f = lambda line, rule="generic-api-key", match="x REDACTED": {"RuleID": rule, "Match": match, "File": "a.md",
                                                                      "StartLine": line, "StartColumn": 1, "EndColumn": 60}
        self.assertEqual(tools.secret_noise(d, f(1, "curl-auth-user")), "placeholder")
        self.assertEqual(tools.secret_noise(d, f(2, match="Idempotency-Key: REDACTED")), "not-a-secret-name")
        self.assertEqual(tools.secret_noise(d, f(3)), "identifier")
        self.assertIsNone(tools.secret_noise(d, f(4)))          # a real key shape is kept
        self.assertEqual(tools.secret_noise(d, f(5)), "public-url-id")
        self.assertIsNone(tools.secret_noise(d, f(6)))          # api_key in a URL is a real leak

    def test_aws_key_id_alone_is_low(self):
        kid = "AKIA" + "Y4H7QWERTYUIOPAS"
        aws = {"RuleID": "aws-access-token"}
        self.assertIn("key ID only", tools.secret_public("a.md", aws, kid, "key: " + kid))
        self.assertIsNone(tools.secret_public("a.md", aws, kid, "id=" + kid + "\nsecret=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"))


class SecretNoiseTests(Fixture):
    def test_secret_in_test_file_skipped_and_history_duplicate_dropped(self):
        import config
        self.assertEqual(config.secret_skipped("src/lib/a.test.ts", {"skip_tests": True}), "skip-name")
        self.assertIsNone(config.secret_skipped("src/lib/a.test.ts", {"skip_tests": False}))
        if not shutil.which("gitleaks"):
            self.skipTest("gitleaks not installed")
        run_cli("tools", self.repo)                       # app/secrets.py key is in current files and history
        lf = json.loads(pathlib.Path(self.repo, ".cybersec/last_findings.json").read_text())
        srcs = [f["source"] for f in lf if f["file"] == "app/secrets.py" and f["class"] == "CWE-798"]
        self.assertEqual(srcs, ["gitleaks"])


class BatchTests(Fixture):
    def add(self, rel, text):
        p = pathlib.Path(self.repo, rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        import subprocess
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)

    def test_batch_bytes(self):
        for i in range(6):
            self.add(f"lib/m{i}.py", "x = 1\n" * 5000)            # 30,000 bytes each
        b = json.loads(run_cli("batch-next", self.repo, "--max-bytes", "70000")[1])
        self.assertLessEqual(b["bytes"], 70000)
        self.assertGreaterEqual(b["batches_estimate"], 3)

    def test_batch_groups_imports(self):
        self.add("src/routes/r.ts", "import { q } from '../lib/q';\nexport const r = () => q();\n")
        self.add("src/lib/q.ts", "export const q = () => 1;\n")
        b = json.loads(run_cli("batch-next", self.repo, "--max-files", "2")[1])
        self.assertEqual(b["read_set"], ["app/api.py", "app/search.py"])        # python: from app.search import
        rs = json.loads(run_cli("batch-next", self.repo)[1])["read_set"]
        self.assertEqual(rs[rs.index("src/routes/r.ts") + 1], "src/lib/q.ts")   # ts: from '../lib/q'

    def test_priority(self):
        import batching
        self.assertEqual(batching.rank("src/organize.ts", 0), 2)
        self.assertEqual(batching.rank("src/lib/x.ts", batching.score("const c = supabaseAdmin.from('t')")), 0)
        self.assertEqual(batching.rank("src/api/x.ts", 0), 0)

    def test_batch_context(self):
        self.write_tool_finding()
        run_cli("batch-next", self.repo)
        ctx = json.loads(pathlib.Path(self.repo, ".cybersec/batch.json").read_text())["context"]
        self.assertEqual([f["id"] for f in ctx["tool_findings"]], ["F-tool"])

    def write_tool_finding(self):
        p = pathlib.Path(self.repo, ".cybersec", "last_findings.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps([{"id": "F-tool", "source": "semgrep", "class": "CWE-89", "file": "app/search.py",
                                  "lines": "4-4", "evidence": "x", "severity": "high"}]))


HIGH = {"id": "F-aaaaaaaaaaaa", "source": "gitleaks", "class": "CWE-798", "severity": "high", "status": "new",
        "verdict": "new", "file": "app/k.py", "lines": "1-1", "evidence": "aws-access-token app/k.py:1", "fix_hint": "Rotate."}


class OpsTests(unittest.TestCase):
    def test_notify_posts_once(self):
        import http.server
        import threading
        import notify
        posts = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        root = pathlib.Path(tempfile.mkdtemp(), "repo")
        (root / ".cybersec").mkdir(parents=True)
        hook = root.parent / "slack_webhook"
        hook.write_text(f"http://127.0.0.1:{srv.server_port}/hook")
        hook.chmod(0o600)
        try:
            first = notify.run(root, [HIGH], hook)
            second = notify.run(root, [HIGH], hook)
        finally:
            srv.shutdown()
        self.assertEqual((first["notified"], second["notified"]), (1, 0))
        self.assertEqual(len(posts), 1)
        self.assertIn("[high] CWE-798 app/k.py:1-1 (gitleaks)", posts[0]["text"])

    def test_notify_mode_check(self):
        import notify
        hook = pathlib.Path(tempfile.mkdtemp(), "slack_webhook")
        hook.write_text("http://127.0.0.1:9/hook")
        hook.chmod(0o644)
        self.assertEqual(notify.webhook_url(hook), (None, "mode"))
        root = pathlib.Path(tempfile.mkdtemp())
        (root / ".cybersec").mkdir()
        self.assertEqual(notify.run(root, [HIGH], hook)["skipped"], "mode")

    def test_sarif(self):
        import sarif
        doc = sarif.build([HIGH, dict(HIGH, id="F-b", verdict="false_positive"), dict(HIGH, id="F-c", status="fixed")])
        self.assertEqual(doc["version"], "2.1.0")
        res = doc["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["level"], "error")
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(res[0]["partialFingerprints"]["cybersecId/v1"], HIGH["id"])
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["rules"][0]["id"], "gitleaks:CWE-798")


class OpsFixtureTests(Fixture):
    def test_fail_on(self):
        import subprocess
        self.assertEqual(run_cli("tools", self.repo, "--no-history", "--fail-on", "high")[0], 6)   # seeded secret, new
        self.assertEqual(run_cli("tools", self.repo, "--no-history", "--fail-on", "high")[0], 0)   # now open, not new
        self.assertEqual(run_cli("tools", self.repo, "--no-history")[0], 0)

    def test_stats(self):
        p = pathlib.Path(self.repo, ".cybersec", "last_findings.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps([dict(HIGH, id="a"), dict(HIGH, id="b"), dict(HIGH, id="c"), dict(HIGH, id="d", source="agent")]))
        for fid, v in (("a", "real"), ("b", "false_positive"), ("d", "accepted_risk")):
            run_cli("verdict", self.repo, fid, v, "test")
        rows = json.loads(run_cli("stats", self.repo)[1])
        self.assertEqual(rows["gitleaks"], {"findings": 3, "real": 1, "false_positive": 1, "accepted_risk": 0,
                                            "unreviewed": 1, "precision": "0.50"})
        self.assertEqual(rows["agent"]["precision"], "n/a")


class ConfigTests(unittest.TestCase):
    def test_config_verify_jwt(self):
        samples = str(pathlib.Path(__file__).resolve().parent.parent / "rules" / "samples")
        st, f = tools.config_findings(samples, {"skip_tests": False})
        self.assertEqual(st, "ran")
        self.assertEqual([(x["file"], x["lines"], x["evidence"]) for x in f],
                         [("supabase/config.toml", "1", "verify_jwt = false for function open-hook")])


LINT = {"name": "auth_rls_initplan", "title": "Auth RLS Initialization Plan", "level": "WARN", "facing": "EXTERNAL",
        "categories": ["PERFORMANCE"], "description": "Re-evaluates auth.uid() per row.", "detail": "Table public.t policy p",
        "remediation": "https://supabase.com/docs/guides/database/database-linter?lint=0003_auth_rls_initplan",
        "metadata": {}, "cache_key": "auth_rls_initplan_public_t_p"}
MINI_SPLINTER = ("set local search_path = '';\ndo $$ begin perform 1; end $$;\n\n(\nselect 'a' as name)\nunion all\n(\nselect 'b')")


class SupabaseTests(unittest.TestCase):
    def test_token_runs_every_supabase_check(self):
        import http.server
        import threading
        import supabase_checks as sc
        seen = []
        auth = {"mailer_autoconfirm": True, "external_email_enabled": True, "security_captcha_enabled": False,
                "disable_signup": False, "password_hibp_enabled": True, "password_min_length": 8,
                "mfa_totp_enroll_enabled": True, "mfa_web_authn_enroll_enabled": False, "mfa_phone_enroll_enabled": False,
                "mailer_otp_exp": 600, "refresh_token_rotation_enabled": True, "jwt_exp": 3600,
                "mailer_secure_email_change_enabled": True, "sms_test_otp": "", "external_phone_enabled": False,
                "oauth_server_enabled": False, "oauth_server_allow_dynamic_registration": False,
                "smtp_pass": "SMTP-SECRET",
                "uri_allow_list": "https://app.example.com/**,https://*.vercel.app/**,http://localhost:3000,"
                                  "com.example.app://**,capacitor://localhost/**,http://staging.example.com"}
        gets = {"config/auth": auth,
                "network-restrictions": {"config": {"dbAllowedCidrs": ["0.0.0.0/0"], "dbAllowedCidrsV6": []}},
                "ssl-enforcement": {"currentConfig": {"database": False}},
                "postgrest": {"db_schema": "public,storage,graphql_public", "max_rows": 1000},
                "database/backups": {"pitr_enabled": False},
                "storage/buckets": [{"name": "avatars", "public": True, "allowed_mime_types": None},
                                    {"name": "docs", "public": False}],
                "functions": [{"slug": "hook", "verify_jwt": False}, {"slug": "api", "verify_jwt": True}]}

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, body):
                self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                seen.append(("GET", self.path, self.headers.get("Authorization")))
                sub = self.path.split("/abcdefghijklmnopqrst/", 1)[1]
                if sub.startswith("advisors/"):
                    return self._send({"lints": [LINT] if sub.endswith("performance") else
                                       [dict(LINT, name="rls_disabled_in_public", level="ERROR", categories=["SECURITY"],
                                             cache_key="rls_x")]})
                self._send(gets[sub])

            def do_POST(self):
                q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["query"]
                seen.append(("POST", self.path, q[:30]))
                if "unindexed" in q or "select 'a'" in q:          # splinter: same lint twice, merged on cache_key
                    return self._send([{"coalesce": [dict(LINT, name="rls_policy_always_true", categories=["SECURITY"],
                                                          cache_key="always_t"), LINT]}])
                if "heap_blks_hit" in q:
                    return self._send([{"ratio": 0.5}])
                self._send([])

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        old, old_sql = sc.API_BASE, sc.splinter_sql
        sc.API_BASE = f"http://127.0.0.1:{srv.server_port}" + "/v1/projects/{ref}/"
        sc.splinter_sql = lambda cache=None: MINI_SPLINTER
        os.environ["SUPABASE_ACCESS_TOKEN"] = "pat-test"
        try:
            st, f, notes = sc.run("/x", {"supabase": {}}, "https://abcdefghijklmnopqrst.supabase.co", "", "abcdefghijklmnopqrst.supabase.co")
            runner = sc.sql_runner({"supabase": {}}, "https://abcdefghijklmnopqrst.supabase.co", "")
        finally:
            sc.API_BASE, sc.splinter_sql = old, old_sql
            del os.environ["SUPABASE_ACCESS_TOKEN"]
            srv.shutdown()
        self.assertEqual((st["advisors"], st["settings"], st["dbhealth"]), ("ran", "ran", "ran"))
        rules = sorted(x["rule"] for x in f)
        self.assertEqual(rules, sorted(["auth_rls_initplan", "rls_disabled_in_public", "rls_policy_always_true", "cache_hit",
                                        "auth_email_autoconfirm", "auth_no_captcha", "auth_redirect_wildcard_host",
                                        "auth_redirect_localhost", "auth_redirect_http", "db_network_open", "db_ssl_not_enforced",
                                        "api_extra_schemas", "pitr_off", "storage_public_buckets", "edge_function_no_jwt"]))
        by = {x["rule"]: x for x in f}
        self.assertEqual(by["auth_redirect_wildcard_host"]["objects"], ["https://*.vercel.app/**"])
        self.assertEqual(by["auth_redirect_localhost"]["objects"], ["http://localhost:3000"])
        self.assertEqual(by["auth_redirect_http"]["objects"], ["http://staging.example.com"])
        self.assertEqual(by["edge_function_no_jwt"]["objects"], ["hook"])
        self.assertEqual(by["api_extra_schemas"]["objects"], ["storage"])
        self.assertEqual(by["auth_rls_initplan"]["severity"], "low")
        self.assertTrue(all(m == "GET" or path.endswith("/database/query/read-only") for m, path, _ in seen))
        self.assertTrue(callable(runner))
        self.assertNotIn("pat-test", json.dumps(f) + json.dumps(notes))
        self.assertNotIn("SMTP-SECRET", json.dumps(f) + json.dumps(notes))

    def test_missing_setting_field_gives_a_note(self):
        import supabase_config as scfg
        f, notes = scfg.findings(lambda path: {} if path == "config/auth" else (_ for _ in ()).throw(OSError()), "h")
        self.assertEqual(f, [])
        self.assertTrue(any("fields not in the API response" in n and "mailer_autoconfirm" in n for n in notes))
        self.assertTrue(any("network-restrictions not read" in n for n in notes))

    def test_splinter_script_and_checksum(self):
        import supabase_checks as sc
        script = sc.splinter_script(MINI_SPLINTER)
        self.assertTrue(script.startswith("begin read only;\nset local search_path"))
        self.assertIn("select coalesce(jsonb_agg(x), '[]') from ((\nselect 'a' as name)\nunion all\n(\nselect 'b')) x;", script)
        self.assertTrue(script.rstrip().endswith("commit;"))
        cache = pathlib.Path(tempfile.mkdtemp())
        (cache / "splinter-2026.11.0.sql").write_text("tampered")
        with self.assertRaises(RuntimeError):
            sc.splinter_sql(cache)

    def test_health_findings(self):
        import supabase_checks as sc
        rows = {"cache_hit": [{"ratio": 0.85}], "seq_scans": [{"t": "big", "seq_scan": 900, "idx_scan": 0, "rows": 50000}],
                "slow_queries": [{"q": "select 1", "calls": 20, "mean_ms": 900}], "long_running": [], "dead_tuples": None,
                "connections": [{"used": 90, "max": 100}]}
        f = sc.health_findings(rows, "h")
        self.assertEqual(sorted((x["rule"], x["severity"]) for x in f),
                         [("cache_hit", "medium"), ("connections", "high"), ("seq_scans", "medium"), ("slow_queries", "medium")])

    def test_lints_group_per_rule_except_direct_exposure(self):
        import supabase_checks as sc
        def lint(name, level, cat, table):
            return {"name": name, "title": name, "level": level, "categories": [cat], "detail": f"`public.{table}`",
                    "metadata": {"schema": "public", "name": table}, "cache_key": f"{name}_{table}"}
        lints = [lint("multiple_permissive_policies", "WARN", "PERFORMANCE", t) for t in ("a", "b", "c")]
        lints += [lint("rls_policy_always_true", "WARN", "SECURITY", t) for t in ("a", "b")]
        lints += [lint("rls_disabled_in_public", "ERROR", "SECURITY", "d")]
        f = sc.lint_findings(lints, "h")
        by = {}
        for x in f:
            by.setdefault(x["rule"], []).append(x)
        self.assertEqual(len(by["multiple_permissive_policies"]), 1)
        g = by["multiple_permissive_policies"][0]
        self.assertEqual((g["objects"], g["severity"]), (["public.a", "public.b", "public.c"], "low"))
        self.assertEqual(len(by["rls_policy_always_true"]), 2)
        self.assertEqual(by["rls_disabled_in_public"][0]["severity"], "high")
        self.assertIn("3 objects", tools.objects_html(g))
        d = sc.lint_findings([lint("anon_dynamic_sql_function_executable", "ERROR", "SECURITY", "f")], "h")[0]
        self.assertEqual((d["severity"], d["confidence"]), ("high", "likely"))
        self.assertIn("%L", d["fix_hint"])

    def test_psql_path_runs_splinter_and_health_read_only(self):
        import supabase_checks as sc
        d = tempfile.mkdtemp()
        log = os.path.join(d, "calls.log")
        fake = pathlib.Path(d, "psql")
        fake.write_text(f"""#!/usr/bin/env python3
import os, sys, json
script = sys.stdin.read()
open({log!r}, "a").write(os.environ.get("PGOPTIONS", "") + "|" + script[:40].replace("\\n", " ") + "\\n")
if "begin read only" in script:
    print(json.dumps([{json.dumps(LINT)}]))
elif "heap_blks_hit" in script:
    print('[{{"ratio": 0.5}}]')
elif "seq_tup_read" in script:                       # real psql json_agg style: one row per line
    print('[{{"t": "a", "seq_scan": 9, "idx_scan": 0, "rows": 20000}}, ')
    print(' {{"t": "b", "seq_scan": 8, "idx_scan": 1, "rows": 30000}}]')
else:
    print('[]')
""")
        fake.chmod(0o755)
        old_path, old_sql = os.environ["PATH"], sc.splinter_sql
        os.environ["PATH"] = d + os.pathsep + old_path
        sc.splinter_sql = lambda cache=None: MINI_SPLINTER
        try:
            st, f, notes = sc.run("/x", {"supabase": {}}, "", "postgresql://ro@localhost/db", "localhost")
        finally:
            os.environ["PATH"], sc.splinter_sql = old_path, old_sql
        self.assertEqual((st["advisors"], st["dbhealth"]), ("ran", "ran"))
        self.assertEqual(sorted(x["rule"] for x in f), ["auth_rls_initplan", "cache_hit", "seq_scans", "seq_scans"])
        self.assertTrue(all("default_transaction_read_only=on" in ln for ln in open(log).read().splitlines()))


class GitIgnoredSecretTests(unittest.TestCase):
    def test_ignored_untracked_files_are_not_leaks(self):
        d = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", d], check=True)
        pathlib.Path(d, ".gitignore").write_text(".env\n")
        for n in (".env", "app.py", "forced.env"):
            pathlib.Path(d, n).write_text("x\n")
        subprocess.run(["git", "-C", d, "add", ".gitignore", "app.py"], check=True)
        self.assertEqual(tools.git_ignored(d, {".env", "app.py", "forced.env"}), {".env"})
        self.assertEqual(tools.git_ignored(tempfile.mkdtemp(), {".env"}), set())


class ScannerParseTests(unittest.TestCase):
    def test_zizmor_parse(self):
        f = tools.parse_zizmor("/repo", json.loads((DATA / "zizmor.json").read_text()))
        self.assertEqual([(x["class"], x["severity"], x["file"], x["lines"]) for x in f],
                         [("template-injection", "high", ".github/workflows/bad.yml", "10")])
        self.assertIn("github.event.issue.title", f[0]["evidence"])

    def test_zizmor_groups_per_file(self):
        item = json.loads((DATA / "zizmor.json").read_text())[0]
        two = [item, json.loads(json.dumps(item))]
        two[1]["locations"][0]["concrete"]["location"]["start_point"]["row"] = 20
        f = tools.parse_zizmor("/repo", two)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["lines"], "10, 21")
        self.assertIn("(+1 more in this file)", f[0]["evidence"])

    def test_trivy_parse(self):
        f = tools.parse_trivy("/repo", json.loads((DATA / "trivy.json").read_text()))
        self.assertEqual(sorted((x["class"], x["severity"], x["file"]) for x in f),
                         [("DS-0002", "high", "Dockerfile"), ("DS-0026", "low", "Dockerfile")])

    def test_missing_tool_status(self):
        which, tools.shutil.which = tools.shutil.which, (lambda t: None)
        d = tempfile.mkdtemp()
        pathlib.Path(d, ".github", "workflows").mkdir(parents=True)
        try:
            self.assertEqual(tools.zizmor_findings(d, {})[0], "missing")
            self.assertEqual(tools.trivy_findings(d, {})[0], "missing")
        finally:
            tools.shutil.which = which


if __name__ == "__main__":
    unittest.main()
