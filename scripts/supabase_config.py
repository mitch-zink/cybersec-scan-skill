"""Supabase project settings through the Management API (GET only). Stdlib only.
Field names come from real v1 responses (2026-11). A missing field gives a note, never a silent pass.
Secret fields (smtp_pass, *_secret, hook secrets, sms_test_otp values) are never read into findings."""
import urllib.parse

GETS = ("config/auth", "network-restrictions", "ssl-enforcement", "postgrest", "database/backups",
        "storage/buckets", "functions")
API_SCHEMAS = {"public", "graphql_public"}
# Our rule -> advisor lint that already reports it (skip ours when the lint is present).
SAME_AS_LINT = {"auth_leaked_password_protection_off": "auth_leaked_password_protection",
                "auth_no_mfa": "auth_insufficient_mfa_options", "auth_otp_long_expiry": "auth_otp_long_expiry"}


def _f(rule, sev, detail, fix, host, owasp="A05", confidence="confirmed", objects=None):
    f = {"source": "supabase-config", "rule": rule, "class": rule, "severity": sev, "owasp": owasp,
         "confidence": confidence, "scope": "live", "file": f"supabase:{host}", "lines": "-",
         "evidence": f"{rule}: {detail}"[:300], "fp": f"{rule}", "fix_hint": fix}
    if objects:
        f["objects"] = sorted(objects)
    return f


APP_ORIGINS = ("capacitor://localhost", "ionic://localhost")   # mobile app shells, not dev servers


def _redirect_issues(allow_list):
    """Wildcard web hosts, plain-http hosts and localhost in the auth redirect allow list.
    Custom app schemes (com.example.app://) are deep links, not web hosts: skipped."""
    wild, http, local = [], [], []
    for u in [x.strip() for x in (allow_list or "").split(",") if x.strip()]:
        scheme = u.split("://", 1)[0].lower() if "://" in u else "https"
        if scheme not in ("http", "https") or u.lower().startswith(APP_ORIGINS):
            continue
        host = urllib.parse.urlsplit(u if "://" in u else "https://" + u).netloc.split("@")[-1]
        name = host.rsplit(":", 1)[0].lower()
        if "*" in host:
            wild.append(u)
        if name in ("localhost", "127.0.0.1", "0.0.0.0", "[::1]"):
            local.append(u)
        elif scheme == "http":
            http.append(u)
    return wild, http, local


def auth_checks(a, host, need):
    out = []
    if need(a, "mailer_autoconfirm", "external_email_enabled") and a["mailer_autoconfirm"] and a["external_email_enabled"]:
        out.append(_f("auth_email_autoconfirm", "medium", "email sign-ups are confirmed with no email check",
                      "Turn on Confirm email (Auth > Providers > Email). Else anyone can sign up as any address.", host, "A07"))
    if need(a, "security_captcha_enabled", "disable_signup") and not a["security_captcha_enabled"] and not a["disable_signup"]:
        out.append(_f("auth_no_captcha", "low", "sign-ups are open and no CAPTCHA is set",
                      "Turn on CAPTCHA (Auth > Attack protection) to stop scripted sign-ups.", host, "A07"))
    if need(a, "password_hibp_enabled") and not a["password_hibp_enabled"]:
        out.append(_f("auth_leaked_password_protection_off", "medium", "leaked-password check (HaveIBeenPwned) is off",
                      "Turn on leaked password protection (Auth > Attack protection).", host, "A07"))
    if need(a, "password_min_length") and (a["password_min_length"] or 0) < 8:
        out.append(_f("auth_short_passwords", "medium", f"minimum password length is {a['password_min_length']}",
                      "Set the minimum password length to 8 or more.", host, "A07"))
    if need(a, "mfa_totp_enroll_enabled", "mfa_web_authn_enroll_enabled", "mfa_phone_enroll_enabled") and not (
            a["mfa_totp_enroll_enabled"] or a["mfa_web_authn_enroll_enabled"] or a["mfa_phone_enroll_enabled"]):
        out.append(_f("auth_no_mfa", "low", "no MFA factor can be enrolled", "Turn on TOTP MFA (Auth > MFA).", host, "A07"))
    if need(a, "mailer_otp_exp") and (a["mailer_otp_exp"] or 0) > 3600:
        out.append(_f("auth_otp_long_expiry", "low", f"email OTP and links stay valid for {a['mailer_otp_exp']} s",
                      "Set the email OTP expiry to 3600 s or less.", host, "A07"))
    if need(a, "refresh_token_rotation_enabled") and not a["refresh_token_rotation_enabled"]:
        out.append(_f("auth_refresh_rotation_off", "medium", "refresh token rotation is off",
                      "Turn on refresh token rotation so a stolen refresh token stops working after one use.", host, "A07"))
    if need(a, "jwt_exp") and (a["jwt_exp"] or 0) > 86400:
        out.append(_f("auth_long_jwt", "low", f"access tokens live {a['jwt_exp']} s",
                      "Set the JWT expiry to 3600 s; refresh tokens keep users signed in.", host, "A07"))
    if need(a, "mailer_secure_email_change_enabled") and not a["mailer_secure_email_change_enabled"]:
        out.append(_f("auth_insecure_email_change", "low", "email change needs confirmation from the new address only",
                      "Turn on Secure email change so both addresses must confirm.", host, "A07"))
    if need(a, "sms_test_otp") and a.get("external_phone_enabled") and a["sms_test_otp"]:
        out.append(_f("auth_sms_test_otp", "medium", "test phone numbers with fixed OTP codes are set",
                      "Remove the test OTP numbers in production (Auth > Providers > Phone).", host, "A07"))
    if need(a, "oauth_server_enabled", "oauth_server_allow_dynamic_registration") and a["oauth_server_enabled"] \
            and a["oauth_server_allow_dynamic_registration"]:
        out.append(_f("auth_oauth_dynamic_registration", "low", "the OAuth server lets any client register itself",
                      "Keep this on only if MCP or other public clients need it; consent screens must name the client.",
                      host, "A07", "likely"))
    if need(a, "uri_allow_list"):
        wild, http, local = _redirect_issues(a["uri_allow_list"])
        if wild:
            out.append(_f("auth_redirect_wildcard_host", "high", f"{len(wild)} redirect URLs allow any subdomain",
                          "Use exact hosts. A wildcard host lets any matching site receive auth tokens and codes. "
                          "On shared hosts (vercel.app, netlify.app, pages.dev) anyone can create a project whose "
                          "default URL matches the pattern.",
                          host, "A01", objects=wild))
        if http:
            out.append(_f("auth_redirect_http", "medium", f"{len(http)} redirect URLs use plain http",
                          "Use https redirect URLs only.", host, "A02", objects=http))
        if local:
            out.append(_f("auth_redirect_localhost", "low", f"{len(local)} localhost redirect URLs in this project",
                          "Remove localhost redirects from production; use a separate dev project.", host, objects=local))
    return out


def findings(get, host, lint_names=()):
    """get(path) returns the parsed JSON. Returns (findings, notes)."""
    out, notes, missing = [], [], []

    def need(d, *keys):
        gone = [k for k in keys if k not in d]
        missing.extend(gone)
        return not gone
    data = {}
    for path in GETS:
        try:
            data[path] = get(path)
        except Exception as e:                           # one failed endpoint must not stop the others
            notes.append(f"Supabase settings: {path} not read ({type(e).__name__}).")
    a = data.get("config/auth")
    if isinstance(a, dict):
        out += [f for f in auth_checks(a, host, need) if SAME_AS_LINT.get(f["rule"]) not in lint_names]
    n = data.get("network-restrictions")
    if isinstance(n, dict) and need(n, "config"):
        c = n["config"] or {}
        open_ = [x for x in (c.get("dbAllowedCidrs") or []) + (c.get("dbAllowedCidrsV6") or []) if x in ("0.0.0.0/0", "::/0")]
        if open_:
            out.append(_f("db_network_open", "medium", "the database accepts connections from any IP (" + ", ".join(open_) + ")",
                          "Restrict database access to known IPs (Settings > Database > Network restrictions). "
                          "The REST API and pooler stay reachable.", host))
    s = data.get("ssl-enforcement")
    if isinstance(s, dict) and need(s, "currentConfig"):
        if not (s["currentConfig"] or {}).get("database"):
            out.append(_f("db_ssl_not_enforced", "medium", "the database accepts connections without SSL",
                          "Turn on SSL enforcement (Settings > Database > SSL).", host, "A02"))
    pg = data.get("postgrest")
    if isinstance(pg, dict) and need(pg, "db_schema", "max_rows"):
        extra = sorted({x.strip() for x in (pg["db_schema"] or "").split(",") if x.strip()} - API_SCHEMAS)
        if extra:
            out.append(_f("api_extra_schemas", "medium", f"the Data API exposes schemas: {', '.join(extra)}",
                          "Expose only the schemas the client needs (Settings > API > Exposed schemas). "
                          "Every table there is reachable with the anon key, so RLS must cover all of them.",
                          host, "A01", objects=extra))
        if not pg["max_rows"] or pg["max_rows"] > 10000:
            out.append(_f("api_max_rows_high", "low", f"max rows per request is {pg['max_rows'] or 'unlimited'}",
                          "Set max rows to 1000 or less to limit bulk reads.", host, "A04"))
    b = data.get("database/backups")
    if isinstance(b, dict) and need(b, "pitr_enabled"):
        if not b["pitr_enabled"]:
            out.append(_f("pitr_off", "low", "point-in-time recovery is off (daily backups only)",
                          "Turn on PITR if losing up to a day of data is not acceptable.", host, "A05"))
    bk = data.get("storage/buckets")
    if isinstance(bk, list):
        pub = [x.get("name", "?") + ("" if x.get("allowed_mime_types") else " (any file type)")
               for x in bk if x.get("public")]
        if pub:
            out.append(_f("storage_public_buckets", "low", f"{len(pub)} public buckets: anyone with a file URL can read it",
                          "Keep a bucket public only for files meant for everyone; use signed URLs for the rest.",
                          host, "A01", "likely", pub))
    fn = data.get("functions")
    if isinstance(fn, list):
        nojwt = [x.get("slug", "?") for x in fn if x.get("verify_jwt") is False]
        if nojwt:
            out.append(_f("edge_function_no_jwt", "medium", f"{len(nojwt)} of {len(fn)} edge functions skip the JWT check",
                          "Each of these must check auth in its own code (or a webhook signature). "
                          "Set verify_jwt = true where the caller is a signed-in user.", host, "A07", "likely", nojwt))
    if missing:
        notes.append("Supabase settings: fields not in the API response, checks skipped: " + ", ".join(sorted(set(missing))) + ".")
    return out, notes
