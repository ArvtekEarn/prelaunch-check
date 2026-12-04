#!/usr/bin/env python3
"""prelaunch-check: what an outsider can see of your deployed web app.

Stdlib only. Passive by default (the page, its scripts, its headers: what any
browser downloads). With --authorized it also runs light active probes against
YOUR app: exposed files, Supabase / Firebase reads with the public key, CORS.

It never prints data values: for readable tables it shows column names only.
Only scan apps you own or have written permission to test.

Exit code: 2 if a critical finding, 1 if a high one, else 0.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field, asdict

__version__ = "0.1.0"
UA = f"prelaunch-check/{__version__} (+https://github.com/ArvtekEarn/prelaunch-check)"
MAX_BYTES = 4_000_000
MAX_SCRIPTS = 40
MAX_TABLES = 30
TIMEOUT = 12
DELAY = 0.15  # seconds between active requests

# Hosts, module-level so tests can point them at a local server.
FIRESTORE_BASE = "https://firestore.googleapis.com/v1"
FIREBASE_STORAGE_BASE = "https://firebasestorage.googleapis.com/v0"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    severity: str
    id: str
    title: str
    where: str
    fix: str
    evidence: str = ""


@dataclass
class Report:
    url: str
    mode: str
    findings: list = field(default_factory=list)
    checked: list = field(default_factory=list)
    scripts: list = field(default_factory=list)

    def add(self, *a, **k):
        f = Finding(*a, **k)
        key = (f.id, f.where, f.evidence)
        if not any((x.id, x.where, x.evidence) == key for x in self.findings):
            self.findings.append(f)


# ---------------------------------------------------------------- HTTP

@dataclass
class Resp:
    status: int
    headers: dict  # lower-case keys; set-cookie as list
    body: str
    url: str


def fetch(url, headers=None, method="GET", insecure=False):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, method=method)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        r = urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx)
        status = r.status
    except urllib.error.HTTPError as e:
        r, status = e, e.code
    except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError, OSError) as e:
        return Resp(0, {}, f"{type(e).__name__}: {e}", url)
    raw = r.read(MAX_BYTES) if r else b""
    hdrs = {}
    for k, v in (r.headers.items() if r and r.headers else []):
        k = k.lower()
        if k == "set-cookie":
            hdrs.setdefault(k, []).append(v)
        else:
            hdrs[k] = v
    return Resp(status, hdrs, raw.decode("utf-8", "replace"), getattr(r, "url", url) or url)


# ---------------------------------------------------------------- secrets

def _jwt_payload(tok):
    try:
        p = tok.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return None


def mask(s):
    return s[:8] + "…" + s[-4:] if len(s) > 16 else s[:4] + "…"


# (id, regex, severity, title, fix)
SECRET_PATTERNS = [
    ("openai-key", r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{40,}",
     "critical", "OpenAI API key in front-end code",
     "Revoke it at platform.openai.com now, then call OpenAI only from a server route / edge function that reads the key from a server env var."),
    ("anthropic-key", r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}",
     "critical", "Anthropic API key in front-end code",
     "Revoke it in the Claude Console now; call the API only from server code."),
    ("stripe-secret", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}",
     "critical", "Stripe live secret/restricted key in front-end code",
     "Roll the key in the Stripe dashboard now; only the publishable key (pk_live_) belongs in the browser."),
    ("aws-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
     "critical", "AWS access key ID in front-end code",
     "Deactivate the key in IAM, check CloudTrail for use, and move AWS calls server-side."),
    ("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{60,}",
     "critical", "GitHub token in front-end code",
     "Revoke it in GitHub settings and move the call server-side."),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
     "critical", "Slack token in front-end code", "Revoke it and move the call server-side."),
    ("slack-webhook", r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+",
     "high", "Slack incoming webhook URL in front-end code",
     "Anyone can post to your Slack with it. Regenerate it and post from a server route."),
    ("discord-webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
     "high", "Discord webhook URL in front-end code", "Regenerate it and post from a server route."),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
     "critical", "SendGrid API key in front-end code", "Delete the key in SendGrid and send email from server code."),
    ("resend-key", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b",
     "critical", "Resend API key in front-end code", "Delete it in Resend and send email from server code."),
    ("twilio-key", r"\bSK[0-9a-fA-F]{32}\b",
     "high", "Possible Twilio API key in front-end code", "If it is Twilio, revoke it and move the call server-side."),
    ("google-oauth-secret", r"\bGOCSPX-[A-Za-z0-9_-]{28}\b",
     "critical", "Google OAuth client secret in front-end code", "Reset the client secret in Google Cloud console."),
    ("private-key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
     "critical", "Private key in front-end code", "Treat it as compromised: rotate it and keep it server-side."),
    ("db-url", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:'\"/@]+:[^\s'\"@]{3,}@[^\s'\"]+",
     "critical", "Database connection string with password in front-end code",
     "Change the database password now; the browser must never talk to the database directly with credentials."),
    ("supabase-secret", r"\bsb_secret_[A-Za-z0-9_-]{20,}",
     "critical", "Supabase secret key in front-end code",
     "It bypasses Row Level Security. Revoke it in Supabase → Settings → API keys; use the publishable key in the browser."),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b",
     "info", "Google API key in front-end code",
     "Normal for Firebase/Maps, but restrict it (HTTP referrers + only the APIs you use) in Google Cloud → Credentials."),
]
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def scan_secrets(text, where, rep):
    for sid, rx, sev, title, fix in SECRET_PATTERNS:
        for m in re.finditer(rx, text):
            rep.add(sev, sid, title, where, fix, mask(m.group(0)))
    for m in JWT_RE.finditer(text):
        p = _jwt_payload(m.group(0)) or {}
        if p.get("role") == "service_role":
            rep.add("critical", "supabase-service-role", "Supabase service_role key in front-end code", where,
                    "This key ignores Row Level Security: anyone can read and change every table. Rotate the JWT secret / "
                    "service key in Supabase now and use only the anon/publishable key in the browser.", mask(m.group(0)))


# ---------------------------------------------------------------- discovery

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
MODULEPRELOAD_RE = re.compile(r"<link[^>]+href=[\"']([^\"']+\.m?js(?:\?[^\"']*)?)[\"']", re.I)
INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)
JS_REF_RE = re.compile(r"[\"'`]((?:\.{1,2}/|/)[A-Za-z0-9_./@-]+\.m?js)[\"'`]")
SOURCEMAP_RE = re.compile(r"//# sourceMappingURL=(\S+)\s*$", re.M)

SUPA_URL_RE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
SUPA_CLIENT_RE = re.compile(r"createClient\)?\(\s*[\"'](https?://[^\"']+)[\"']\s*,\s*[\"']([^\"']+)[\"']")
SUPA_PUB_RE = re.compile(r"\bsb_publishable_[A-Za-z0-9_-]{20,}")
SUPA_FROM_RE = re.compile(r"\.from\(\s*[\"'`]([A-Za-z_][A-Za-z0-9_]{0,62})[\"'`]\s*\)")
FB_RTDB_RE = re.compile(r"https://[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)")
FB_DBURL_RE = re.compile(r"databaseURL\s*[:=]\s*[\"']([^\"']+)[\"']")
FB_PROJECT_RE = re.compile(r"projectId\s*[:=]\s*[\"']([a-z0-9-]{4,40})[\"']")
FB_BUCKET_RE = re.compile(r"storageBucket\s*[:=]\s*[\"']([a-z0-9._-]{4,80})[\"']")
FB_COLL_RE = re.compile(r"collection\(\s*[A-Za-z_$][\w$]*\s*,\s*[\"'`]([A-Za-z0-9_-]{1,60})[\"'`]")

SENSITIVE_COL_RE = re.compile(r"pass(word)?|secret|token|api_?key|email|phone|address|iban|card|ssn|birth|salary|stripe", re.I)


def same_site(a, b):
    return urllib.parse.urlsplit(a).netloc == urllib.parse.urlsplit(b).netloc


def collect_scripts(base_url, html, rep, insecure):
    """Return {url_or_label: text} for inline + same-site scripts, following chunk refs once or twice."""
    out = {}
    for i, s in enumerate(INLINE_SCRIPT_RE.findall(html)):
        if s.strip():
            out[f"inline script #{i + 1}"] = s
    queue = []
    for src in SCRIPT_SRC_RE.findall(html) + MODULEPRELOAD_RE.findall(html):
        queue.append(urllib.parse.urljoin(base_url, src))
    seen = set()
    while queue and len(seen) < MAX_SCRIPTS:
        u = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        r = fetch(u, insecure=insecure)
        if r.status != 200:
            continue
        out[u] = r.body
        rep.scripts.append(u)
        for ref in JS_REF_RE.findall(r.body):
            v = urllib.parse.urljoin(u, ref)
            if same_site(v, base_url) and v not in seen:
                queue.append(v)
    return out


# ---------------------------------------------------------------- passive checks

def check_transport(url, rep, insecure):
    p = urllib.parse.urlsplit(url)
    if p.scheme == "https" and p.hostname not in ("localhost", "127.0.0.1"):
        r = fetch(urllib.parse.urlunsplit(("http",) + tuple(p[1:])), insecure=insecure)
        rep.checked.append("http→https redirect")
        if r.status == 200 and r.url.startswith("http://"):
            rep.add("medium", "no-https-redirect", "Plain http:// serves the site without redirecting to https", "http://" + p.netloc,
                    "Turn on 'force HTTPS' in your host (Vercel/Netlify do it by default; check custom domains).")
    elif p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1"):
        rep.add("high", "no-https", "Site scanned over plain http", url, "Serve it over https only.")


def check_headers(resp, rep):
    h = resp.headers
    rep.checked.append("security headers")
    https = resp.url.startswith("https://")
    if https and "strict-transport-security" not in h:
        rep.add("low", "no-hsts", "No Strict-Transport-Security header", resp.url,
                "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.")
    csp = h.get("content-security-policy", "")
    if not csp:
        rep.add("low", "no-csp", "No Content-Security-Policy", resp.url,
                "Add a CSP (start with `default-src 'self'` plus your API/CDN hosts) to limit the damage of any XSS.")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        rep.add("low", "clickjacking", "Page can be framed by any site (no X-Frame-Options / frame-ancestors)", resp.url,
                "Add `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        rep.add("low", "no-nosniff", "No `X-Content-Type-Options: nosniff`", resp.url, "Add the header.")
    if "referrer-policy" not in h:
        rep.add("info", "no-referrer-policy", "No Referrer-Policy", resp.url,
                "Add `Referrer-Policy: strict-origin-when-cross-origin` so tokens in URLs don't leak to other sites.")
    for c in h.get("set-cookie", []):
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        miss = [f for f in ("secure", "httponly") if f not in low]
        if "samesite" not in low:
            miss.append("samesite")
        if miss and re.search(r"sess|auth|token|sid|jwt", name, re.I):
            rep.add("medium", "cookie-flags", f"Session-like cookie `{name}` missing {', '.join(miss)}", resp.url,
                    "Set the cookie with Secure; HttpOnly; SameSite=Lax (or Strict).")


def check_sourcemaps(scripts, rep, insecure, active):
    for u, text in scripts.items():
        if not u.startswith("http"):
            continue
        m = SOURCEMAP_RE.search(text[-500:])
        cand = urllib.parse.urljoin(u, m.group(1)) if m and not m.group(1).startswith("data:") else (u + ".map" if active else None)
        if not cand:
            continue
        r = fetch(cand, insecure=insecure)
        if r.status == 200 and '"mappings"' in r.body and '"sources"' in r.body:
            has_src = '"sourcesContent"' in r.body
            rep.add("medium" if has_src else "low", "sourcemap", "Source map is public" + (" (with full original source)" if has_src else ""),
                    cand, "Disable production source maps (Vite: build.sourcemap=false; Next.js: productionBrowserSourceMaps=false) "
                    "or upload them to your error tracker only. Scan the map too: secrets in source show up there.")
            scan_secrets(r.body, cand, rep)
    rep.checked.append("source maps")


# ---------------------------------------------------------------- active checks

EXPOSED_FILES = [
    ("/.env", re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M), "critical", "`.env` file is downloadable",
     "Remove it from the deployed folder, add it to .gitignore / your host's ignore list, and rotate every secret in it."),
    ("/.env.local", re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M), "critical", "`.env.local` file is downloadable",
     "Remove it from the deployment and rotate every secret in it."),
    ("/.env.production", re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M), "critical", "`.env.production` file is downloadable",
     "Remove it from the deployment and rotate every secret in it."),
    ("/.git/config", re.compile(r"^\[core\]", re.M), "high", "`.git` folder is downloadable (full source and history)",
     "Exclude .git from what you deploy; anyone can rebuild your repo, including old commits with secrets."),
    ("/.git/HEAD", re.compile(r"^ref: refs/"), "high", "`.git` folder is downloadable (full source and history)",
     "Exclude .git from what you deploy."),
    ("/.DS_Store", re.compile(r"Bud1"), "low", "`.DS_Store` is downloadable (lists file names)", "Exclude it from deployments."),
    ("/firebase-debug.log", re.compile(r"\[debug\]"), "medium", "Firebase debug log is public", "Remove it from the deployment."),
]


def check_exposed_files(base, rep, insecure):
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(base))
    rep.checked.append("exposed files (.env, .git, …)")
    for path, sig, sev, title, fix in EXPOSED_FILES:
        time.sleep(DELAY)
        r = fetch(origin + path, insecure=insecure)
        if r.status == 200 and sig.search(r.body[:20000]) and "<html" not in r.body[:500].lower():
            ev = ""
            if path.startswith("/.env"):
                names = re.findall(r"^(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=", r.body, re.M)[:12]
                ev = "variables: " + ", ".join(names)
            rep.add(sev, "exposed-file", title, origin + path, fix, ev)


def check_cors(url, rep, insecure):
    rep.checked.append("CORS")
    evil = "https://prelaunch-check.invalid"
    r = fetch(url, headers={"Origin": evil}, insecure=insecure)
    acao = r.headers.get("access-control-allow-origin", "")
    cred = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    if acao == evil and cred:
        rep.add("high", "cors-reflect-cred", "CORS reflects any Origin with credentials", url,
                "Any website can make logged-in requests and read the answers. Allow-list your own origins only.")
    elif acao == evil:
        rep.add("low", "cors-reflect", "CORS reflects any Origin", url, "Allow-list your own origins unless this is a public API.")


def supabase_targets(blob):
    """Return list of (base_url, key) pairs found in the JS."""
    found = {}
    keys = [k for k in JWT_RE.findall(blob) if (_jwt_payload(k) or {}).get("role") == "anon"] + SUPA_PUB_RE.findall(blob)
    for u, k in SUPA_CLIENT_RE.findall(blob):
        found[u.rstrip("/")] = k
    for ref in set(SUPA_URL_RE.findall(blob)):
        u = f"https://{ref}.supabase.co"
        if u not in found and keys:
            # Prefer a JWT whose 'ref' matches the project.
            match = [k for k in keys if (_jwt_payload(k) or {}).get("ref") == ref]
            found[u] = (match or keys)[0]
    return list(found.items())


def check_supabase(blob, rep, insecure):
    targets = supabase_targets(blob)
    if not targets:
        return
    rep.checked.append("Supabase (public key reads)")
    guessed = set(SUPA_FROM_RE.findall(blob))
    for base, key in targets:
        h = {"apikey": key, "Authorization": f"Bearer {key}"} if key.startswith("eyJ") else {"apikey": key}
        tables = set(guessed)
        r = fetch(base + "/rest/v1/", headers=h, insecure=insecure)
        if r.status == 200 and r.body.lstrip().startswith("{"):
            try:
                paths = json.loads(r.body).get("paths", {})
                tables |= {p.strip("/") for p in paths if p.count("/") == 1 and len(p) > 1 and not p.startswith("/rpc")}
                rpcs = [p[5:] for p in paths if p.startswith("/rpc/")]
                rep.add("info", "supabase-schema", f"Public key can list the API schema ({len(paths)} paths)", base + "/rest/v1/",
                        "Normal on older projects; it tells an attacker your table names. Every exposed table needs RLS.",
                        f"tables: {', '.join(sorted(tables)[:15])}" + (f"; rpc: {', '.join(rpcs[:8])}" if rpcs else ""))
            except ValueError:
                pass
        for t in sorted(tables)[:MAX_TABLES]:
            time.sleep(DELAY)
            q = fetch(f"{base}/rest/v1/{urllib.parse.quote(t)}?select=*&limit=1", headers=h, insecure=insecure)
            if q.status != 200:
                continue
            try:
                rows = json.loads(q.body)
            except ValueError:
                continue
            if isinstance(rows, list) and rows:
                cols = sorted(rows[0].keys()) if isinstance(rows[0], dict) else []
                sens = [c for c in cols if SENSITIVE_COL_RE.search(c)]
                rep.add("critical" if sens else "high", "supabase-table-readable",
                        f"Table `{t}` is readable by anyone with the public key", f"{base}/rest/v1/{t}",
                        f"Enable RLS on `{t}` (`alter table {t} enable row level security;`) and add policies that only return the "
                        "caller's rows (e.g. `using (auth.uid() = user_id)`). If it is meant to be public, check no column is private.",
                        f"columns: {', '.join(cols[:20])}" + (f"  ← sensitive-looking: {', '.join(sens)}" if sens else ""))
        time.sleep(DELAY)
        b = fetch(base + "/storage/v1/bucket", headers=h, insecure=insecure)
        if b.status == 200:
            try:
                buckets = json.loads(b.body)
            except ValueError:
                buckets = []
            if isinstance(buckets, list) and buckets:
                names = [x.get("name", "?") + (" (public)" if x.get("public") else "") for x in buckets if isinstance(x, dict)]
                rep.add("medium", "supabase-buckets-listable", "Public key can list storage buckets", base + "/storage/v1/bucket",
                        "Add RLS policies on storage.buckets / storage.objects; keep private files in private buckets with signed URLs.",
                        "buckets: " + ", ".join(names[:10]))


def check_firebase(blob, rep, insecure):
    dbs = set(FB_RTDB_RE.findall(blob)) | {u for u in FB_DBURL_RE.findall(blob)}
    projects = set(FB_PROJECT_RE.findall(blob))
    buckets = set(FB_BUCKET_RE.findall(blob))
    if not (dbs or projects or buckets):
        return
    rep.checked.append("Firebase (unauthenticated reads)")
    for d in sorted(dbs):
        time.sleep(DELAY)
        r = fetch(d.rstrip("/") + "/.json?shallow=true", insecure=insecure)
        if r.status == 200 and r.body.strip() not in ("null", ""):
            try:
                top = sorted(json.loads(r.body).keys())[:15]
            except (ValueError, AttributeError):
                top = []
            rep.add("critical", "firebase-rtdb-open", "Realtime Database is readable without login", d,
                    "Set rules so `.read` needs `auth != null` and is scoped per user (Firebase console → Realtime Database → Rules).",
                    "top-level keys: " + ", ".join(top))
    colls = sorted(set(FB_COLL_RE.findall(blob)))[:MAX_TABLES]
    for p in sorted(projects):
        for c in colls:
            time.sleep(DELAY)
            r = fetch(f"{FIRESTORE_BASE}/projects/{p}/databases/(default)/documents/{urllib.parse.quote(c)}?pageSize=1", insecure=insecure)
            if r.status == 200:
                try:
                    docs = json.loads(r.body).get("documents", [])
                except ValueError:
                    docs = []
                if docs:
                    fields = sorted(docs[0].get("fields", {}).keys())
                    sens = [f for f in fields if SENSITIVE_COL_RE.search(f)]
                    rep.add("critical" if sens else "high", "firestore-open", f"Firestore collection `{c}` is readable without login",
                            f"{p}/{c}", "Write Firestore rules that require `request.auth != null` and match the owner "
                            "(`allow read: if request.auth.uid == resource.data.uid`).",
                            f"fields: {', '.join(fields[:20])}" + (f"  ← sensitive-looking: {', '.join(sens)}" if sens else ""))
    for bkt in sorted(buckets):
        time.sleep(DELAY)
        r = fetch(f"{FIREBASE_STORAGE_BASE}/b/{urllib.parse.quote(bkt)}/o?maxResults=3", insecure=insecure)
        if r.status == 200 and '"items"' in r.body:
            rep.add("high", "firebase-storage-listable", "Firebase Storage bucket can be listed without login", bkt,
                    "Storage rules: `allow list, read: if request.auth != null` (scope to the user's folder).")


# ---------------------------------------------------------------- run + report

def run(url, authorized=False, insecure=False):
    if not re.match(r"https?://", url):
        url = "https://" + url
    rep = Report(url=url, mode="active (--authorized)" if authorized else "passive")
    page = fetch(url, insecure=insecure)
    if page.status == 0:
        rep.add("info", "unreachable", "Could not load the page", url, "Check the URL.", page.body[:200])
        return rep
    rep.checked.append(f"page ({page.status})")
    check_transport(url, rep, insecure)
    check_headers(page, rep)
    scan_secrets(page.body, url, rep)
    scripts = collect_scripts(page.url, page.body, rep, insecure)
    for where, text in scripts.items():
        scan_secrets(text, where if where.startswith("http") else f"{url} ({where})", rep)
    rep.checked.append(f"secrets in {len(scripts)} scripts")
    check_sourcemaps(scripts, rep, insecure, authorized)
    blob = page.body + "\n".join(scripts.values())
    if authorized:
        check_exposed_files(page.url, rep, insecure)
        check_cors(page.url, rep, insecure)
        check_supabase(blob, rep, insecure)
        check_firebase(blob, rep, insecure)
    else:
        if supabase_targets(blob) or FB_PROJECT_RE.search(blob) or FB_RTDB_RE.search(blob):
            rep.add("info", "backend-not-probed", "Supabase/Firebase found but not tested", url,
                    "Re-run with --authorized (your own app only) to test whether its tables/collections are readable with the public key.")
    rep.findings.sort(key=lambda f: SEV_ORDER[f.severity])
    return rep


def to_markdown(rep):
    icons = {"critical": "🔴 CRITICAL", "high": "🟠 HIGH", "medium": "🟡 MEDIUM", "low": "⚪ LOW", "info": "ℹ️ INFO"}
    counts = {s: sum(f.severity == s for f in rep.findings) for s in SEV_ORDER}
    out = [f"# prelaunch-check report: {rep.url}", "",
           f"Mode: {rep.mode}. " + ", ".join(f"{n} {s}" for s, n in counts.items() if n) if rep.findings else
           f"Mode: {rep.mode}. No findings.", ""]
    for f in rep.findings:
        out += [f"## {icons[f.severity]}: {f.title}", f"- Where: `{f.where}`"]
        if f.evidence:
            out.append(f"- Evidence: {f.evidence}")
        out += [f"- Fix: {f.fix}", ""]
    out += ["---", "Checked: " + "; ".join(rep.checked) + ".",
            "Not checked: logged-in pages, server routes the page never calls, anything not in the downloaded scripts. "
            "A clean report is not proof of security."]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="What an outsider sees of your deployed web app (secrets, open Supabase/Firebase, exposed files, headers).")
    ap.add_argument("url")
    ap.add_argument("--authorized", action="store_true",
                    help="I own this app or have written permission: also probe exposed files, CORS, Supabase/Firebase reads.")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (staging with self-signed certs)")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    rep = run(a.url, a.authorized, a.insecure)
    if a.json:
        print(json.dumps({"url": rep.url, "mode": rep.mode, "checked": rep.checked, "scripts": rep.scripts,
                          "findings": [asdict(f) for f in rep.findings]}, indent=2, ensure_ascii=False))
    else:
        print(to_markdown(rep))
    sev = {f.severity for f in rep.findings}
    return 2 if "critical" in sev else 1 if "high" in sev else 0


if __name__ == "__main__":
    sys.exit(main())
