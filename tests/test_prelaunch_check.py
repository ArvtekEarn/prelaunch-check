import base64
import contextlib
import io
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skill", "prelaunch-check", "scripts"))
import prelaunch_check as pc  # noqa: E402

pc.DELAY = 0


def jwt(payload):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.c2lnbmF0dXJlc2lnbmF0dXJlc2ln"


ANON = jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "anon"})
SERVICE = jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "service_role"})
OPENAI = "sk-proj-" + "A1b2C3d4" * 6
STRIPE = "sk_live_" + "Z9y8X7w6" * 4


class State:
    port = 0
    vulnerable = True


def site_js():
    base = f"http://127.0.0.1:{State.port}/supa"
    if not State.vulnerable:
        return f'const s=createClient("{base}","{ANON}");s.from("todos").select("*");\n'
    return (f'import "./chunk-abc.js";const s=createClient("{base}","{ANON}");'
            f's.from("profiles").select("*");s.from("todos").select();\n'
            f'const fb={{apiKey:"AIza{"x" * 35}",projectId:"demo-proj",databaseURL:"http://127.0.0.1:{State.port}/rtdb",'
            f'storageBucket:"demo-proj.appspot.com"}};collection(db,"users");\n'
            "//# sourceMappingURL=app.js.map\n")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html", extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path
        v = State.vulnerable
        auth = self.headers.get("apikey")
        if p == "/":
            hdr = {} if v else {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
            if v:
                hdr["Set-Cookie"] = "session_id=abc; Path=/"
                if self.headers.get("Origin"):
                    hdr["Access-Control-Allow-Origin"] = self.headers["Origin"]
                    hdr["Access-Control-Allow-Credentials"] = "true"
            inline = f"<script>window.cfg={{k:'{STRIPE}'}}</script>" if v else ""
            return self.send(200, f'<html><head>{inline}<script type="module" src="/assets/app.js"></script></head></html>', extra=hdr)
        if p == "/assets/app.js":
            return self.send(200, site_js(), "application/javascript")
        if p == "/assets/chunk-abc.js" and v:
            return self.send(200, f'const k="{OPENAI}";const admin="{SERVICE}";', "application/javascript")
        if p == "/assets/app.js.map" and v:
            return self.send(200, json.dumps({"version": 3, "sources": ["a.ts"], "sourcesContent": ["x"], "mappings": "AAAA"}), "application/json")
        if p == "/.env" and v:
            return self.send(200, "OPENAI_API_KEY=sk-xyz\nDATABASE_URL=postgres://u:p@h/db\n", "text/plain")
        if p == "/.git/HEAD" and v:
            return self.send(200, "ref: refs/heads/main\n", "text/plain")
        if p == "/supa/rest/v1/" and auth == ANON:
            paths = {"/": {}, "/profiles": {}, "/todos": {}, "/secrets": {}, "/rpc/do_thing": {}}
            return self.send(200, json.dumps({"paths": paths}), "application/json")
        if p.startswith("/supa/rest/v1/profiles") and auth == ANON:
            rows = [{"id": 1, "email": "a@b.c", "full_name": "X"}] if v else []
            return self.send(200, json.dumps(rows), "application/json")
        if p.startswith("/supa/rest/v1/todos") and auth == ANON:
            return self.send(200, json.dumps([{"id": 1, "title": "t"}] if v else []), "application/json")
        if p.startswith("/supa/rest/v1/secrets"):
            return self.send(401, '{"message":"permission denied"}', "application/json")
        if p == "/supa/storage/v1/bucket" and auth == ANON and v:
            return self.send(200, json.dumps([{"name": "avatars", "public": True}]), "application/json")
        if p.startswith("/rtdb/.json") and v:
            return self.send(200, json.dumps({"users": True, "orders": True}), "application/json")
        if p.startswith("/fs/projects/demo-proj/databases/(default)/documents/users") and v:
            return self.send(200, json.dumps({"documents": [{"fields": {"uid": {}, "phone": {}}}]}), "application/json")
        if p.startswith("/fbs/b/demo-proj.appspot.com/o") and v:
            return self.send(200, json.dumps({"items": [{"name": "x.png"}]}), "application/json")
        # SPA catch-all: everything else is the index page with 200
        return self.send(200, "<html><body>app</body></html>")


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        State.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        pc.FIRESTORE_BASE = f"http://127.0.0.1:{State.port}/fs"
        pc.FIREBASE_STORAGE_BASE = f"http://127.0.0.1:{State.port}/fbs"
        cls.url = f"http://127.0.0.1:{State.port}/"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def ids(self, rep):
        return [f.id for f in rep.findings]

    def test_passive_finds_secrets_but_does_not_probe(self):
        State.vulnerable = True
        rep = pc.run(self.url)
        ids = self.ids(rep)
        for i in ("openai-key", "stripe-secret", "supabase-service-role", "google-api-key", "sourcemap", "backend-not-probed"):
            self.assertIn(i, ids)
        for i in ("exposed-file", "supabase-table-readable", "firebase-rtdb-open", "cors-reflect-cred"):
            self.assertNotIn(i, ids)
        self.assertEqual(rep.findings[0].severity, "critical")

    def test_secrets_are_masked(self):
        State.vulnerable = True
        md = pc.to_markdown(pc.run(self.url))
        self.assertNotIn(OPENAI, md)
        self.assertNotIn(STRIPE, md)

    def test_active_finds_backend_exposure(self):
        State.vulnerable = True
        rep = pc.run(self.url, authorized=True)
        by = {(f.id, f.where.rsplit("/", 1)[-1]): f for f in rep.findings}
        prof = by[("supabase-table-readable", "profiles")]
        self.assertEqual(prof.severity, "critical")
        self.assertIn("email", prof.evidence)
        self.assertNotIn("a@b.c", pc.to_markdown(rep))  # never print values
        self.assertEqual(by[("supabase-table-readable", "todos")].severity, "high")
        self.assertNotIn(("supabase-table-readable", "secrets"), by)
        ids = self.ids(rep)
        for i in ("supabase-schema", "supabase-buckets-listable", "firebase-rtdb-open", "firestore-open",
                  "firebase-storage-listable", "cors-reflect-cred", "cookie-flags"):
            self.assertIn(i, ids, i)
        exposed = [f for f in rep.findings if f.id == "exposed-file"]
        self.assertEqual({f.where.rsplit("/", 1)[-1] for f in exposed}, {".env", "HEAD"})
        env = [f for f in exposed if f.where.endswith(".env")][0]
        self.assertIn("OPENAI_API_KEY", env.evidence)
        self.assertNotIn("sk-xyz", env.evidence)

    def test_spa_catch_all_is_not_a_false_positive(self):
        State.vulnerable = False
        rep = pc.run(self.url, authorized=True)
        ids = self.ids(rep)
        self.assertNotIn("exposed-file", ids)
        self.assertNotIn("sourcemap", ids)
        self.assertNotIn("supabase-table-readable", ids)
        self.assertNotIn("cors-reflect-cred", ids)
        self.assertFalse([f for f in rep.findings if f.severity in ("critical", "high")], self.ids(rep))
        State.vulnerable = True

    def test_exit_codes(self):
        State.vulnerable = True
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pc.main([self.url, "--json"]), 2)
        State.vulnerable = False
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pc.main([self.url, "--authorized"]), 0)
        State.vulnerable = True

    def test_anon_jwt_not_flagged_as_secret(self):
        rep = pc.Report(url="x", mode="passive")
        pc.scan_secrets(f'k="{ANON}"', "x", rep)
        self.assertEqual(rep.findings, [])

    def test_secret_patterns(self):
        cases = {
            "aws-key": "AKIAIOSFODNN7EXAMPLE",
            "anthropic-key": "sk-ant-api03-" + "a" * 90,
            "github-token": "ghp_" + "a" * 36,
            "db-url": "postgres://admin:hunter22@db.example.com:5432/app",
            "supabase-secret": "sb_secret_" + "a" * 30,
            "private-key": "-----BEGIN RSA PRIVATE KEY-----",
            "slack-webhook": "https://hooks.slack.com/services/T000/B000/XXXX",
        }
        for sid, s in cases.items():
            rep = pc.Report(url="x", mode="passive")
            pc.scan_secrets(f'var a="{s}";', "x", rep)
            self.assertIn(sid, self.ids(rep), sid)

    def test_no_false_positive_on_ordinary_js(self):
        rep = pc.Report(url="x", mode="passive")
        pc.scan_secrets('const skip="sk-"+x; const t="pk_live_abcdefghijklmnopqrstuvwxyz"; fetch("/api/user")', "x", rep)
        self.assertEqual(rep.findings, [])

    def test_unreachable(self):
        rep = pc.run("http://127.0.0.1:1/")
        self.assertEqual(self.ids(rep), ["unreachable"])


if __name__ == "__main__":
    unittest.main()
