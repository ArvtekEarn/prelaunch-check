---
name: prelaunch-check
description: Guided security check of a deployed web app before launch, from the outside, the way an attacker sees it. Use when the user asks to check, audit or "make sure it's safe" before launching or sharing an AI-built / vibe-coded app (Lovable, Bolt, v0, Cursor, Claude Code), or mentions leaked API keys, Supabase RLS, Firebase rules, exposed .env, or security headers. Walks through a checklist on the live URL (with web fetch if available, otherwise with commands the user runs and pastes back), then finds the cause in the repo and proposes fixes.
---

# prelaunch-check

Find what anyone on the internet can see or read from the user's deployed app, then fix it at the source.
This skill runs no code of its own: you read what you can fetch, and for the rest you give the user one short command
or browser step at a time and read what they paste back.

## Rules
- **Only check apps the user owns or has written permission to test.** Before any step marked *(active)*, ask:
  "Is this your app (or do you have permission to test it)?" If not clearly yes, do the passive steps only.
- Never repeat, copy or store secret values or table data. When you quote a key, mask it (first 8 characters + "…" +
  last 4); for a readable table, name the columns only. Tell the user to paste headers and column names, not rows.
- A leaked key is compromised already: the first fix is always **revoke/rotate**, then move the call server-side.
  Deleting it from the code alone is not enough (old bundles, caches, git history).
- Don't claim the app is "secure". Say what was checked and what wasn't.

## How to get the data
- If you have a web fetch tool, use it for the page and its scripts (`<script src>`, `<link rel="modulepreload">`).
  Many fetch tools return text, not raw headers or large bundles: whatever you can't see, ask the user for.
- Otherwise ask the user to run the command in a terminal (macOS/Linux/WSL have `curl`) and paste the output, or to use
  the browser: DevTools (F12) → Network → reload → click the page request → Headers; Sources tab for the JS files.
- One request at a time, plain words; the user may not be technical.

## Checklist
1. **Transport and headers** (passive). `curl -sI https://their-app.example` and `curl -sI http://their-app.example`.
   - http:// answers 200 instead of redirecting to https → medium: turn on "force HTTPS" at the host.
   - The site itself only on http → high.
   - No `Strict-Transport-Security` → low (`max-age=31536000; includeSubDomains`).
   - No `Content-Security-Policy` → low (start from `default-src 'self'` plus their API/CDN hosts).
   - No `X-Frame-Options` and no `frame-ancestors` in the CSP → low: clickjacking (`X-Frame-Options: DENY`).
   - `X-Content-Type-Options` not `nosniff` → low. No `Referrer-Policy` → info (`strict-origin-when-cross-origin`).
   - A `Set-Cookie` whose name looks like a session (sess, auth, token, sid, jwt) without `Secure`, `HttpOnly` or
     `SameSite` → medium.
2. **Secrets in the front-end code** (passive). Read the HTML, inline scripts and every same-site JS file
   (quick first pass the user can run: save the file with `curl -s -o app.js https://their-app.example/assets/index-xxxx.js`,
   then `grep -oE 'sk-|sk_live_|AKIA|ghp_|xox|SG\.|re_|GOCSPX-|sb_secret_|BEGIN .*PRIVATE KEY|postgres://|mongodb' app.js`;
   or search the Sources tab in browser DevTools for the same prefixes). Critical: OpenAI keys (`sk-proj-…`, `sk-…T3BlbkFJ…`), Anthropic
   (`sk-ant-api03-…`), Stripe live secret or restricted (`sk_live_`, `rk_live_`), AWS access key IDs (`AKIA…`, `ASIA…`),
   GitHub tokens (`ghp_`, `gho_`, `github_pat_`), Slack tokens (`xoxb-`, `xoxp-`), SendGrid (`SG.xxx.yyy`), Resend
   (`re_…`), Google OAuth client secrets (`GOCSPX-`), private keys (`-----BEGIN … PRIVATE KEY-----`), database URLs
   with a password (`postgres://user:pass@…`, mysql, mongodb, redis), Supabase secret keys (`sb_secret_`), and a
   Supabase JWT whose payload has `"role":"service_role"` (decode the middle part from base64). High: Slack or Discord
   webhook URLs, a 32-hex `SK…` Twilio key. Info only: Google `AIza…` keys (normal for Firebase/Maps; restrict them
   by HTTP referrer and API). Supabase `anon` keys and `sb_publishable_` keys are meant to be public.
3. **Source maps** (passive). A `//# sourceMappingURL=` at the end of a JS file, or *(active)* the same URL + `.map`:
   if it loads and contains `"sources"` (and worse, `"sourcesContent"`), the original source is public → medium
   (Vite `build.sourcemap=false`, Next.js `productionBrowserSourceMaps=false`). Scan it for secrets too.
4. **Exposed files** *(active)*. `curl -s -o /dev/null -w '%{http_code}\n' https://their-app.example/.env` and the same
   for `/.env.local`, `/.env.production`, `/.git/config`, `/.git/HEAD`, `/.DS_Store`, `/firebase-debug.log`. A 200
   is only a finding if the body really is that file (lines `NAME=value`, `[core]`, `ref: refs/`), not the app's
   HTML fallback page; ask for the variable names only. `.env*` → critical (rotate every secret in it); `.git` →
   high (whole source and history); firebase-debug.log → medium; `.DS_Store` → low.
5. **CORS** *(active)*. `curl -sI -H 'Origin: https://example.invalid' https://their-app.example` (and on their API
   route if they have one). `Access-Control-Allow-Origin: https://example.invalid` with
   `Access-Control-Allow-Credentials: true` → high (any site can make logged-in requests); without credentials → low.
6. **Supabase** *(active)*, if the JS has `https://<ref>.supabase.co` and an anon / publishable key. With that public
   key: `curl -s "https://<ref>.supabase.co/rest/v1/<table>?select=*&limit=1" -H "apikey: <anon key>" -H "Authorization: Bearer <anon key>"`
   for each table name in `.from('…')` calls in the JS (and those listed by `/rest/v1/` if it answers). Rows come
   back → the table is readable by anyone: high, critical if a column looks private (password, token, email, phone,
   address, iban, card, birth, salary, stripe). Ask for the column names only. `/storage/v1/bucket` listing buckets
   → medium.
7. **Firebase** *(active)*, if the JS has a firebase config (`databaseURL`, `projectId`, `storageBucket`):
   `https://<db>.firebaseio.com/.json?shallow=true` returns data → critical; Firestore
   `https://firestore.googleapis.com/v1/projects/<projectId>/databases/(default)/documents/<collection>?pageSize=1`
   for the `collection(db, '…')` names in the JS returns documents → high (critical with private-looking fields);
   `https://firebasestorage.googleapis.com/v0/b/<bucket>/o?maxResults=3` lists files → high.

## Then the code (if there is a repo in the workspace)
Find the cause of each finding:
- Key in bundle → grep for the key prefix / env var name; look for `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`
  prefixes on secrets (those are shipped to the browser by design). Move the call to a server route / edge function.
- Supabase table readable → read `supabase/migrations/*.sql` (or ask for the table list): `enable row level security`
  and a policy per operation. Typical owner policy:
  `create policy "own rows" on public.<t> for select using (auth.uid() = user_id);`
  Also check `insert/update/delete` policies with `with check`, and views (`security_invoker = true`) and
  `security definer` functions exposed under `/rpc`.
- Firebase open → `firestore.rules`, `database.rules.json`, `storage.rules`: no `allow read, write: if true;`,
  no test-mode expiry rules.
- Exposed `.env` / `.git` / source maps → the build/deploy config (publish directory, `.vercelignore`, Vite `build.sourcemap`).

Things the outside checks cannot see; check them in the code if present:
- every API route / server action checks the session **and** that the resource belongs to the caller (IDOR);
- admin pages protected on the server, not only hidden in the UI;
- payments: webhook signature verified (e.g. Stripe `constructEvent`), prices taken from the server, not the client;
- rate limits on login, sign-up, password reset, and any route that calls a paid AI API;
- file uploads: type/size limits, private bucket + signed URLs.

## Report
A short list, most severe first, each with **what an attacker can do**, the fix (diff when you can), and what the
user must do themselves (rotate key X in dashboard Y). Then offer to go through the checklist again after the fix is
deployed.

```
Critical (fix before launch): …
High: …
Medium/low (hardening): …
Checked: … Not checked: steps skipped (no permission / no data pasted), logged-in flows beyond the code read,
server routes not in the repo.
```
