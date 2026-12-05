---
name: prelaunch-check
description: Security check of a deployed web app before launch, from the outside, the way an attacker sees it. Use when the user asks to check, audit or "make sure it's safe" before launching or sharing an AI-built / vibe-coded app (Lovable, Bolt, v0, Cursor, Claude Code), or mentions leaked API keys, Supabase RLS, Firebase rules, exposed .env, or security headers. Runs a local scanner on the live URL, then finds the cause in the repo and proposes fixes.
---

# prelaunch-check

Find what anyone on the internet can see or read from the user's deployed app, then fix it at the source.

## Rules
- **Only scan apps the user owns or has written permission to test.** Before using `--authorized`, ask:
  "Is this your app (or do you have permission to test it)?" If not clearly yes, run passive mode only.
- Never print, copy or store secret values or table data. The scanner masks keys and shows column names only; keep it that way.
- A leaked key is compromised already: the first fix is always **revoke/rotate**, then move the call server-side.
  Deleting it from the code alone is not enough (old bundles, caches, git history).
- Don't claim the app is "secure". Say what was checked and what wasn't.

## Workflow
1. Get the deployed URL (production or preview). If the user only has local code, run step 3 and suggest deploying a preview.
2. Run the scanner (Python 3.10+, no dependencies):
   ```bash
   python3 <skill-dir>/scripts/prelaunch_check.py https://their-app.example --authorized
   ```
   Without `--authorized` it only reads the page, its scripts and headers. `--json` for machine output.
   Exit code 2 = critical, 1 = high, 0 = nothing above medium (usable as a CI gate).
3. If there is a repo in the workspace, find the cause of each finding:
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
4. Things the outside scan cannot see; check them in the code if present:
   - every API route / server action checks the session **and** that the resource belongs to the caller (IDOR);
   - admin pages protected on the server, not only hidden in the UI;
   - payments: webhook signature verified (e.g. Stripe `constructEvent`), prices taken from the server, not the client;
   - rate limits on login, sign-up, password reset, and any route that calls a paid AI API;
   - file uploads: type/size limits, private bucket + signed URLs.
5. Report to the user: a short list, most severe first, each with **what an attacker can do**, the fix (diff when you can),
   and what they must do themselves (rotate key X in dashboard Y). Then offer to re-run the scan after deploy.

## Output template
```
Critical (fix before launch): …
High: …
Medium/low (hardening): …
Checked: … Not checked: logged-in flows beyond the code read, server routes not in the repo.
```
