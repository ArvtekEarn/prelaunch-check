# prelaunch-check

**See your AI-built app the way an attacker does, before you launch.** Free, local, no account, nothing uploaded.

Point it at your deployed URL. It reads what every visitor's browser downloads and tells you:

- 🔑 **secret keys shipped in your JS bundle**: OpenAI, Anthropic, Stripe live, AWS, GitHub, SendGrid, Resend, Slack/Discord webhooks, DB URLs, private keys, Supabase `service_role` / `sb_secret_`
- 🗄️ **Supabase tables anyone can read with your public anon key** (RLS off or too loose), listable storage buckets
- 🔥 **Firebase** Realtime Database / Firestore collections / Storage readable without login
- 📂 **exposed files**: `.env`, `.git/`, public source maps with your full source
- 🌐 **CORS** that lets any site make logged-in requests; missing HTTPS redirect, HSTS, CSP, frame protection; session cookies without `Secure`/`HttpOnly`

Each finding comes with the fix. It never prints key values (masked) or table data (column names only).

## Use it as a Claude Code / Agent Skill
```bash
npx skills add ArvtekEarn/prelaunch-check
```
In Claude Code, as a plugin: `/plugin install prelaunch-check --marketplace ArvtekEarn/arvtek-skills`

Then ask: *"check my app before launch: https://my-app.vercel.app"*. The skill runs the scan, finds the cause in your repo
(RLS migrations, `NEXT_PUBLIC_` secrets, Firebase rules, deploy config), proposes the fixes, and checks the things a scan
can't see (auth on API routes, IDOR, Stripe webhooks, rate limits on AI routes).

## Or as a plain CLI (Python 3.10+, no dependencies)
```bash
python3 skill/prelaunch-check/scripts/prelaunch_check.py https://my-app.example            # passive: page, scripts, headers
python3 skill/prelaunch-check/scripts/prelaunch_check.py https://my-app.example --authorized # + .env/.git, CORS, Supabase/Firebase reads
```
`--json` for machine output. Exit code `2` on critical, `1` on high: drop it in CI after your preview deploy.

## Only scan what you own
Passive mode downloads what any browser downloads. `--authorized` sends a few extra GET requests (at most one row per table,
values never shown); use it only on apps you own or have written permission to test.

## Limits
It sees what the public page loads. It does not log in, crawl every route, or fuzz. A clean report is not proof of security;
it catches the mistakes that most often leak data from AI-built apps.

## Develop
```bash
python3 -m unittest discover -s tests   # spins up a fake vulnerable app + fake Supabase/Firebase locally
```
MIT licence. Provided as is, without warranty.
