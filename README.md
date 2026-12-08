# prelaunch-check

**See your AI-built app the way an attacker does, before you launch.** Free, no account, nothing uploaded.

Give Claude your deployed URL. It walks you through what every visitor's browser downloads and checks:

- 🔑 **secret keys shipped in your JS bundle**: OpenAI, Anthropic, Stripe live, AWS, GitHub, SendGrid, Resend, Slack/Discord webhooks, DB URLs, private keys, Supabase `service_role` / `sb_secret_`
- 🗄️ **Supabase tables anyone can read with your public anon key** (RLS off or too loose), listable storage buckets
- 🔥 **Firebase** Realtime Database / Firestore collections / Storage readable without login
- 📂 **exposed files**: `.env`, `.git/`, public source maps with your full source
- 🌐 **CORS** that lets any site make logged-in requests; missing HTTPS redirect, HSTS, CSP, frame protection; session cookies without `Secure`/`HttpOnly`

Each finding comes with the fix. Key values stay masked and table data is never shown (column names only).

## Use it as a Claude Code / Agent Skill
```bash
npx skills add ArvtekEarn/prelaunch-check
```
In Claude Code, as a plugin: `/plugin install prelaunch-check --marketplace ArvtekEarn/arvtek-skills`

Then ask: *"check my app before launch: https://my-app.vercel.app"*.

## How it works (no code runs)
This edition is a **guided checklist**: the skill ships no scanner. Claude reads your page and scripts with its web
fetch tool when it has one; for what it can't fetch (raw headers, big JS bundles, `/.env`, Supabase/Firebase reads),
it gives you one short `curl` command or browser DevTools step at a time and reads what you paste back. Then it finds
the cause in your repo (RLS migrations, `NEXT_PUBLIC_` secrets, Firebase rules, deploy config), proposes the fixes,
and checks the things an outside look can't see (auth on API routes, IDOR, Stripe webhooks, rate limits on AI routes).
Slower than an automatic scan, but nothing is installed and you see every request.

## Only scan what you own
The passive steps look only at what any browser downloads. The active steps (`.env`/`.git`, CORS, Supabase/Firebase reads)
send a few extra GET requests (at most one row per table, values never shown): Claude asks before them, and they are
only for apps you own or have written permission to test.

## Limits
It looks at what the public page loads. It does not log in, crawl every route, or fuzz. A clean report is not proof of security;
it catches the mistakes that most often leak data from AI-built apps.

MIT licence. Provided as is, without warranty.
