# Deploy to Render.com — one-click

This is the stack that makes **everything** work: YouTube, Twitch, Discord web, streaming sites, all of it. Service Worker + WebSocket proxy (Ultraviolet + Wisp). Can't run on Vercel because Vercel doesn't do WebSockets.

## 3-click deploy (easiest path)

**Step 1 — put this folder on GitHub.**

Option A: use GitHub Desktop (easiest UI)
1. Download GitHub Desktop: https://desktop.github.com
2. File → Add Local Repository → point to `C:\Users\awgwe\Downloads\prx\uv-app`
3. "Publish repository" — pick a name like `study-notes-ref` (keep it private if you want)

Option B: command line
```powershell
cd C:\Users\awgwe\Downloads\prx\uv-app
git init
git add .
git commit -m "init"
# Create a repo on github.com first, then:
git remote add origin https://github.com/YOURUSER/study-notes-ref.git
git push -u origin main
```

**Step 2 — deploy on Render.com.**
1. Sign up at https://render.com (free, use GitHub login)
2. Click **New +** → **Web Service**
3. Connect your GitHub repo
4. Render reads `render.yaml` automatically — you don't configure anything
5. Click **Create Web Service**
6. Wait 3-5 minutes while it builds Docker and deploys

**Step 3 — open the URL.**
Render gives you a URL like `https://study-notes-ref.onrender.com`. That's your working proxy. All sites work.

## Why Render over Vercel

| | Vercel | Render |
|---|---|---|
| WebSockets | ❌ | ✅ |
| Service Workers | partial | ✅ |
| 10s timeout | yes | 60s free / unlimited paid |
| Cost | free | free |
| Cold starts | fast | slow (~30s on free tier) |

Trade-off: Render's free tier **sleeps after 15 min idle** and takes ~30 seconds to wake. For $7/mo you get always-on. Vercel never sleeps but can't do WS.

## Custom domain (undercover name)

Same as Vercel — buy a cheap `.site` / `.online` domain, point DNS at Render. Render → Settings → Custom Domain → follow instructions.

## If you'd rather use Fly.io

Also free, no sleep. Needs CLI install:
1. Install Fly CLI: https://fly.io/docs/flyctl/install/
2. `fly auth signup` (opens browser)
3. In this folder: `fly launch` — accept defaults
4. `fly deploy`

Fly's free tier gives 3 VMs, each 256MB RAM, no sleep. Better than Render for this use case if you're OK with CLI.

## What this gets you (vs the Vercel version)

| site | Vercel version | Render + UV version |
|---|---|---|
| Wikipedia, Reddit, docs sites | ✅ works | ✅ works |
| Google search / Scholar | ✅ works | ✅ works |
| YouTube video playback | ❌ skeletons | ✅ works |
| Twitch (incl. chat) | ❌ no WS | ✅ works |
| Discord web | ❌ no WS | ✅ works |
| Streaming sites | ❌ 403s | ✅ usually works |
| Google Docs editing | partial | ✅ works |
| ChatGPT | partial | ✅ works |

The Ultraviolet SW catches **every** network request the browser makes — no escape bugs, no form-submit drops, no CORS issues, no missed dynamic imports. It's the real thing that every working school unblocker uses.
