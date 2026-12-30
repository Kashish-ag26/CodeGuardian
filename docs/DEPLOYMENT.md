# CodeGuardian Free ($0 / No Credit Card) Cloud Deployment Guide

CodeGuardian uses **Vercel Hobby (Free)** for the Next.js frontend and a **Dockerized Python backend** so all 4 real scanners (`semgrep`, `bandit`, `gitleaks`, `pip-audit`) and background scan threads run reliably.

> **Why Render asked for a card:** Earlier `render.yaml` used `plan: standard` ($25/mo), and Render's **Blueprints** UI also prompts new accounts for a card. Both options below are **$0/month with no credit card required**.

---

## Option 1 (Recommended — Persistent DB, $0, No Card): Neon Free + Render Manual Free Web Service + Vercel

### Step 1: Create Free PostgreSQL Database on Neon
1. Open https://console.neon.tech and sign in with GitHub (`Kashish-ag26`).
2. Create a new free project (`codeguardian`).
3. Copy the pooled/direct **`postgresql://...`** connection string.

### Step 2: Create a **Manual** Free Web Service on Render (NOT Blueprints!)
1. Open https://dashboard.render.com and click **New +** → **Web Service** *(do not click Blueprint)*.
2. Connect **`Kashish-ag26/CodeGuardian`** (`main` branch).
3. Configure:
   - **Name:** `codeguardian-api`
   - **Root Directory:** `backend`
   - **Language / Runtime:** `Docker` (auto-detects `backend/Dockerfile`)
   - **Instance Type:** **Free ($0/month, 512 MB RAM)**
4. Add Environment Variables:
   - `DATABASE_URL` = your Neon `postgresql://...` connection string
   - `GEMINI_API_KEY` = your Gemini key from https://aistudio.google.com/apikey
   - `GITHUB_TOKEN` = *(optional)*
   - `FRONTEND_URL` = `http://localhost:3000` *(update after Vercel deploy)*
   - `CORS_ORIGIN_REGEX` = `https://code-?guardian.*\.vercel\.app`
   - `SEMGREP_JOBS` = `1`
   - `SEMGREP_MAX_MEMORY_MB` = `320`
   - `SEMGREP_CONFIGS` = `p/python,p/javascript,p/security-audit`
   - `ENFORCE_RLIMIT_AS` = `false`
   - `SCANNER_HOME` = `/tmp/cg_scanner_home`
   - `MAX_UPLOAD_SIZE_MB` = `25`
5. Click **Create Web Service**.
6. Wait for deploy and check `https://<service>.onrender.com/api/health`.

> **Free-tier note:** Render Free sleeps after 15 minutes idle (first request takes ~50s to wake) and has 512 MB RAM (`SEMGREP_JOBS=1` and `SEMGREP_MAX_MEMORY_MB=320` are configured to keep Semgrep within limits on typical repos).

### Step 3: Deploy Frontend on Vercel (Free)
1. Open https://vercel.com/new → import **`Kashish-ag26/CodeGuardian`**.
2. Set **Root Directory** to `frontend`.
3. Add Environment Variable:
   - `NEXT_PUBLIC_API_URL` = `https://<service>.onrender.com` *(no trailing slash)*
4. Click **Deploy**.
5. Copy your Vercel URL back into **`FRONTEND_URL`** on Render so CORS matches.

---

## Option 2 (High RAM — 16 GB Free, $0, No Card): Hugging Face Spaces Docker + Vercel

Hugging Face Spaces Free gives **2 vCPU / 16 GB RAM** with no credit card — ideal if large repositories hit Render Free's 512 MB limit.

> **Trade-off:** HF Spaces Free blocks outbound TCP port `5432`, so it cannot connect directly to standard external Postgres (`DATABASE_URL`). `backend/Dockerfile` defaults to `PORT=7860` and `DATABASE_URL=sqlite:////tmp/codeguardian.db` (ephemeral across Space restarts/sleeps).

1. Create a free account at https://huggingface.co and click **New Space**.
2. Name it `codeguardian-api`, select **SDK: Docker**, **Blank**, **Public**, **CPU basic (Free)**.
3. Upload the contents of `backend/` (`Dockerfile`, `requirements.txt`, `app/`) to the Space repository (never upload `.env` or `*.db`).
4. In the Space's **Settings → Variables and secrets**, add:
   - **Secret:** `GEMINI_API_KEY`
   - **Secret:** `GITHUB_TOKEN` *(optional)*
   - **Variable:** `FRONTEND_URL` = your Vercel URL
   - **Variable:** `CORS_ORIGIN_REGEX` = `https://code-?guardian.*\.vercel\.app`
5. Wait for the Space to build and show **Running**. Its API URL is `https://<hf-username>-codeguardian-api.hf.space`.
6. Check `https://<hf-username>-codeguardian-api.hf.space/api/health`.
7. Set `NEXT_PUBLIC_API_URL` on Vercel to that `.hf.space` URL and deploy.

---

## Environment Variable Reference

| Variable | Public/Secret | Where to Configure | Purpose |
| --- | --- | --- | --- |
| `NEXT_PUBLIC_API_URL` | Public | Vercel | Deployed backend URL (no trailing slash) |
| `GEMINI_API_KEY` | Secret | Backend (Render / HF Space) | Gemini API key for AI analysis |
| `GITHUB_TOKEN` | Secret | Backend (optional) | Private GitHub repos / higher rate limits |
| `DATABASE_URL` | Secret | Backend | Neon `postgresql://...` (or default `sqlite:////tmp/codeguardian.db` on HF) |
| `FRONTEND_URL` | Config | Backend | Exact Vercel URL for CORS |
| `CORS_ORIGIN_REGEX` | Config | Backend | Regex for Vercel preview URLs |
| `SEMGREP_JOBS` | Config | Backend | Parallel workers (`1` on Render Free) |
| `SEMGREP_MAX_MEMORY_MB` | Config | Backend | Semgrep memory cap (`320` on Render Free; `0` = unlimited) |
| `SEMGREP_CONFIGS` | Config | Backend | Semgrep rule packs |
