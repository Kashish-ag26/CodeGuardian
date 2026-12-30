# CodeGuardian Production Deployment Guide

## Architecture Decision: Vercel Frontend + Containerized Python Backend + Managed PostgreSQL

CodeGuardian uses **Option B** (separate frontend and backend) instead of cramming the entire stack into Vercel Serverless Functions:

| Requirement | Vercel Python Serverless | Dockerized Backend (Render / Railway) |
| --- | --- | --- |
| Async background scans (`HTTP 202` + `ThreadPoolExecutor`) | Frozen/killed after HTTP response returns | Supported natively |
| `gitleaks` native Go binary (20 MB) | Not installable via `pip` | Installed directly in `backend/Dockerfile` |
| `semgrep` + `bandit` + `pip-audit` (385 MB venv) | Tight bundle limits & read-only FS caveats | Verified during Docker build; writable `/tmp/cg_scanner_home` |
| 25 MB `.zip` uploads | Blocked by 4.5 MB serverless body limit | Full 25 MB multipart uploads |
| Persistent database | Ephemeral local disk wipes SQLite | Managed PostgreSQL (`DATABASE_URL`, `psycopg3`) |

- **Frontend (`frontend/`)** → **Vercel** (`Root Directory: frontend`, Next.js 15 App Router)
- **Backend (`backend/`)** → **Render** (`render.yaml`) or **Railway** (`backend/railway.json`) via `backend/Dockerfile`
- **Database** → **Render PostgreSQL** (provisioned by `render.yaml`) or **Neon** serverless PostgreSQL

---

## 1. Deploy Backend on Render (Recommended via Blueprint)

1. Go to https://dashboard.render.com/blueprints
2. Click **New Blueprint Instance** and select `Kashish-ag26/CodeGuardian`.
3. Render automatically reads `render.yaml`, provisions `codeguardian-db` (PostgreSQL) and `codeguardian-api` (Docker).
4. Enter the prompted secret values:
   - `GEMINI_API_KEY`: your Google Gemini API key from https://aistudio.google.com/apikey
   - `GITHUB_TOKEN`: optional personal access token for private repos / higher rate limits
   - `FRONTEND_URL`: your Vercel production URL (update once Vercel assigns it, e.g. `https://codeguardian.vercel.app`)
5. Click **Apply**. Wait for `https://<service>.onrender.com/api/health` to return `{"status":"ok",...}` with all four scanners showing `"available": true`.

> **Alternative (Railway):** Create a new service from `Kashish-ag26/CodeGuardian`, set **Root Directory** to `backend` (Railway picks up `backend/railway.json` and `backend/Dockerfile`), attach a Railway PostgreSQL plugin (`DATABASE_URL`), and configure the same env vars.

> **Using Neon PostgreSQL instead of Render Postgres:** Copy your Neon `postgresql://...` connection string into `DATABASE_URL`. CodeGuardian automatically converts `postgres://` and `postgresql://` to `postgresql+psycopg://` with `pool_pre_ping=True` and `pool_recycle=300`.

---

## 2. Deploy Frontend on Vercel

1. Go to https://vercel.com/new and import `Kashish-ag26/CodeGuardian`.
2. Set **Root Directory** to `frontend`.
3. Vercel automatically detects Next.js and `frontend/vercel.json`.
4. Add environment variable:
   - `NEXT_PUBLIC_API_URL` = `https://<your-backend-url>` (no trailing slash)
   - Apply to: **Production**, **Preview**, and **Development** (use `http://localhost:8000` for Development if developing locally).
5. Click **Deploy**.
6. Copy the assigned Vercel production URL back into `FRONTEND_URL` on Render/Railway so CORS allows production requests.

---

## 3. Environment Variable Reference

| Variable | Public/Secret | Where to Configure | Purpose |
| --- | --- | --- | --- |
| `NEXT_PUBLIC_API_URL` | Public | Vercel (Frontend) | Base URL of deployed FastAPI backend |
| `GEMINI_API_KEY` | Secret | Render / Railway (Backend) | Google Gemini API key for AI analysis |
| `GITHUB_TOKEN` | Secret | Render / Railway (Backend) | Optional token for private GitHub repos & rate limits |
| `DATABASE_URL` | Secret | Render / Railway (Backend) | Managed PostgreSQL URL (SQLite default locally) |
| `FRONTEND_URL` | Config | Render / Railway (Backend) | Exact Vercel production origin(s) for CORS |
| `CORS_ORIGIN_REGEX` | Config | Render / Railway (Backend) | Optional regex for Vercel preview URLs |
| `MAX_UPLOAD_SIZE_MB` | Config | Render / Railway (Backend) | Upload cap (default `25`) |
| `SEMGREP_JOBS` | Config | Render / Railway (Backend) | Parallel Semgrep workers (`1` recommended on small instances) |
| `GEMINI_MODEL` | Config | Render / Railway (Backend) | Primary Gemini model (default `gemini-2.5-flash`) |
| `GEMINI_FALLBACK_MODELS` | Config | Render / Railway (Backend) | Comma-separated fallbacks (`gemini-3.5-flash,gemini-3.5-flash-lite`) |

---

## 4. Production Security Checklist

- Never commit `.env` files or expose `GEMINI_API_KEY` / `GITHUB_TOKEN` via `NEXT_PUBLIC_*`.
- Keep `DATABASE_URL` on managed PostgreSQL (never SQLite on ephemeral cloud disks).
- Verify `/api/health` returns `available: true` for `semgrep`, `bandit`, `gitleaks`, and `pip-audit`.
- Note: Docker containerization improves isolation compared to bare-metal macOS subprocesses, but CodeGuardian MVP still has no user authentication/RBAC. Add authentication before opening a deployment to untrusted public traffic.
