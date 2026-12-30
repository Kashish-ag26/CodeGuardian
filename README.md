# CodeGuardian

**Secure Your Code. Detect Before You Deploy.**

CodeGuardian is an AI-powered code security analysis platform that combines real static application security testing (SAST), secret detection, and dependency vulnerability auditing with structured **Google Gemini** analysis to identify, explain, and help remediate security vulnerabilities.

---

## Features

- **Multi-Engine Real Scanning** (no simulated findings):
  - **Semgrep** — multi-language SAST (Semgrep Registry packs + bundled offline CodeGuardian Python/JavaScript rules).
  - **Bandit** — Python AST security checks (SQLi, subprocess `shell=True`, weak hashes, pickle, `eval`/`exec`, TLS `verify=False`, insecure tempfiles).
  - **Gitleaks** — secret & credential detection with immediate redaction before storage, logging, AI prompts, or PDF export.
  - **pip-audit** — pinned Python `requirements*.txt` auditing against PyPI/OSV advisories (executed with `--no-deps --disable-pip`; never installs packages).
- **Gemini AI Security Analysis** (`google-genai` SDK):
  - Structured JSON output validated with Pydantic (`summary`, `root_cause`, `exploit_scenario`, `potential_impact`, `severity_reasoning`, optional `suggested_severity`, `remediation`, `fixed_code`, `why_fix_works`, `verification_steps`, `references`).
  - Prompt-injection framing (`<UNTRUSTED_SCAN_DATA>`), secret redaction, and graceful error/unavailable handling.
- **Three Scanning Modes**:
  1. Upload individual source files or `.zip` archives (real XHR progress bar, strict ZIP Slip/symlink/archive-bomb protections).
  2. Scan public GitHub repositories via the GitHub REST API (inspect repo metadata & choose branch; strict SSRF checks; optional `GITHUB_TOKEN`).
  3. Paste Python, JavaScript, or TypeScript code in an embedded Monaco Editor.
- **Full Developer Workflow UI** (Next.js 15 + React 19 + Tailwind CSS + Recharts):
  - Dark-first cybersecurity SaaS interface across Landing Page, Dashboard, New Scan, Scan Results, Scan History, and Security Reports.
  - Interactive finding detail drawer with before/after code comparison, **Copy Fix**, and persistent **Mark as Reviewed** status.
  - Downloadable 10-section **ReportLab PDF** security reports.
- **Persistent Database**: SQLite + SQLAlchemy ORM storing scans, findings, review states, AI analyses, and execution logs.

---

## Architecture

```mermaid
flowchart LR
    U[Developer / Browser] --> FE[Next.js 15 Frontend :3000]
    FE -->|REST JSON / Multipart| API[FastAPI Backend :8000]
    API --> DB[(SQLite + SQLAlchemy)]
    API --> UP[Upload & ZIP Guard]
    API --> GH[GitHub REST Client + SSRF Guard]
    UP --> ORC[Scan Orchestrator]
    GH --> ORC
    ORC --> SG[Semgrep CLI]
    ORC --> BD[Bandit CLI]
    ORC --> GL[Gitleaks CLI]
    ORC --> PA[pip-audit CLI]
    SG & BD & GL & PA --> NORM[Normalizer: Redact + CWE/OWASP + Deduplicate]
    NORM --> DB
    NORM --> AI[Gemini AI Agents]
    AI -->|Validated JSON| DB
    API --> PDF[ReportLab PDF Generator]
```

### Static Analysis vs. Secret Detection vs. Dependency Auditing vs. AI Analysis

| Layer | Tool | What It Finds | Strength / Limitation |
|-------|------|---------------|----------------------|
| **SAST** | Semgrep, Bandit | Dangerous code patterns (SQLi, XSS, command injection, weak crypto, unsafe deserialization) | Deterministic & fast; may emit false positives without runtime context |
| **Secret Detection** | Gitleaks | Exposed API keys, tokens, passwords, private keys | High-precision regex/entropy rules; CodeGuardian always redacts matched values |
| **Dependency Auditing** | pip-audit | Known CVEs in pinned third-party Python packages | Grounded in PyPI/OSV advisories; requires network access & pinned `==` versions |
| **AI-Assisted Analysis** | Google Gemini | Explanations, root cause, risk context, suggested secure fixes, verification steps | Advisory only — grounded in scanner evidence and never claimed as verified fixes |

---

## Technology Stack

- **Frontend:** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide React, Recharts, Monaco Editor (`@monaco-editor/react`), Sonner.
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy ORM, SQLite, Uvicorn, SlowAPI, ReportLab, HTTPX.
- **Security Engines:** Semgrep, Bandit, Gitleaks, pip-audit.
- **AI:** Google Gemini API via the official `google-genai` Python SDK (`gemini-2.5-flash` default).
- **Testing:** Pytest, FastAPI TestClient, ESLint, Next.js production build.

---

## Folder Structure

```text
CodeGuardian/
├── frontend/
│   ├── app/
│   │   ├── page.tsx               # Landing page
│   │   ├── dashboard/page.tsx     # Real DB-backed dashboard
│   │   ├── scan/page.tsx          # Upload / GitHub / Paste Code scan page
│   │   ├── scans/[scanId]/page.tsx# Scan results & filters
│   │   ├── history/page.tsx       # Scan history & delete
│   │   └── reports/page.tsx       # PDF report generator page
│   ├── components/                # AppShell, FindingDetailDrawer, CodeBlock, etc.
│   ├── lib/                       # Typed API client & format helpers
│   └── types/                     # Shared TypeScript interfaces
├── backend/
│   ├── app/
│   │   ├── main.py                # FastAPI entrypoint, CORS, headers, /api/health
│   │   ├── config.py              # Pydantic settings (.env loader)
│   │   ├── database.py            # SQLAlchemy SQLite engine
│   │   ├── models/                # Scan, Finding, ScanLog ORM models
│   │   ├── schemas/               # Request, response & AI Pydantic schemas
│   │   ├── api/                   # scans.py, findings.py, dashboard.py, limiter.py
│   │   ├── scanners/              # semgrep, bandit, gitleaks, dependency + rules/
│   │   ├── agents/                # security_agent, remediation_agent, workflow
│   │   ├── services/              # upload, github, normalizer, scoring, orchestrator, report
│   │   └── utils/                 # redaction, files, logging_config
│   ├── tests/                     # Pytest suite (security, parsers, API E2E)
│   ├── requirements.txt
│   └── .env.example
├── sample_vulnerable_code/
│   ├── vulnerable_app/            # Intentionally vulnerable test fixtures (fake creds)
│   └── secure_app/                # Remediated equivalents
├── docker-compose.yml
├── .env.example
└── .gitignore
```

---

## Prerequisites

- **Python 3.11+** (3.12 recommended)
- **Node.js 20+** and `npm`
- **Gitleaks** binary on `PATH` (or installed locally in `.tools/bin/gitleaks`)
- **Semgrep**, **Bandit**, and **pip-audit** (installed automatically via `backend/requirements.txt`)
- Optional: **Google Gemini API Key** (`GEMINI_API_KEY`) for AI vulnerability analysis
- Optional: **GitHub Token** (`GITHUB_TOKEN`) for higher GitHub API rate limits or private repositories

---

## Setup & Installation

### 1. Environment Variables

Copy `.env.example` to `.env` (already ignored by `.gitignore`) and configure your keys:

```bash
cp .env.example .env
chmod 600 .env
```

```env
GEMINI_API_KEY=your_gemini_api_key_here
GITHUB_TOKEN=
DATABASE_URL=sqlite:///./codeguardian.db
BACKEND_URL=http://localhost:8000
FRONTEND_URL=http://localhost:3000
MAX_UPLOAD_SIZE_MB=25
```

> **Never commit `.env` or hardcode API keys in source files.** If `GEMINI_API_KEY` is omitted, all deterministic scanners still work normally and AI endpoints return a clear `503` configuration message.

### 2. Backend Setup

```bash
cd backend
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If this workspace already includes the local virtualenv (`backend/.venv`) and `.tools/bin/gitleaks`, you can use them directly without reinstalling.

### 3. Scanner Installation (if installing fresh on another machine)

- `semgrep`, `bandit`, and `pip-audit` are installed inside `backend/.venv` by `pip install -r requirements.txt`.
- **Gitleaks:** install via Homebrew (`brew install gitleaks`), package manager, or release tarball from https://github.com/gitleaks/gitleaks/releases.

### 4. Frontend Setup

```bash
cd frontend
npm install
```

---

## Running Locally

### Terminal 1 — Start the FastAPI Backend

```bash
cd backend
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

- API Health: http://localhost:8000/api/health
- Interactive Swagger Docs: http://localhost:8000/docs

### Terminal 2 — Start the Next.js Frontend

If using the workspace-local Node binary:

```bash
cd frontend
PATH="$PWD/../.tools/node-v22.12.0-darwin-arm64/bin:$PATH" npm run dev
```

Or with a globally installed Node.js:

```bash
cd frontend
npm run dev
```

Open http://localhost:3000 in your browser.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Backend, Gemini AI, and scanner availability |
| `POST` | `/api/scans/upload` | Upload files or `.zip` archive (multipart) |
| `POST` | `/api/scans/github/inspect` | Validate GitHub URL & fetch repo info/branches |
| `POST` | `/api/scans/github` | Queue a scan for a public GitHub repository |
| `POST` | `/api/scans/code` | Scan pasted Python/JavaScript/TypeScript code |
| `GET` | `/api/scans` | List scans (`search`, `status`, `scan_type`) |
| `GET` | `/api/scans/{scan_id}` | Scan details, logs, hotspots, score |
| `DELETE` | `/api/scans/{scan_id}` | Delete a scan and cascade-delete its findings |
| `GET` | `/api/scans/{scan_id}/findings` | Filtered/sorted findings + facet lists |
| `GET` | `/api/scans/{scan_id}/report` | Download generated ReportLab PDF report |
| `GET` | `/api/findings/{finding_id}` | Single finding detail |
| `PATCH` | `/api/findings/{finding_id}/status` | Update status (`OPEN`, `REVIEWED`, `RESOLVED`, `FALSE_POSITIVE`) |
| `POST` | `/api/findings/{finding_id}/analyze` | Run Gemini AI security analysis |
| `POST` | `/api/findings/{finding_id}/suggest-fix` | Generate Gemini AI secure replacement fix |
| `GET` | `/api/dashboard/stats` | Aggregated DB metrics & severity distribution |
| `GET` | `/api/dashboard/activity` | Daily scan/finding activity series |

---

## Sample Scan Walkthrough

1. Create a ZIP of the intentionally vulnerable test app:
   ```bash
   cd sample_vulnerable_code
   zip -r /tmp/vulnerable_app.zip vulnerable_app
   ```
2. Open **New Scan** (`http://localhost:3000/scan`).
3. Upload `/tmp/vulnerable_app.zip` and click **Start Security Scan**.
4. Watch live scanner progress across Semgrep, Bandit, Gitleaks, pip-audit, deduplication, and Gemini AI analysis.
5. Open the completed scan results to filter findings, inspect redacted secrets, click **Analyze with Gemini** or **Suggest Fix**, test **Copy Fix** and **Mark as Reviewed**, and click **Download PDF Report**.

> All credentials in `sample_vulnerable_code/vulnerable_app/` are **fake test fixtures**. Do not deploy or run that code.

---

## Security Scoring Heuristic

Every completed scan starts at `100`:

- **Critical:** `-25`
- **High:** `-15`
- **Medium:** `-7`
- **Low:** `-3`
- **Informational:** `-0`

`final_score = max(0, 100 - total_deductions)`

> **Disclaimer:** This is a simplified, configurable project-level heuristic — **not** an industry security certification. A score of `100` does not guarantee that software is free of vulnerabilities.

---

## Running Tests

### Backend

```bash
cd backend
.venv/bin/pytest -v tests/
```

### Frontend

```bash
cd frontend
npm run lint
npm run build
```

---

## Known Security & MVP Limitations

- **Local subprocess isolation:** Scanners run as direct subprocesses with `shell=False`, stripped environment variables (no API keys passed), timeouts, and `RLIMIT_CPU`/`RLIMIT_CORE` limits (`RLIMIT_AS` is not strictly enforceable on macOS). This local MVP is **not** container/microVM-hardened for hostile multi-tenant workloads.
- **No authentication / RBAC:** Intended for local single-developer use; add authentication, authorization, and PostgreSQL before exposing publicly.
- **pip-audit scope:** Audits pinned `==` Python requirements in `requirements*.txt` with `--no-deps --disable-pip` so untrusted packages are never installed. Unpinned ranges and transitive dependencies are skipped. Requires outbound network access to PyPI/OSV.
- **Semgrep offline fallback:** If Semgrep Registry rules cannot be reached (offline/firewall), `semgrep_scanner.py` automatically falls back to the bundled `backend/app/scanners/rules/codeguardian-rules.yml`.
- **AI suggestions:** Gemini outputs are advisory and are never automatically applied or pushed to GitHub. Review and test all suggested fixes.

---

## Future Improvements

- Java, Go, and container/Dockerfile scanning (e.g., Trivy)
- SARIF report export & GitHub Pull Request security checks
- CI/CD integration & automated regression scanning
- Multi-user authentication, RBAC, and configurable security policies
- Sandboxed container/microVM scanner workers (e.g., Firecracker / gVisor)
