# Infrastructure-as-Code Security Reviewer

Upload Terraform and Kubernetes files, get every security risk explained in plain language,
a realistic attack scenario, and the exact code change that fixes it. Scans are stored in
PostgreSQL, so you get history, trends and PDF / Markdown / JSON reports.

> **Who owns what:** this repository is the **Person 2 (AI Analysis + Dashboard)** half.
> Detection (Checkov/Trivy) is Person 1's. See [`OWNERSHIP-person2.md`](OWNERSHIP-person2.md) for the
> exact boundary — in short: the findings in the dashboard come from a mock stand-in scanner that
> flips to Person 1's engine with `SCANNER_MODE=http`.

This repository contains the **AI Analysis + Dashboard** half of the project:

| Feature | Where |
|---|---|
| React dashboard (upload, results, history) | `frontend/` |
| LLM explanations + suggested fixes (before/after) | `backend/app/services/llm/` |
| Risk summary, severity donut, trend chart | `backend/app/routers/stats.py`, `frontend/src/components/` |
| PDF / Markdown / JSON reports | `backend/app/services/reports/` |
| Scan history in PostgreSQL | `backend/app/models/`, `backend/alembic/` |
| Scanner interface (`mock` / `http`) | `backend/app/services/scanner/` |
| Sample vulnerable + hardened files | `sample_files/` |

---

## 1. Prerequisites

| Tool | Version | Check |
|---|---|---|
| Python | 3.11+ | `python --version` |
| Node.js | 20+ | `node --version` |
| Docker Desktop | any recent | `docker --version` |

*(No Docker? See §8 — you can point `DATABASE_URL` at any local PostgreSQL install.)*

All commands below are **PowerShell**. Run them from the folder that contains
`docker-compose.yml` (i.e. inside `Code security reviewer`).

---

## 2. First-time setup (PowerShell)

```powershell
# 0) go to the project root
cd "Code security reviewer"

# 1) start PostgreSQL (host port 5433)
docker compose up -d
docker compose ps                      # wait until the db service is "healthy"

# 2) environment file
Copy-Item .env.example .env

# 3) backend virtual environment
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1           # if blocked: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4) create the database schema
alembic upgrade head

# 5) frontend dependencies
cd ..\frontend
npm install
cd ..
```

> **Why port 5433?** `docker-compose.yml` publishes Postgres on `5433` so it never clashes
> with a PostgreSQL already installed on your machine. `.env.example` already points
> `DATABASE_URL` at `localhost:5433`; if you change the port, change both.

---

## 3. Run everything (three terminals)

**Terminal 1 — database** (skip if you ran step 1 already)
```powershell
cd "Code security reviewer"
docker compose up -d
```

**Terminal 2 — backend**
```powershell
cd "Code security reviewer\backend"
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000
```
API: <http://127.0.0.1:8000> · health: <http://127.0.0.1:8000/health> · docs: <http://127.0.0.1:8000/docs>

**Terminal 3 — frontend**
```powershell
cd "Code security reviewer\frontend"
npm run dev
```
Dashboard: <http://localhost:5173>

The Vite dev server proxies `/api` and `/health` to the backend, so the browser only talks to
one origin — no CORS setup needed locally. Override the target with `VITE_DEV_API_TARGET` if
your API runs elsewhere.

---

## 4. Try it

1. Open <http://localhost:5173>.
2. Drag **`sample_files/insecure_terraform.tf`** and **`sample_files/insecure_kubernetes.yaml`**
   onto the drop zone.
3. Click **Run security scan**.
4. The results page shows 26 findings:
   * summary cards (total / critical / high / medium / low),
   * a severity donut,
   * a filterable, sortable findings table,
   * click any row → side panel with **what this means**, **how an attacker could use it**,
     a **before/after diff** and a **Copy fix** button.
5. Download **PDF / Markdown / JSON** from the top-right of the results page.
6. Open **History** to see every stored scan plus the findings trend chart.
7. Upload **`sample_files/secure_terraform.tf`** and **`sample_files/secure_kubernetes.yaml`**
   to see a clean (0 findings) result.

Expected reference output for the two insecure samples:

```
insecure_terraform.tf    13 findings  (4 critical, 3 high, 3 medium, 3 low)
insecure_kubernetes.yaml 13 findings  (1 critical, 6 high, 3 medium, 3 low)
secure_terraform.tf       0 findings
secure_kubernetes.yaml    0 findings
```

---

## 5. Switching the scanner: `mock` → `http`

The scanner contract is fixed (see `backend/app/services/scanner/base.py` and
`backend/app/schemas/finding.py`):

```json
{
  "file_name": "main.tf", "line_start": 28, "line_end": 28,
  "severity": "CRITICAL", "rule_id": "CKV_AWS_20", "title": "S3 bucket is public",
  "resource": "aws_s3_bucket.assets", "code_snippet": "acl = \"public-read\"",
  "file_type": "terraform"
}
```

* `SCANNER_MODE=mock` (default) — built-in heuristics, no external service.
* `SCANNER_MODE=http` — the backend `POST`s the uploaded files as `multipart/form-data`
  (repeated `files` parts) to `SCANNER_API_URL` and parses the JSON array above. If your
  scanner wraps the list, `{"findings": [...]}` is also accepted.

To switch, edit `.env` (project root) and restart the backend:

```powershell
# .env
SCANNER_MODE=http
SCANNER_API_URL=http://127.0.0.1:9000/scan
SCANNER_API_TOKEN=your-shared-token      # optional, sent as "Authorization: Bearer ..."
SCANNER_TIMEOUT_SECONDS=30
```

```powershell
cd "Code security reviewer\backend"
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000
```

`GET /health` reports the active mode (`"scanner_mode": "http"`), and each stored scan
records the mode it used, so old scans stay comparable.

---

## 6. Enabling real LLM explanations

Without a key the app uses a **deterministic rule-based knowledge base** (real fixes for public
S3, open security groups, unencrypted RDS, privileged containers, runAsRoot, missing resource
limits, hostPath and more), so everything works offline.

### Option A — paste a free Gemini key in the UI (recommended)

1. Get a free key at [Google AI Studio](https://aistudio.google.com/app/apikey) (no card).
2. Click **Add AI key** in the dashboard header (or the chip inside the upload panel).
3. Paste the key and press **Save key**.

The key is kept only in this browser tab (`sessionStorage`), sent as an `X-API-Key` header with
your scan requests, used for that scan only, and **never stored server-side, in the database or
in logs**. Scans with a key show `analysis: live:gemini-2.5-flash` and skip the persisted
explanation cache so your key is actually used. Clear the key any time from the same dialog.

Reliability details (all covered by tests):

* Gemini **thinking is disabled** for these structured calls and the output budget is floored
  at 4096 tokens — thinking tokens share that budget on 2.5 models and used to truncate the
  JSON answer, which silently pushed every finding back to the fallback knowledge base.
* HTTP **429/503 are retried** with backoff (honouring `Retry-After`, max 3 attempts) to ride
  out the ~15 req/min free-tier limit.
* If a live key is configured but **every** finding still falls back, the results page shows
  an amber diagnostic with the exact reason (e.g. `HTTP 400: API key not valid…`) instead of
  silently displaying zeros. The reason is stored on the scan as `llm_error` — it never
  contains the key.

### Option B — configure a server-side key in `.env`

```powershell
LLM_PROVIDER=gemini                 # or openai / anthropic
LLM_API_KEY=...                     # never commit this
LLM_GEMINI_MODEL=gemini-2.5-flash   # used when provider=gemini
LLM_MAX_CONCURRENCY=4
```

Restart the backend. `GET /health` then shows `"llm": "live:<model>"`. Each finding records
whether its explanation came from `llm`, `cache` or `fallback`.

For each finding the model must return:
`{"explanation", "attack_scenario", "fixed_code", "fix_explanation"}` — enforced with Pydantic,
retried once on invalid output, cached by `rule_id + hash(snippet)`, and run with bounded
concurrency.

---

## 7. Tests

```powershell
cd "Code security reviewer\backend"
.\.venv\Scripts\Activate.ps1
pytest
```

137 tests, no database server required (SQLite is used for tests only).
They cover the scanner contract, upload validation, LLM retry/cache/fallback, every endpoint,
report generation, persistence and the security hardening.

Frontend type-check + production build:

```powershell
cd "Code security reviewer\frontend"
npm run build      # tsc -b && vite build -> dist/
npm run preview    # optional: serve the production build on :4173
```

---

## 8. Using a local PostgreSQL instead of Docker

```powershell
# 1) create role + database with psql (or pgAdmin)
psql -U postgres -c "CREATE USER icsr WITH PASSWORD 'icsr_dev_password';"
psql -U postgres -c "CREATE DATABASE icsr OWNER icsr;"
```

```powershell
# 2) point .env at your server (default port 5432)
DATABASE_URL=postgresql+psycopg://icsr:icsr_dev_password@localhost:5432/icsr
```

```powershell
cd "Code security reviewer\backend"
.\.venv\Scripts\Activate.ps1
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

SQLite is also accepted (`DATABASE_URL=sqlite+pysqlite:///./dev.db`) for a quick smoke test, but
PostgreSQL is the supported path.

---

## 9. API reference

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/scans` | Multipart upload (`files`, optional `label`) → scans, enriches, stores, returns the full scan (201) |
| `GET` | `/api/scans?page=1&page_size=10` | Paginated history, newest first |
| `GET` | `/api/scans/{id}` | One scan with all findings |
| `DELETE` | `/api/scans/{id}` | Delete a scan and its findings (204) |
| `GET` | `/api/scans/{id}/report?format=pdf\|md\|json` | Download a report |
| `GET` | `/api/scans/{id}/findings` | Findings only |
| `GET` | `/api/stats` | Severity totals, per-scan trend, top rules |
| `GET` | `/health` | Liveness + active scanner/LLM mode |

Errors always use one envelope:

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "…", "details": {} }, "request_id": "…" }
```

Upload limits (configurable in `.env`): `.tf / .yaml / .yml` only, 2 MB per file, 12 MB per
request, 10 files per scan, UTF-8 text only, 30 scans per minute per client.

---

## 10. Security notes

Implemented and regression-tested (`backend/tests/test_security.py`):

* **Secrets**: none in the repo — only `.env.example`; `.env` is git-ignored. API keys and
  tokens are read from the environment and never logged (the log formatter redacts them).
* **Uploads**: extension allow-list, per-file / per-request / file-count size caps enforced while
  reading, filename sanitisation (`../`, `..\`, control characters and absolute paths stripped to
  the final component), binary and invalid-UTF-8 rejection, duplicate-name rejection.
* **Injection**: 100% parameterised SQLAlchemy queries; no shell/`subprocess` anywhere; the mock
  scanner never executes uploaded code.
* **Prompt injection**: file content is wrapped in `<finding>` delimiters and the system prompt
  instructs the model to treat it strictly as data. Model output is validated by Pydantic and
  rendered in React as **text only** (no `dangerouslySetInnerHTML` anywhere — asserted by a test).
* **Errors**: a single JSON envelope, internal detail logged server-side only, `debug=False`,
  no stack traces to clients.
* **Transport / browser**: CORS restricted to the configured origins with
  `allow_credentials=False`; hardening headers (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, CSP) on every response; report downloads use server-generated file names
  with `Content-Disposition: attachment` and `nosniff`.
* **Abuse**: sliding-window rate limit on `POST /api/scans` (429 + `Retry-After`).
* **Dependencies**: `pip-audit -r requirements.txt` and `npm audit` both report 0 known
  vulnerabilities at the time of writing.
* Interactive docs (`/docs`) are disabled when `ENVIRONMENT=production`.

Known limitations (deliberate, this is a local single-user tool): there is **no authentication**
or multi-tenancy — do not expose it directly to the internet without putting it behind an
authenticating reverse proxy (and set `ENVIRONMENT=production`, a strict `CORS_ORIGINS` and a
strong `DATABASE_URL` password). Rate limiting is in-process, so it is per worker rather than
global. The mock scanner is a teaching/demo heuristic, not a substitute for the real
Checkov/Trivy run behind `SCANNER_MODE=http`.

---

## 11. Troubleshooting

| Symptom | Fix |
|---|---|
| `Cannot reach the API` in the UI | Backend not running, or `/health` fails — start uvicorn on port 8000 |
| `alembic upgrade head` fails to connect | Postgres not up: `docker compose ps`, then `docker compose logs db` |
| `psycopg` build error on Windows | You installed without the binary wheel; use `pip install "psycopg[binary]==3.3.8"` |
| PowerShell blocks `Activate.ps1` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| Port 5432 in use | Docker maps 5433 on purpose; a local Postgres keeps 5432 |
| 429 on upload | Rate limit hit (30/min) — wait a minute or raise `RATE_LIMIT_SCANS_PER_MINUTE` |
| `SCANNER_MODE=http` returns 502 | `SCANNER_API_URL` unreachable or the response did not match the contract; check the backend log |

---

## 12. Project layout

```
Code security reviewer/
├─ backend/
│  ├─ app/
│  │  ├─ core/        config, logging, errors, rate limiting
│  │  ├─ models/      SQLAlchemy models (scans, findings)
│  │  ├─ schemas/     Pydantic v2 schemas (scanner contract, API responses)
│  │  ├─ routers/     scans.py, stats.py
│  │  ├─ services/
│  │  │  ├─ scanner/  base · mock (hcl+yaml heuristics) · http
│  │  │  ├─ llm/      provider · enricher · fallback KB · fixers
│  │  │  └─ reports/  pdf (ReportLab) · markdown · json
│  │  └─ main.py
│  ├─ alembic/        migrations (0001_initial)
│  ├─ tests/          pytest suite (104 tests)
│  └─ requirements.txt
├─ frontend/          Vite + React + TS + Tailwind + Framer Motion + Recharts
├─ sample_files/      insecure & secure Terraform / Kubernetes examples
├─ docker-compose.yml · .env.example · .gitignore · PLAN.md · README.md
├─ OWNERSHIP-person2.md    (Person 2 scope: my half vs Person 1's scanner)
└─ TOOLING-EVALUATION.md   (why the dsh-superagent prototype was NOT adopted)
```
