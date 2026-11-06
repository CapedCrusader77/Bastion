# PLAN — Infrastructure-as-Code Security Reviewer (AI Analysis + Dashboard)

This document is the contract for the half of the project owned by the AI/Dashboard engineer.
It is written first, then executed phase by phase. The phase checklist at the bottom is ticked
only after the phase's verification commands actually passed.

---

## 1. Scope

**In scope (this repo):**

1. React dashboard: upload files, view scan results.
2. LLM integration explaining each finding in plain language.
3. Suggested fixes with before/after code snippets.
4. Risk summary: severity, counts, trends over time.
5. Report generation: PDF / Markdown / JSON.
6. Scan history persisted in PostgreSQL.

**Out of scope:** the scanner itself (Checkov/Trivy execution, findings extraction). We consume a
fixed findings contract and provide two implementations behind one interface.

---

## 2. Architecture

```
                       ┌──────────────────────────────────────────────┐
  Browser (Vite/React) │  Upload → POST /api/scans (multipart)        │
  localhost:5173       │  Results / History / Stats → GET /api/*      │
                       └───────────────────┬──────────────────────────┘
                                           │ JSON (CORS allow-list)
                       ┌───────────────────▼──────────────────────────┐
                       │ FastAPI (uvicorn)  localhost:8000            │
                       │ routers/scans.py  routers/stats.py           │
                       │   validation → scanner → LLM enrichment      │
                       │   → SQLAlchemy ORM → PostgreSQL              │
                       └───┬───────────────┬───────────────┬──────────┘
                           │               │               │
             ┌─────────────▼──────┐ ┌──────▼───────┐ ┌─────▼──────────┐
             │ Scanner interface  │ │ LLM service  │ │ Report service │
             │ mock | http        │ │ provider-    │ │ reportlab PDF  │
             │ (SCANNER_MODE)     │ │ agnostic +   │ │ markdown, json │
             │                    │ │ rule-based   │ │                │
             └────────────────────┘ │ fallback     │ └────────────────┘
                                    └──────────────┘
```

**Layering**

| Layer | Path | Responsibility |
|---|---|---|
| Config | `backend/app/core/config.py` | pydantic-settings, `.env`, no secrets in code |
| Logging | `backend/app/core/logging.py` | structured JSON logs, request id |
| Errors | `backend/app/core/errors.py` | `AppError` hierarchy + exception handlers → stable JSON envelope |
| Models | `backend/app/models/` | SQLAlchemy 2.0 declarative: `Scan`, `Finding` |
| Schemas | `backend/app/schemas/` | Pydantic v2 request/response models |
| Scanner | `backend/app/services/scanner/` | `base.py` (ABC + contract), `mock.py`, `http.py`, `factory.py` |
| LLM | `backend/app/services/llm/` | `provider.py` (OpenAI-compatible/Anthropic/None), `enricher.py` (concurrency, cache, retry), `fallback.py` (deterministic rule KB) |
| Reports | `backend/app/services/reports/` | `pdf.py` (ReportLab), `markdown.py`, `json_report.py` |
| Routers | `backend/app/routers/` | `scans.py`, `stats.py` |
| Frontend | `frontend/src` | `api/` typed client, `pages/`, `components/`, `hooks/`, `types/` |

---

## 3. API contract

Base URL: `http://127.0.0.1:8000`. All responses JSON unless noted.
Error envelope (all non-2xx):

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "human readable", "details": {...} }, "request_id": "…" }
```

### POST /api/scans
`multipart/form-data`, field `files` (repeatable), optional `label`.

* Validation: extension in `.tf .yaml .yml`, `Content-Type` ignored (browser-dependent),
  size per file ≤ `MAX_FILE_SIZE_BYTES` (default 2 MB), total files ≤ `MAX_FILES_PER_SCAN` (10),
  total request ≤ `MAX_REQUEST_BYTES` (12 MB), file name sanitised (no path traversal),
  empty files rejected, decoded as UTF-8 (BOM tolerated) — reject undecodable bytes.
* Flow: persist scan row (`status=processing`) → scanner → per-finding LLM enrichment
  (bounded concurrency, cache) → persist findings → `status=completed` → return scan.
  On scanner failure: `status=failed`, `error_message` set, HTTP 502 with envelope.
* Response `201`: full `ScanDetail` (see schema below).

### GET /api/scans?page=1&page_size=10
Paginated history, newest first. `{items: ScanSummary[], total, page, page_size, pages}`.

### GET /api/scans/{id}
`ScanDetail` or `404 SCAN_NOT_FOUND`.

### DELETE /api/scans/{id}
`204`, cascades to findings (FK ON DELETE CASCADE, verified as ORM cascade too).

### GET /api/scans/{id}/report?format=pdf|md|json
`200` with `Content-Disposition: attachment; filename="scan-<id>-report.<ext>"`.
`format` invalid → `400 UNSUPPORTED_FORMAT`.

### GET /api/stats
```json
{
  "totals": {"scans": 3, "findings": 24, "critical": 4, "high": 9, "medium": 6, "low": 5, "info": 0, "files_scanned": 6},
  "severity": {"CRITICAL": 4, "HIGH": 9, "MEDIUM": 6, "LOW": 5, "INFO": 0},
  "trend": [{"scan_id": 3, "created_at": "…", "label": "…", "critical": 4, "high": 9, "medium": 6, "low": 5, "info": 0, "total": 24}],
  "top_rules": [{"rule_id": "CKV_AWS_20", "title": "…", "count": 2, "severity": "HIGH"}]
}
```

### GET /health
`{"status":"ok","database":"ok","scanner_mode":"mock","llm":"fallback|live:model"}`

---

## 4. Data model

**scans**
`id PK`, `label VARCHAR(200)`, `status ENUM(processing|completed|failed)`, `file_count INT`,
`total_findings INT`, `critical/high/medium/low/info INT`, `scanner_mode VARCHAR(16)`,
`llm_mode VARCHAR(64)`, `error_message TEXT NULL`, `duration_ms INT`, `created_at TIMESTAMPTZ`,
`completed_at TIMESTAMPTZ NULL`.

**findings**
`id PK`, `scan_id FK→scans.id ON DELETE CASCADE`, `file_name`, `file_type ENUM(terraform|kubernetes)`,
`line_start INT`, `line_end INT`, `severity ENUM(CRITICAL|HIGH|MEDIUM|LOW|INFO)`, `rule_id`,
`title`, `resource`, `code_snippet TEXT` (`original_code`), `fixed_code TEXT`,
`explanation TEXT`, `attack_scenario TEXT`, `fix_explanation TEXT`,
`explanation_source ENUM(llm|cache|fallback)`, `created_at`.

**Indexes:** `scans.created_at DESC`, `findings.severity`, `findings.scan_id`,
`findings.rule_id`; uniqueness/cache index on `(rule_id, snippet_hash)`.

**Migrations:** Alembic (`backend/alembic/versions/0001_initial.py`), autogenerate-free,
fully explicit so it is deterministic on Windows.

---

## 5. LLM enrichment contract

For every finding the service must produce:

```json
{"explanation": "...", "attack_scenario": "...", "fixed_code": "...", "fix_explanation": "..."}
```

* `explanation`: ≤ 700 chars, plain language, no jargon dumps, aimed at a student.
* `attack_scenario`: 2–3 sentences, concrete attacker steps.
* `fixed_code`: complete corrected snippet for that resource/rule.
* `fix_explanation`: ≤ 400 chars, what changed and why it removes the risk.
* Prompt forces JSON-only output; response parsed with `model_validate_json`.
* One retry with a repair instruction on invalid output, then fall back to the rule KB
  (a finding is never left without an explanation).
* Bounded concurrency `LLM_MAX_CONCURRENCY` (default 4) via `asyncio.Semaphore`.
* Cache key = `sha256(rule_id + "\x00" + snippet)`; in-process LRU + `findings` table reuse
  (`explanation_source="cache"` when served from the persisted cache).
* Providers: `openai` (any OpenAI-compatible base URL), `anthropic`, `none`. Model + key + base
  URL from env only. No key → deterministic fallback for every finding.

**Rule KB (fallback, real fixes):** `CKV_AWS_20` public S3 ACL, `CKV_AWS_19` S3 encryption,
`CKV_AWS_18` S3 logging, `CKV_AWS_23`/`CKV_AWS_24`/`CKV_AWS_25` open security group,
`CKV_AWS_17` RDS public, `CKV_AWS_16` RDS encryption, `CKV_AWS_118` RDS performance insights,
`CKV_AWS_130` public subnet, `CKV_AWS_79` IMDSv2, `CKV_K8S_16` privileged container,
`CKV_K8S_23` runAsRoot, `CKV_K8S_20` allowPrivilegeEscalation, `CKV_K8S_11` CPU limit,
`CKV_K8S_12`/`CKV_K8S_13` memory limits, `CKV_K8S_28` hostPath, `CKV_K8S_6`/`CKV_K8S_8`/`CKV_K8S_9`/`CKV_K8S_10` host
namespaces, `CKV_K8S_43` image tag `:latest`, `CKV_K8S_30` capabilities, `CKV_K8S_37` seccomp,
`CKV_K8S_15` read-only root fs, plus `UNKNOWN_RULE` generic safe fix.

---

## 6. Scanner contract (fixed)

```python
class FindingData(BaseModel):
    file_name: str; line_start: int; line_end: int
    severity: Literal["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    rule_id: str; title: str; resource: str
    code_snippet: str; file_type: Literal["terraform","kubernetes"]
```

* `mock`: deterministic, keyed on file *content* (not only name) so any `.tf`/`.yaml` upload gets
  plausible findings; the bundled `sample_files` return their real, hand-checked findings.
* `http`: `POST {SCANNER_API_URL}` multipart `files`, bearer `SCANNER_API_TOKEN` if set, 30 s
  timeout, response validated against the contract; transport/shape errors → `ScannerError` (502).

---

## 7. Frontend

* Vite + React 18 + TypeScript, Tailwind, Framer Motion, React Router, Recharts.
* Routes: `/` upload, `/scans/:id` results, `/scans` history, `*` not-found.
* Typed API client (`src/api/client.ts`) reading `VITE_API_URL` (default `http://127.0.0.1:8000`).
* Design: dark "security tool" theme, severity colors (critical `#f43f5e`, high `#fb923c`,
  medium `#facc15`, low `#38bdf8`, info `#94a3b8`), motion transitions, skeletons, empty/error states.
* Results: summary cards, severity donut, filterable/sortable table, side panel with explanation,
  attack scenario, before/after diff, copy-fix button, report download buttons.
* History: table + Recharts trend line chart, delete scan.

---

## 8. Assumptions

1. The scanner never executes untrusted code in-process; it is an HTTP/mock boundary.
2. Single-user local tool: no auth layer (documented as a known limitation); CORS restricted to
   configured origins, uploads validated, no secrets in the repo.
3. The dev environment for build/verify was Linux; all **user-facing scripts and README commands
   are PowerShell / Windows-first**, no Linux-only tools are required to run the project.
4. `SCANNER_MODE=mock` is the default and needs no external dependency.
5. If Postgres is unavailable, `DATABASE_URL` may point to SQLite for local smoke tests
   (`sqlite+pysqlite:///./dev.db`); PostgreSQL is the supported production path and is what the
   docker-compose file provisions.
6. Severity counts are derived from findings, not from a separate table, so they cannot drift.
7. `line_start`/`line_end` are trusted from the scanner; we only clamp to `>= 1` and
   `line_end >= line_start`.
8. Timezone: UTC everywhere in the DB/API; the UI renders local time.
9. **UI Gemini key**: the dashboard key dialog stores the key in `sessionStorage`
   (per-tab; cleared on tab close; falls back to in-memory if storage is blocked).
   It is sent only as an `X-API-Key` header on `POST /api/scans`, used for that scan
   only, and never persisted server-side (no DB column, no log field). Assumed
   acceptable per the "never stored" requirement — user asked for a web UI option.
10. A pasted key always maps to the **Gemini provider** (`gemini-2.5-flash` free tier,
    `LLM_GEMINI_MODEL`/`LLM_GEMINI_BASE_URL` env overridable), independent of
    `LLM_PROVIDER`; scans with a UI key skip the persisted explanation cache so the
    key is genuinely used, and one429 retry with a 2s backoff absorbs free-tier
    rate-limit bursts.
11. **MagicUI** (github.com/magicuidesign/magicui) is a copy-paste component library
    (shadcn-style), not an npm package; its component patterns (grid background,
    animated gradient text, border beam, glow card, shimmer button, sparkles, magic
    card) were implemented in `frontend/src/components/magic/` with Framer Motion,
    consistent with the fixed stack (no new runtime dependencies beyond tiny utils:
    `clsx`, `tailwind-merge`, `class-variance-authority`, `lucide-react`).
12. **Design direction (post-"AI slop" feedback)**: the visual language was rebuilt as a
    crafted security tool — neutral near-black zinc surfaces, hairline borders, mono
    uppercase labels, white primary actions, semantic colour reserved for severity/status
    only. Decorative loops (aurora background, animated gradient text, sparkles, border
    beams, glow shadows, shimmer sweeps) were removed entirely; motion is limited to
    one-shot entrances, hover transitions and chart animation. The blueprint grid backdrop
    is static.
13. **`llm_error` is a nullable text column on `scans`** (migration `0002`) holding the
    de-duplicated, key-scrubbed reasons a live-LLM scan produced zero LLM answers. It is
    written only when a provider was live, every finding fell back, and an error was
    recorded — cache-only or offline scans keep it NULL.

---

## 9. Security checklist (applied in code, verified in the audit)

* No secrets in the repo — only `.env.example`; `.env` git-ignored.
* Upload hardening: extension allow-list, size caps, filename sanitisation (`Path.name`,
  reject `..`, control chars), UTF-8 decode, max file count.
* Never echo raw exception text/stack traces to clients — structured envelope + `request_id`,
  full detail only in server logs.
* SQL: 100% parameterised ORM/SQLAlchemy; no string-built SQL.
* CORS: explicit origin allow-list from env, `allow_credentials=False` (no cookie auth needed).
* Security headers middleware (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `X-XSS-Protection` legacy, CSP for API responses).
* Report downloads: filename generated server-side (never from user input), `nosniff`.
* LLM: user file content is sent only when a key is configured; prompt wraps content in
  delimiters and instructs the model to treat it as data (prompt-injection mitigation);
  LLM output is validated and rendered as **text** in the UI (no `dangerouslySetInnerHTML`).
* Path traversal: no user-controlled filesystem paths.
* Rate/size limits on the write endpoint; findings persisted with original + fixed code.
* Dependency pinning + `pip-audit`/`npm audit` note in README.

---

## 10. Phase checklist

- [x] Phase 1 — PLAN.md written
- [x] Phase 2 — backend skeleton, models, Alembic migration (`alembic upgrade head` on PostgreSQL 17), mock scanner, POST /api/scans verified live (13 findings for the insecure TF file, 26 for a 2-file upload)
- [x] Phase 3 — LLM enrichment + fallback (retry/cache/concurrency tested with a fake provider), history, stats, PDF/MD/JSON reports opened with pypdf, pytest green (92 tests)
- [x] Phase 4 — React frontend, production build clean (`tsc -b && vite build`), live upload→results→history flow driven with a headless browser (Playwright): 26 findings rendered, panel/diff/copy-fix/filters/trend chart all working, no console errors, no mobile overflow
- [x] Phase 5 — tests (137 passing as of Phase 8), sample_files, README with PowerShell commands, security audit (pip-audit + npm audit clean; rate limiting, upload caps, DB-outage 503, prod docs off), final audit verified against both a 5432 local cluster and a docker-style 5433 cluster; SCANNER_MODE=http and the live-LLM path each verified against a stand-in service; external tool `dsh-superagent-prototype` evaluated and deliberately not adopted (see TOOLING-EVALUATION.md)
- [x] Phase 6 — Gemini UI key (sessionStorage → X-API-Key → per-scan provider, never persisted; 8 dedicated tests) + frontend components rebuilt; full E2E via headless Chromium (key save/reload/clear, scan with key → `live:gemini-2.5-flash`, zero console errors)
- [x] Phase 7 — LLM reliability + design overhaul: root-caused the "key makes no difference" bug (Gemini 2.5 thinking tokens ate the 900-token output budget → truncated JSON → all findings fell back); fixed with `thinkingConfig.thinkingBudget: 0`, a 4096-token floor, 429/503 backoff with `Retry-After`, key-scrubbed error surfacing, and a persisted `llm_error` diagnostic shown on the results page (alembic `0002_scan_llm_error`); provenance verified `llm 13/13` end-to-end against a contract-faithful Gemini stand-in that asserted `thinkingBudget=0` on every request; frontend de-"AI-slop" redesign (see assumptions 12-13); E2E extended with the diagnostic + anti-decoration assertions
