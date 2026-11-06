# Ownership — Person 2 (AI Analysis + Dashboard)

This project is split between two people. **This document defines exactly which half is mine**,
so nothing here is claimed on someone else's behalf.

---

## 1. My scope vs. Person 1's scope

| Requirement | Owner | Status in this repo |
|---|---|---|
| Upload + file validation (`.tf`/`.yaml`/`.yml`, size/count/encoding) | **Person 1** | _Borrowed plumbing._ Needed to demo my half end to end. Lives in `app/services/uploads.py` + the file-read part of `routers/scans.py`. Hand-over note: keep it, rewrite it, or move it behind your own endpoint. |
| Integrate **Checkov / Trivy** | **Person 1** | **Not done, and not done by me.** No Checkov/Trivy is installed, invoked or listed as a dependency anywhere. |
| Extract findings (file, lines, severity, rule id) | **Person 1** | **Not done by me.** I only *consume* their JSON; the schema is the contract. |
| Backend API that returns structured findings | **Person 1** (their scanner service) | **Not done by me.** The endpoint that returns *their* findings is `POST {SCANNER_API_URL}` — theirs to build. |
| Test the scanner against vulnerable/secure files | **Person 1** | **Not done by me.** The 4 files in `sample_files/` are demo fixtures for my UI; the detection tests are theirs. |
| React dashboard for upload + scan results | **Person 2 (me)** | ✅ Done |
| LLM explanations in simple language | **Person 2 (me)** | ✅ Done |
| Suggested fixes with before/after snippets | **Person 2 (me)** | ✅ Done |
| Risk summary: severity, counts, trends | **Person 2 (me)** | ✅ Done |
| Report generation (PDF/MD/JSON) + history in PostgreSQL | **Person 2 (me)** | ✅ Done |

**The one substitution you must disclose in the demo:** the findings shown in the dashboard come
from a *mock stand-in scanner* I wrote (`app/services/scanner/mock.py`, small regex heuristics so
line numbers are real), **not** from Checkov/Trivy. It flips to the real engine with one env var,
`SCANNER_MODE=http`. Never present the mock as detection work — it is UI plumbing for my half.

---

## 2. What I built, file by file

### Backend (my half) — ~2,900 lines

| Area | Files |
|---|---|
| LLM enrichment | `app/services/llm/provider.py` (OpenAI-compatible + Anthropic adapters), `enricher.py` (JSON-only prompting, Pydantic validation, 1 retry, bounded concurrency, `rule_id + hash(snippet)` cache), `fallback.py` (rule knowledge base with plain-language explanations + attack scenarios), `fixers.py` (deterministic code fixers producing real corrected Terraform/YAML) |
| Orchestration | `app/services/scans.py` (scan → enrich → persist → counters) |
| Persistence | `app/models/scan.py` (`scans`, `findings`, indexes on `created_at`/`severity`), `app/schemas/scan.py` |
| API (mine) | `app/routers/scans.py` (`POST/GET/DELETE /api/scans`, `GET .../report`, `GET .../findings`), `app/routers/stats.py` (`GET /api/stats`) |
| Reports | `app/services/reports/pdf.py` (ReportLab), `markdown.py`, `json_report.py`, `common.py` |
| Cross-cutting (mine) | rate limiting, structured errors/logging, security headers, CORS, DB-outage handling |

### Frontend (my half) — ~2,300 lines

`UploadPage`, `ResultsPage`, `HistoryPage`, `NotFoundPage` + `UploadDropzone`, `SummaryCards`,
`SeverityDonut`, `FindingsTable`, `FindingPanel`, `CodeDiff`, `TrendChart`, `ReportButtons`,
`States` (skeletons/empty/error), typed API client, severity design system.

### Tests (mine)

`test_llm.py` (provider mocking, retry, cache, fallback quality, fixer validity),
`test_api.py` (all my endpoints + reports), plus `test_security.py`, `test_resilience.py`.
**137 tests green.** `test_scanner.py` and `test_http_scanner.py` exercise the *seam* (my side of
the contract) — Person 1's real detection tests are separate and are theirs.

---

## 3. The contract I code against (frozen)

```json
{
  "file_name": "main.tf", "line_start": 28, "line_end": 28,
  "severity": "CRITICAL", "rule_id": "CKV_AWS_20",
  "title": "S3 bucket allows public read/write", "resource": "aws_s3_bucket.assets",
  "code_snippet": "acl = \"public-read\"", "file_type": "terraform"
}
```

`file_type` ∈ `terraform | kubernetes` · `severity` ∈ `CRITICAL|HIGH|MEDIUM|LOW|INFO`.
Anything Person 1 adds must arrive inside these fields; my enrichment, storage, stats, reports and
UI never need to change.

### How to plug Person 1's engine in

```powershell
# .env
SCANNER_MODE=http
SCANNER_API_URL=http://127.0.0.1:9000/scan      # Person 1's service
SCANNER_API_TOKEN=...                            # optional, sent as Bearer
```

Their service receives `multipart/form-data` with repeated `files` parts and returns a JSON array
of the objects above (a `{"findings": [...]}` envelope also works). Everything downstream —
explanations, fixes, DB, stats, reports, UI — works unchanged. I verified this seam against a
stand-in service: `scanner_mode` flipped to `http` and the findings flowed through end to end.

---

## 4. Demo script (what to show, and what to say)

1. **Upload** two files from `sample_files/` → dashboard shows 26 findings.
   *Say:* "the findings come from a mock scanner I wrote to unblock my half; Person 1's Checkov/Trivy
   service drops in with `SCANNER_MODE=http`."
2. **Click a finding** → plain-language explanation, attack scenario, before/after diff, copy fix.
3. **Filters/sort/search**, severity cards, donut.
4. **Download PDF / Markdown / JSON**.
5. **History** → the scan is in PostgreSQL, trend chart updates.
6. Mention `GET /api/stats` and the fallback knowledge base (works with **no** API key).

---

## 5. Known gaps in my half (honest list)

* No authentication/multi-tenancy — local single-user tool; put it behind an authenticating proxy
  before exposing it. Rate limiting is in-process (per worker).
* Upload validation is Person 1's requirement; I keep a hardened version so my half is demoable.
* Live-LLM was verified against a stand-in OpenAI-compatible endpoint, not a paid provider; the
  fallback KB is what the default configuration uses.
* Verified on Linux (Python 3.13 / Node 20 + 24). Windows/PowerShell commands are documented in
  `README.md` but were not executed on a Windows machine, and `docker compose` could not run in my
  sandbox — I emulated the compose database with an equivalent local PostgreSQL on port 5433.
