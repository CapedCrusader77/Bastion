# Bastion: Infrastructure-as-Code Security Reviewer

Static security scanner and remediation platform for Terraform and Kubernetes configurations.

[![Python](https://img.shields.io/badge/Python-3.12%2B-blue)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-teal)](https://fastapi.tiangolo.com/)
[![Checkov](https://img.shields.io/badge/Scanner-Checkov%203.4-red)](https://www.checkov.io/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2-crimson)](https://docs.pydantic.dev/)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](LICENSE)

![Bastion Cyber Reconnaissance Engine](assets/cyber-radar.gif)

Bastion analyzes Infrastructure-as-Code (IaC) files before deployment. It pairs a static analysis engine (Checkov) with an AI-assisted explanation pipeline and web dashboard. The system accepts configuration files, identifies security misconfigurations, generates plain-language risk assessments, produces deterministic code diffs, and exports audit-ready reports.

---

## Platform Demos

### Web Dashboard & AI Remediation

![Bastion Web Dashboard](assets/dashboard.gif)

*Interactive findings inspection, plain-language risk analysis, and automated code diff generation.*

### Scanner Engine & CLI Execution

![Bastion Terminal Workflow](assets/demo.gif)

*Static AST syntax validation, sandboxed Checkov execution, and automated report export.*

---

## Overview

Bastion is divided into two decoupled subsystems integrated through a stable data contract:

1. **Security Scanner & Validation Service (Person 1)**
   - Upload parsing and size verification (rejects empty or oversized uploads).
   - AST-level syntax validation for Terraform HCL (`bc-python-hcl2`) and Kubernetes YAML (`PyYAML`).
   - Isolated Checkov subprocess execution with timeout and path protection safeguards.
   - Finding normalization into a unified schema without fabricated severities.

2. **AI Analysis & Reporting Dashboard (Person 2)**
   - Plain-language risk explanations and concrete attack scenarios.
   - Automated before/after code fixers producing valid unified diffs.
   - Multi-format report generation (PDF, Markdown, JSON).
   - Scan history persistence (PostgreSQL / SQLite).
   - React 18 / Vite / Tailwind web dashboard.

---

## Architecture

```
  Browser (React 18 / Vite)
  http://localhost:5173
           │
           │  multipart/form-data
           ▼
  FastAPI Backend (http://localhost:8000)
  ├── 1. Request Validation (Path sanitization, file size limits, extension matching)
  ├── 2. Syntax Parser (HCL structural AST check, PyYAML safe load)
  ├── 3. Scanner Subprocess (Checkov execution in isolated ephemeral directory)
  ├── 4. LLM Enrichment (Gemini / OpenAI / Anthropic / Offline knowledge base)
  ├── 5. Code Fixer (Deterministic before/after code diff generation)
  └── 6. Storage & Export (SQLite / PostgreSQL persistence, PDF/MD/JSON reports)
```

### Static Syntax Validation vs. Full `terraform validate`

Full `terraform validate` requires `terraform init` to connect to external registries, download provider binaries (AWS, Azure, GCP plugins), and clone remote child modules. Running `terraform init` on untrusted uploads introduces arbitrary code execution risks and fails in offline or air-gapped environments.

Bastion performs static structural parsing of the HCL grammar. Standalone configuration files containing missing providers, uninitialized modules, or undeclared variables are validated and scanned without network requests or binary execution.

---

## Features

- **Multi-Framework Static Analysis:** Scans Terraform (`.tf`, `.tfvars`) and Kubernetes (`.yaml`, `.yml`) against industry security benchmarks (CIS, PCI-DSS, SOC 2).
- **Subprocess Isolation:** Scanner processes run with `shell=False`, strict timeouts, and offline flags (`BC_SKIP_MAPPING=true`, `--skip-download`).
- **Path Traversal Protection:** Input filenames are sanitized to prevent directory traversal (`../`). Host filesystem paths are masked before responses are returned.
- **Zero-Key Offline Fallback:** Includes a rule knowledge base and code fixers that function without third-party LLM API keys.
- **Multi-Format Export:** Generates formatted PDF compliance reports (via ReportLab), raw JSON summaries, and Markdown files.
- **Database Flexibility:** Native support for SQLite (local zero-config development) and PostgreSQL (production).

---

## API Contract

The scanner normalizes findings to the following schema:

```json
{
  "file_name": "insecure_terraform.tf",
  "line_start": 24,
  "line_end": 34,
  "severity": "HIGH",
  "rule_id": "CKV_AWS_20",
  "title": "S3 Bucket has an ACL defined which allows public READ access.",
  "resource": "aws_s3_bucket.assets",
  "code_snippet": "resource \"aws_s3_bucket\" \"assets\" {\n  bucket = \"company-assets-demo-insecure\"\n  acl = \"public-read\"\n}",
  "file_type": "terraform"
}
```

- When the scanner does not provide a severity level, the field defaults to `UNKNOWN` or `MEDIUM` rather than assigning an unverified rating.
- Server directory paths (e.g. `/tmp/...` or `C:\Users\...`) are stripped before findings reach clients.

---

## Quickstart

### Prerequisites

- Python 3.12 or newer
- Node.js 18 or newer (for the web frontend)

### 1. Environment Setup

```bash
git clone https://github.com/CapedCrusader77/Bastion.git
cd Bastion

python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Run the Application

#### Option A: Unified Application (Backend + Frontend)

```bash
# Terminal 1: Start the unified API (scanner + AI analysis + database + reports)
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2: Start the React frontend
cd frontend
npm install
npm run dev
```

- Web Dashboard: http://localhost:5173
- API Documentation: http://localhost:8000/docs
- Health Check: http://localhost:8000/health

#### Option B: Decoupled Microservice Mode

Run the scanner engine and the analysis backend as separate services:

```bash
# Terminal 1: Standalone Scanner Service (Port 9000)
uvicorn app.main:app --host 0.0.0.0 --port 9000 --reload

# Terminal 2: Analysis Backend (Port 8000, calling scanner on Port 9000)
# Configure .env: SCANNER_MODE=http and SCANNER_API_URL=http://localhost:9000/scan
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### Option C: Docker Compose

```bash
docker compose up --build
```

---

## API Reference

### Unified Backend (Port 8000)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scans` | Upload files, run security scan, enrich findings, persist result |
| `GET` | `/api/scans` | List historical scans (paginated) |
| `GET` | `/api/scans/{id}` | Retrieve scan details and enriched findings |
| `DELETE` | `/api/scans/{id}` | Delete a scan record |
| `GET` | `/api/scans/{id}/report?format=pdf\|md\|json` | Export audit report in PDF, Markdown, or JSON |
| `GET` | `/api/stats` | Aggregated vulnerability statistics and severity counts |
| `POST` | `/api/chat` | Contextual finding question-and-answer |
| `GET` | `/health` | Health probe (database connectivity and scanner readiness) |

### Standalone Scanner Engine (Port 9000)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scan` | Upload `.tf`, `.tfvars`, `.yaml`, or `.yml` for static analysis |
| `GET` | `/api/health` | Scanner status and Checkov version |
| `GET` | `/api/scan/{scan_id}` | Retrieve cached scan result |
| `GET` | `/api/rules` | Supported frameworks, severities, and rule capabilities |

---

## Security Safeguards

| Threat Vector | Mitigation |
| :--- | :--- |
| Path Traversal | Filenames are sanitized via regular expressions. Traversal tokens (`../`, `..\`) and null bytes are rejected. |
| Denial of Service | Upload sizes are bounded (default: 5 MB per file, 12 MB per request). Subprocesses enforce a 90-second timeout. |
| Arbitrary Code Execution | Uploaded configurations are analyzed statically. `terraform apply`, `terraform init`, and `kubectl apply` are never executed. |
| Data Leakage | Scans run in isolated transient directories (`tempfile.mkdtemp`) with guaranteed cleanup (`try ... finally`). Server filesystem prefixes are stripped from findings. |
| Air-Gap Compliance | Checkov runs with `BC_SKIP_MAPPING=true` and `--skip-download` to block unauthorized external network connections during scans. |

---

## Testing

```bash
# Run Person 1 scanner unit and integration tests
pytest tests/unit -v
pytest tests/integration -v

# Run Person 2 backend, reporting, and LLM tests
cd backend && pytest tests/test_checkov_scanner.py -v
```

---

## Demonstration Workflow

```bash
# 1. Scan a Terraform file through the unified API
curl -X POST "http://localhost:8000/api/scans" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "files=@sample_files/insecure_terraform.tf"

# 2. Scan a Kubernetes manifest directly via the scanner engine
curl -X POST "http://localhost:9000/api/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@sample_files/insecure_kubernetes.yaml"

# 3. Export a PDF audit report
curl -O -J "http://localhost:8000/api/scans/<scan_id>/report?format=pdf"
```
