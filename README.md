# Bastion: Infrastructure-as-Code Security Reviewer

Static security scanner, automated risk assessment, and deterministic remediation engine for Terraform and Kubernetes configurations.

[![Python](https://img.shields.io/badge/Python-3.12%2B-blue)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-teal)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18-blueviolet)](https://react.dev/)
[![Checkov](https://img.shields.io/badge/Scanner-Checkov%203.4-red)](https://www.checkov.io/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2-crimson)](https://docs.pydantic.dev/)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](LICENSE)

Bastion analyzes Infrastructure-as-Code (IaC) configurations before deployment. It combines an air-gapped static analysis engine with automated risk explanation and code remediation. The platform accepts Terraform (`.tf`) and Kubernetes (`.yaml`, `.yml`) source files, identifies security misconfigurations against CIS and NIST standards, generates plain-language attack vectors, synthesizes deterministic before/after code diffs, and exports audit-ready reports.

---

## Scanner Workflow Demo

![Bastion Terminal Workflow](assets/demo.gif)

*Static AST syntax validation, sandboxed Checkov execution, and automated report export.*

---

## Core Architecture

Bastion is structured into two decoupled, modular subsystems communicating across a standardized contract:

```
+-------------------------------------------------------------------------------+
|                             CLIENT INTERFACES                                 |
|   React 18 Web Dashboard (Vite / Tailwind)   |   CLI & CI/CD Pipelines       |
+-------------------------------------------------------------------------------+
                                       |
                                       | multipart/form-data
                                       v
+-------------------------------------------------------------------------------+
|                            API GATEWAY & ENGINE                               |
|   - Path traversal prevention & upload boundary verification                  |
|   - Content-Type verification & rate-limiting middleware                      |
+-------------------------------------------------------------------------------+
           |                                                   |
           v                                                   v
+-----------------------------+             +-----------------------------------+
|    STATIC ANALYSIS ENGINE   |             |   INTELLIGENCE & REMEDIATION      |
|  - HCL2 syntax AST parser   |             |  - Vulnerability risk explanation |
|  - YAML grammar validator   |             |  - Attack vector contextualization|
|  - Sandboxed Checkov runner |  Findings   |  - Deterministic unified diffs    |
|  - Ephemeral tmp execution  | ----------->|  - Zero-key heuristic fallback    |
|  - Offline / air-gap flags  |             |  - Gemini / OpenAI integration    |
+-----------------------------+             +-----------------------------------+
                                                               |
                                                               v
+-------------------------------------------------------------------------------+
|                         PERSISTENCE & AUDIT EXPORTS                           |
|   - SQLite (zero-config local dev) / PostgreSQL (production storage)          |
|   - Multi-format report synthesis: Executive PDF, Raw JSON, Markdown          |
+-------------------------------------------------------------------------------+
```

### Subsystem Responsibilities

1. **Static Analysis & AST Validation Engine**
   - Boundary verification: rejects empty, oversized, or unparseable payloads.
   - AST-level syntax parsing for Terraform HCL (`bc-python-hcl2`) and Kubernetes YAML (`PyYAML`).
   - Isolated subprocess execution with strict execution timeouts, path shielding, and offline enforcement (`BC_SKIP_MAPPING=true`, `--skip-download`).
   - Finding normalization into a unified schema without fabricated severities.

2. **Remediation & Intelligence Platform**
   - Contextual vulnerability assessments explaining technical risk and realistic attack scenarios.
   - Deterministic before/after remediation fixers producing standard unified diffs.
   - Multi-format compliance reporting (printable PDF via ReportLab, raw JSON summaries, Markdown).
   - Historical scan persistence (PostgreSQL / SQLite).
   - Modern React 18 / Vite / Tailwind web dashboard with interactive finding filtering and live telemetry.

---

## AST Syntax Validation vs. `terraform validate`

Standard `terraform validate` requires running `terraform init` to connect to external registries, download provider binaries (such as AWS, Azure, or GCP plugins), and clone remote child modules. Running `terraform init` on untrusted uploads introduces arbitrary code execution risks and fails in offline or air-gapped security perimeters.

Bastion performs static structural parsing of the HCL grammar without external calls:
- Missing providers, uninitialized modules, and undeclared variables are safely tolerated.
- Standalone snippets and partial infrastructure manifests are validated and evaluated immediately.
- Zero network requests or third-party binaries are executed during parsing.

---

## Feature Matrix

| Capability | Specification |
| :--- | :--- |
| **Supported Frameworks** | Terraform (`.tf`; `.tfvars` in the standalone scanner only), Kubernetes Manifests (`.yaml`, `.yml`) |
| **Compliance Benchmarks** | CIS Amazon Web Services, CIS Kubernetes, PCI-DSS v4.0, SOC 2, NIST SP 800-53 |
| **Scanner Engine** | Checkov 3.4 static analysis with native AST parser pre-validation |
| **Execution Isolation** | Ephemeral directories (`tempfile.mkdtemp`), `shell=False`, guaranteed cleanup |
| **Path Traversal Defense** | Strict filename sanitization, traversal token rejection (`../`, `..\`), null-byte stripping |
| **Remediation Diffs** | Deterministic unified code patches with line-accurate before/after comparisons |
| **Report Generation** | Formatted compliance PDF (ReportLab), machine-readable JSON, Markdown |
| **LLM Enrichment** | Google Gemini, OpenAI, Anthropic, or 100% offline rule-based heuristic engine |
| **Persistence** | PostgreSQL (production), SQLite (zero-config local development and serverless) |
| **Deployment Modes** | Unified single-process, decoupled microservices, Docker Compose, Vercel |

---

## Normalized Finding Schema

All scan findings adhere to a uniform, immutable data schema:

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

- When the scanner engine does not supply a native severity, the field defaults to `UNKNOWN` or `MEDIUM` rather than fabricating an arbitrary rating.
- Server filesystem prefixes (such as `/tmp/...` or `C:\Users\...`) are stripped before findings reach clients.

---

## Quickstart

### Prerequisites

- Python 3.12 or newer
- Node.js 18 or newer (for the web dashboard)

### 1. Installation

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

### 2. Launching Services

#### Mode A: Unified Application (Backend + Frontend)

```bash
# Terminal 1: Start the API backend
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2: Start the React frontend
cd frontend
npm install
npm run dev
```

- Web Dashboard: http://localhost:5173
- Interactive API Docs: http://localhost:8000/docs
- Health Check: http://localhost:8000/health

#### Mode B: Decoupled Microservice Architecture

Run the static scanner engine and the API backend as independent services:

```bash
# Terminal 1: Standalone Scanner Engine (Port 9000)
uvicorn app.main:app --host 0.0.0.0 --port 9000 --reload

# Terminal 2: API & Remediation Backend (Port 8000)
# Set in environment: SCANNER_MODE=http and SCANNER_API_URL=http://localhost:9000/scan
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### Mode C: Docker Compose

```bash
docker compose up --build
```

---

## API Specification

### Unified Management & Remediation API (Port 8000)

| Method | Route | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scans` | Ingest files, execute security scan, generate AI remediation, persist results |
| `GET` | `/api/scans` | Paginated listing of historical scans |
| `GET` | `/api/scans/{id}` | Detailed scan record with enriched findings and attack scenarios |
| `DELETE` | `/api/scans/{id}` | Permanently delete a scan record |
| `GET` | `/api/scans/{id}/report?format=pdf\|md\|json` | Export audit report in PDF, Markdown, or JSON |
| `GET` | `/api/stats` | Aggregated vulnerability distribution and severity trends |
| `POST` | `/api/chat` | Interactive infrastructure finding consultation |
| `GET` | `/health` | Connectivity probe (database state, scanner readiness, version) |

### Standalone Scanner Engine (Port 9000)

| Method | Route | Description |
| :--- | :--- | :--- |
| `POST` | `/scan` | Upload `.tf`, `.tfvars`, `.yaml`, or `.yml` for static Checkov analysis |
| `GET` | `/health` | Scanner status and Checkov engine version |
| `GET` | `/api/rules` | Supported rules, frameworks, and severity definitions |

---

## Security Model

| Attack Surface | Safeguard |
| :--- | :--- |
| **Path Traversal** | Filenames are sanitized via regular expressions. Traversal sequences (`../`, `..\`) and null bytes are rejected at the boundary. |
| **Resource Exhaustion** | Upload sizes are bounded (2 MB per file and 12 MB per request; the standalone scanner allows 5 MB per file). Subprocesses enforce a 90-second termination limit. |
| **Code Injection** | Uploaded code is evaluated purely via static AST parsing. `terraform apply`, `terraform init`, and `kubectl apply` are strictly prohibited. |
| **Data Isolation** | File execution takes place in transient directories (`tempfile.mkdtemp`) with guaranteed cleanup. Host path prefixes are stripped from outputs. |
| **Air-Gap Enforcement** | The scanner operates with `BC_SKIP_MAPPING=true` and `--skip-download` to block unauthorized external network connections during scans. |

---

## Test Suite

```bash
# Run scanner engine AST validation tests
pytest tests/unit -v
pytest tests/integration -v

# Run API, remediation engine, and reporting tests
pytest backend/tests/ -v
```

---

## Demonstration Workflow

```bash
# 1. Submit a Terraform configuration for automated review
curl -X POST "http://localhost:8000/api/scans" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "files=@sample_files/insecure_terraform.tf"

# 2. Query findings directly from the standalone scanner engine
curl -X POST "http://localhost:9000/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "files=@sample_files/insecure_kubernetes.yaml"

# 3. Download the generated executive PDF compliance report
curl -O -J "http://localhost:8000/api/scans/1/report?format=pdf"
```
