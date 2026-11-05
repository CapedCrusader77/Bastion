# Infrastructure-as-Code (IaC) Security Reviewer — Backend & Scanner Engine

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Checkov](https://img.shields.io/badge/Scanner-Checkov-red.svg)](https://www.checkov.io/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-e92063.svg)](https://docs.pydantic.dev/)

**Role: Person 1 — Security Scanner and Backend Developer**

---

## 1. Overview & Architecture

The **Infrastructure-as-Code (IaC) Security Reviewer** is a backend system designed to analyze Terraform and Kubernetes configuration files for security vulnerabilities and misconfigurations.

### Responsibilities:
- **Person 1 (This Repository)**: Handles untrusted file validation, static syntax validation, isolated Checkov security scanner execution, finding normalization into a standard JSON contract, and the REST API.
- **Person 2 (AI Module & Frontend)**: Consumes the normalized JSON output from this backend to generate AI-assisted risk explanations, remediation steps, and an interactive UI.

### Architectural Diagram

```
+-----------------------------------------------------------------------------------+
|                            Developer / Person 2 UI                               |
+-----------------------------------------------------------------------------------+
                                         |
                       POST /api/scan    |  multipart/form-data (.tf, .yaml)
                                         v
+-----------------------------------------------------------------------------------+
|                              FastAPI Backend                                      |
|                                                                                   |
|  1. Request & Security Validation                                                 |
|     ├── Path sanitization (prevents directory traversal e.g. ../../)              |
|     ├── Size limit check (rejects empty / oversized uploads)                      |
|     ├── Extension verification (.tf, .tfvars, .yaml, .yml)                        |
|     └── Static Syntax Validation                                                  |
|         ├── HCL syntax validation (without provider/module init)                  |
|         └── Kubernetes multi-doc YAML structure parsing                           |
|                                                                                   |
|  2. Isolated Execution Sandbox                                                    |
|     ├── Transient temporary directory creation (tempfile)                         |
|     ├── Checkov subprocess execution (`shell=False`, strict timeouts)             |
|     └── Guaranteed cleanup (`try ... finally` directory removal)                  |
|                                                                                   |
|  3. Finding Normalization & Storage                                               |
|     ├── Server path stripping (no internal paths leaked to client)                |
|     ├── Severity normalization (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN)             |
|     ├── Summary metrics calculation                                               |
|     └── Thread-safe in-memory scan history storage (FIFO/LRU)                     |
+-----------------------------------------------------------------------------------+
                                         |
                                         v Standard JSON Contract
+-----------------------------------------------------------------------------------+
|                        Person 2: AI Explainer & Remediation                       |
+-----------------------------------------------------------------------------------+
```

---

## 2. Directory Structure

```
.
├── .gitignore
├── requirements.txt
├── pytest.ini
├── README.md
├── app/
│   ├── __init__.py
│   ├── main.py                     # FastAPI app, middleware, CORS, global exception handlers
│   ├── config.py                   # Pydantic BaseSettings (upload limits, timeouts, CORS)
│   ├── models/
│   │   ├── __init__.py
│   │   ├── request.py              # FrameworkType, SeverityLevel, ScanOptions
│   │   └── response.py             # Standard JSON API Contract (Finding, ScanResponse, etc.)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── exceptions.py           # Custom application exceptions
│   │   ├── security.py             # Filename sanitization, path stripping, tempfile manager
│   │   └── storage.py              # Thread-safe in-memory scan history cache
│   ├── validators/
│   │   ├── __init__.py
│   │   ├── file_validator.py       # File size, extension, framework dispatch
│   │   ├── k8s_validator.py        # PyYAML safe_load_all syntax and manifest structure
│   │   └── terraform_validator.py  # HCL structural parsing & provider independence
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── engine.py               # Checkov subprocess runner with timeouts & offline flags
│   │   ├── normalizer.py           # Normalizes Checkov JSON into Person 1 <-> Person 2 contract
│   │   └── rules.py                # Scanner capabilities, supported frameworks, rules catalog
│   └── api/
│       ├── __init__.py
│       └── routes.py               # /api/scan, /api/health, /api/scan/{id}, /api/rules
└── tests/
    ├── __init__.py
    ├── conftest.py                 # Pytest fixtures and mock scanner responses
    ├── fixtures/
    │   ├── terraform/
    │   │   ├── valid.tf            # Hardened S3 bucket (encryption, versioning, PAB)
    │   │   ├── vulnerable.tf       # Insecure S3 bucket (public-read ACL, unencrypted)
    │   │   └── invalid_syntax.tf   # Syntactically broken HCL
    │   └── kubernetes/
    │       ├── valid.yaml          # Hardened Deployment (non-root, readOnlyRootFS)
    │       ├── vulnerable.yaml     # Insecure Deployment (privileged, hostNetwork)
    │       └── invalid_syntax.yaml # Malformed YAML syntax
    ├── unit/
    │   ├── test_validators.py      # Unit tests for validators, size limits, sanitization
    │   ├── test_normalizer.py      # Unit tests for Checkov output normalization
    │   └── test_api_unit.py        # Unit tests for API endpoints with mocked scanner
    └── integration/
        └── test_scanner_integration.py # Real Checkov integration tests on sample files
```

---

## 3. Supported Infrastructure Files

| Framework | Extensions | Validation Strategy |
| :--- | :--- | :--- |
| **Terraform** | `.tf`, `.tfvars` | Structural HCL syntax validation (AST parsing via `bc-python-hcl2`). Tolerates missing providers, remote modules, and uninitialized variables without executing code. |
| **Kubernetes** | `.yaml`, `.yml` | Multi-document YAML safe parsing via `PyYAML`. Enforces mapping dictionary structure. |

### Syntax Validation vs. Full `terraform validate`
- **Full `terraform validate`** requires `terraform init` to connect to HashiCorp / external registries and download provider binaries (AWS, Azure, GCP plugins) and clone remote child modules.
- Running `terraform init` on untrusted uploads introduces **arbitrary code execution risks** from untrusted providers, fails when offline, and adds massive latency.
- This backend performs **static structural parsing** of the HCL grammar. Missing providers and uninitialized modules are handled gracefully without failing the upload or making network calls.

---

## 4. Security Safeguards

1. **Untrusted Input Handling**: Uploaded filenames are strictly sanitized (`sanitize_filename`) to prevent directory traversal attacks (`../../`).
2. **Path Privacy**: Server filesystem paths (`/tmp/...` or `C:\Users\...`) are masked before findings are returned to the client.
3. **No Execution Guarantee**: Neither `terraform apply`/`plan` nor `kubectl apply` are ever executed. Files undergo static analysis only.
4. **Isolated Temporary Files**: Uploads are written to isolated temporary directories (`tempfile.mkdtemp`) and guaranteed to be deleted immediately upon scan completion via `try ... finally`.
5. **Subprocess Hardening**: Checkov is invoked with `shell=False`, explicit argument lists, offline environment flags (`BC_SKIP_MAPPING=true`), and an enforced execution timeout (default: 60s).
6. **Payload Size Limits**: Uploads exceeding `max_upload_size_bytes` (default: 5 MB) are rejected immediately with HTTP 400.

---

## 5. API Response Contract (Person 1 <-> Person 2)

All scan results conform to the agreed interface:

```json
{
  "scan_id": "scan_a1b2c3d4e5f6",
  "filename": "vulnerable.tf",
  "framework": "terraform",
  "status": "completed",
  "summary": {
    "total_findings": 2,
    "critical": 0,
    "high": 1,
    "medium": 0,
    "low": 0,
    "unknown": 1
  },
  "findings": [
    {
      "rule_id": "CKV_AWS_20",
      "severity": "HIGH",
      "file": "vulnerable.tf",
      "line": 1,
      "resource": "aws_s3_bucket.insecure_bucket",
      "title": "S3 Bucket has an ACL defined which allows public READ access.",
      "description": "S3 Bucket has an ACL defined which allows public READ access.",
      "check_result": "FAILED",
      "scanner": "checkov",
      "original_finding": {
        "check_id": "CKV_AWS_20",
        "check_result": { "result": "FAILED" },
        "evaluated_keys": ["acl"]
      }
    }
  ],
  "errors": []
}
```

> **Note**: When the underlying scanner does not provide a categorized severity, the field defaults to `"UNKNOWN"` without fabricating values.

---

## 6. Installation & Setup

### Prerequisites
- Python 3.12+
- Git

### 1. Clone the repository
```bash
git clone https://github.com/CapedCrusader77/Bastion.git
cd Bastion
```

### 2. Create and activate a virtual environment
**On Linux/macOS:**
```bash
python3.12 -m venv venv
source venv/bin/activate
```

**On Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

---

## 7. Running the Backend Server

Start the FastAPI application with Uvicorn:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Once running, access:
- **Interactive OpenAPI Documentation (Swagger UI)**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **ReDoc Documentation**: [http://localhost:8000/redoc](http://localhost:8000/redoc)
- **Health Check**: [http://localhost:8000/api/health](http://localhost:8000/api/health)

---

## 8. API Endpoints

### 1. `POST /api/scan`
Upload a Terraform or Kubernetes configuration file for security analysis.

- **Parameters**:
  - `file`: File upload (`.tf`, `.tfvars`, `.yaml`, `.yml`)
  - `framework` *(optional query)*: `auto` (default), `terraform`, or `kubernetes`
  - `severity_threshold` *(optional query)*: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`
  - `include_passed` *(optional query)*: `true` or `false` (default: false)
- **Response**: `200 OK` with `ScanResponse` JSON.

### 2. `GET /api/health`
Check application and Checkov scanner health.
- **Response**: `200 OK` with `HealthResponse`.

### 3. `GET /api/scan/{scan_id}`
Retrieve a past scan result by its ID from in-memory history.
- **Response**: `200 OK` with `ScanResponse`, or `404 Not Found`.

### 4. `GET /api/rules`
Get scanner capabilities and security rule catalog.
- **Parameters**: `framework` *(optional query)*: Filter by `terraform` or `kubernetes`.
- **Response**: `200 OK` with `RulesResponse`.

---

## 9. Testing

The repository contains both unit tests (fast, isolated, mocked scanner) and integration tests (executing real Checkov against sample infrastructure files).

### Run the entire test suite:
```bash
pytest
```

### Run unit tests only:
```bash
pytest tests/unit
```

### Run Checkov integration tests only:
```bash
pytest tests/integration
```

---

## 10. Demonstration Workflow

### Scan a Vulnerable Terraform File
```bash
curl -X POST "http://localhost:8000/api/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@tests/fixtures/terraform/vulnerable.tf"
```

### Scan a Vulnerable Kubernetes Manifest
```bash
curl -X POST "http://localhost:8000/api/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@tests/fixtures/kubernetes/vulnerable.yaml"
```

### Retrieve Past Scan by ID
```bash
curl -X GET "http://localhost:8000/api/scan/<scan_id>"
```

### Check Backend Health
```bash
curl -X GET "http://localhost:8000/api/health"
```
