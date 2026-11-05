<div align="center">

# 🛡️ BASTION: Infrastructure-as-Code Security Reviewer

### *High-Performance, Isolated Static Analysis Engine for Terraform & Kubernetes*

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+"/></a>
  <a href="https://fastapi.tiangolo.com"><img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI"/></a>
  <a href="https://www.checkov.io/"><img src="https://img.shields.io/badge/Scanner-Checkov%203.4-E63946?style=for-the-badge&logo=security&logoColor=white" alt="Checkov"/></a>
  <a href="https://docs.pydantic.dev/"><img src="https://img.shields.io/badge/Validation-Pydantic%20v2-E92063?style=for-the-badge&logo=pydantic&logoColor=white" alt="Pydantic"/></a>
  <a href="https://docs.pytest.org/"><img src="https://img.shields.io/badge/Testing-Pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="Pytest"/></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License"/></a>
</p>

<p align="center">
  <strong>Role: Person 1 — Security Scanner & Backend Engineer</strong><br>
  <em>Secure File Ingestion • HCL/YAML Static Parsing • Sandboxed Checkov Subprocess • Normalized AI Contract</em>
</p>

---

[Key Capabilities](#-key-capabilities) •
[Architecture](#-system-architecture) •
[API Reference](#-api-reference) •
[Normalized Contract](#-normalized-finding-contract) •
[Quickstart](#-quickstart-guide) •
[Testing](#-testing-suite) •
[Security Model](#-zero-trust-security-model)

---

</div>

<br>

## 🌟 Key Capabilities

<table>
  <tr>
    <td width="50%">
      <h3>🔍 Deep Static Security Analysis</h3>
      <ul>
        <li><b>Terraform:</b> Scans <code>.tf</code> and <code>.tfvars</code> files against hundreds of compliance and cloud benchmark policies.</li>
        <li><b>Kubernetes:</b> Scans multi-document <code>.yaml</code> and <code>.yml</code> manifests for pod security standards, RBAC, and container isolation flaws.</li>
        <li><b>No Provider Execution:</b> Pure AST analysis without downloading third-party plugins or executing untrusted code.</li>
      </ul>
    </td>
    <td width="50%">
      <h3>🔒 Defense-in-Depth File Handling</h3>
      <ul>
        <li><b>Path Traversal Prevention:</b> Strips directory climbing sequences (<code>../</code>) and null-byte exploits.</li>
        <li><b>Ephemeral Isolation:</b> Creates dedicated transient directories wiped immediately upon scan termination.</li>
        <li><b>Information Leak Protection:</b> Strips host server filesystem paths before findings reach clients.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <h3>⚡ Hardened Scanner Orchestration</h3>
      <ul>
        <li><b>Non-Blocking Subprocess:</b> Thread-isolated scanner invocation (<code>shell=False</code>) immune to pipe buffer deadlocks.</li>
        <li><b>Air-Gapped Determinism:</b> Enforces offline scanning via <code>BC_SKIP_MAPPING=true</code> to eliminate external network latency.</li>
        <li><b>Configurable Timeouts:</b> Gracefully terminates runaway processes with HTTP 504.</li>
      </ul>
    </td>
    <td width="50%">
      <h3>🤖 Seamless AI-Module Integration</h3>
      <ul>
        <li><b>Standard JSON Contract:</b> Engineered explicitly as the interface between Person 1 (Scanner) and Person 2 (AI Explainer & UI).</li>
        <li><b>Preserved Metadata:</b> Retains raw Checkov findings for downstream LLM context enrichment.</li>
        <li><b>Honest Severities:</b> Uncategorized issues map to <code>UNKNOWN</code> without fabricating risk levels.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    classDef client fill:#2d3748,stroke:#4a5568,stroke-width:2px,color:#fff;
    classDef api fill:#1a365d,stroke:#2b6cb0,stroke-width:2px,color:#fff;
    classDef validator fill:#234e52,stroke:#319795,stroke-width:2px,color:#fff;
    classDef scanner fill:#742a2a,stroke:#e53e3e,stroke-width:2px,color:#fff;
    classDef output fill:#22543d,stroke:#38a169,stroke-width:2px,color:#fff;
    classDef ai fill:#44337a,stroke:#805ad5,stroke-width:2px,color:#fff;

    User["👤 Developer / Person 2 UI"]:::client
    API["⚡ FastAPI Application (/api/scan)"]:::api
    
    subgraph Ingestion_Validation["🛡️ Stage 1: Ingestion & Validation"]
        direction TB
        Sanitize["Sanitize Filename & Block Traversal"]:::validator
        SizeCheck["Enforce 5 MB Size Limit & Empty Check"]:::validator
        ExtDetect["Detect Framework (.tf / .yaml)"]:::validator
        SyntaxVal["Static Syntax Validation<br/>• HCL Structural AST (bc-python-hcl2)<br/>• K8s Multi-Doc YAML (PyYAML)"]:::validator
    end

    subgraph Sandbox_Execution["🔒 Stage 2: Sandboxed Scanning"]
        direction TB
        TempDir["Ephemeral Workspace (tempfile.mkdtemp)"]:::scanner
        CheckovRun["Subprocess Checkov Execution<br/>• shell=False<br/>• Strict Timeout Controls<br/>• BC_SKIP_MAPPING=true (Offline)"]:::scanner
        WipeDir["Guaranteed Wipe (shutil.rmtree)"]:::scanner
    end

    subgraph Normalization_Delivery["📊 Stage 3: Normalization & Output"]
        direction TB
        Norm["Strip Host Paths & Normalize Severity"]:::output
        Cache["Thread-Safe In-Memory Cache"]:::output
        Contract["Normalized JSON Response Contract"]:::output
    end

    AIModule["🧠 Person 2: AI Remediation & Explainer Module"]:::ai

    User -->|"POST /api/scan (File Upload)"| API
    API --> Ingestion_Validation
    SyntaxVal --> Sandbox_Execution
    CheckovRun --> WipeDir
    WipeDir --> Normalization_Delivery
    Contract -->|"Standard JSON Payload"| AIModule
    Contract -->|"HTTP 200 Response"| User
```

---

## 📂 Repository Layout

```
Bastion/
├── 📁 app/
│   ├── 📄 main.py                  # FastAPI initialization, middleware, CORS, exception handlers
│   ├── 📄 config.py                # Pydantic BaseSettings (limits, timeouts, CORS origins)
│   ├── 📁 models/                  # Pydantic request & response schemas
│   │   ├── 📄 request.py           # FrameworkType, SeverityLevel, ScanOptions
│   │   └── 📄 response.py          # Finding, ScanSummary, ScanResponse, HealthResponse, RulesResponse
│   ├── 📁 core/                    # Core infrastructure & platform security
│   │   ├── 📄 exceptions.py        # Domain-specific exception hierarchy
│   │   ├── 📄 security.py          # Path sanitization, ephemeral directory context manager
│   │   └── 📄 storage.py           # Thread-safe in-memory scan history cache (FIFO/LRU)
│   ├── 📁 validators/              # Input inspection & syntax validation
│   │   ├── 📄 file_validator.py    # Size verification, extension matching, dispatcher
│   │   ├── 📄 k8s_validator.py     # Multi-doc Kubernetes YAML safe parsing
│   │   └── 📄 terraform_validator.py # HCL grammar parsing & provider independence
│   ├── 📁 scanner/                 # Scanner integration & output processing
│   │   ├── 📄 engine.py            # Checkov subprocess orchestration & timeout management
│   │   ├── 📄 normalizer.py        # Checkov JSON output to contract transformer
│   │   └── 📄 rules.py             # Capabilities inspector and security rules catalog
│   └── 📁 api/                     # REST API routers
│       └── 📄 routes.py            # /api/scan, /api/health, /api/scan/{id}, /api/rules
├── 📁 tests/
│   ├── 📄 conftest.py              # Pytest fixtures and mocked scanner payloads
│   ├── 📁 fixtures/                # Real-world test configurations
│   │   ├── 📁 terraform/           # valid.tf, vulnerable.tf, invalid_syntax.tf
│   │   └── 📁 kubernetes/          # valid.yaml, vulnerable.yaml, invalid_syntax.yaml
│   ├── 📁 unit/                    # Fast, isolated unit tests
│   └── 📁 integration/             # Real Checkov scanner execution tests
├── 📄 pytest.ini                   # Pytest configuration
├── 📄 requirements.txt             # Pinned production dependencies
└── 📄 README.md                    # Project documentation
```

---

## 📡 API Reference

Interactive OpenAPI documentation is available live at [`http://localhost:8000/docs`](http://localhost:8000/docs).

| Method | Endpoint | Description | Status Codes |
| :---: | :--- | :--- | :---: |
| `POST` | `/api/scan` | Upload and analyze a Terraform or Kubernetes file | `200`, `400`, `500`, `504` |
| `GET` | `/api/health` | Service health status and Checkov readiness probe | `200` |
| `GET` | `/api/scan/{scan_id}` | Retrieve previously computed scan results from cache | `200`, `404` |
| `GET` | `/api/rules` | Inspect scanner capabilities and supported security rules | `200` |

### Parameter Details for `POST /api/scan`

| Parameter | Type | In | Default | Description |
| :--- | :---: | :---: | :---: | :--- |
| `file` | `binary` | `formData` | *(required)* | Target `.tf`, `.tfvars`, `.yaml`, or `.yml` configuration file. |
| `framework` | `string` | `query` | `auto` | Framework override (`terraform`, `kubernetes`, `auto`). |
| `severity_threshold` | `string` | `query` | `null` | Filter findings: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`. |
| `include_passed` | `boolean` | `query` | `false` | Include passed checks in output (default false: returns failures only). |

---

## 📋 Normalized Finding Contract

This standardized schema serves as the **contract between Person 1 and Person 2**:

<details open>
<summary><b>Click to expand sample <code>ScanResponse</code> JSON</b></summary>

```json
{
  "scan_id": "scan_4f7e2b19a0cd",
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
        "evaluated_keys": ["acl"],
        "file_line_range": [1, 4]
      }
    },
    {
      "rule_id": "CKV_AWS_19",
      "severity": "UNKNOWN",
      "file": "vulnerable.tf",
      "line": 1,
      "resource": "aws_s3_bucket.insecure_bucket",
      "title": "Ensure all data stored in the S3 bucket is securely encrypted at rest",
      "description": "Ensure all data stored in the S3 bucket is securely encrypted at rest",
      "check_result": "FAILED",
      "scanner": "checkov",
      "original_finding": {
        "check_id": "CKV_AWS_19",
        "check_result": { "result": "FAILED" }
      }
    }
  ],
  "errors": []
}
```
</details>

---

## 🛡️ Zero-Trust Security Model

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                          SECURITY SAFEGUARD MATRIX                           ║
╠══════════════════════════╦═══════════════════════════════════════════════════╣
║ Threat Vector            ║ Safeguard Implementation                          ║
╠══════════════════════════╬═══════════════════════════════════════════════════╣
║ Directory Traversal      ║ Strict regex basename sanitization. Rejects       ║
║                          ║ `../`, `..\`, null bytes, and absolute paths.     ║
╠══════════════════════════╬═══════════════════════════════════════════════════╣
║ Denial of Service (DoS)  ║ Hard max upload limit (5 MB default).             ║
║                          ║ Process timeout watchdog (60s default).           ║
╠══════════════════════════╬═══════════════════════════════════════════════════╣
║ Arbitrary Code Execution ║ Never executes `terraform apply` or `kubectl`.    ║
║                          ║ Subprocesses executed with `shell=False`.         ║
╠══════════════════════════╬═══════════════════════════════════════════════════╣
║ Provider Hijacking       ║ Syntax-only HCL parsing avoids downloading        ║
║                          ║ unverified third-party Terraform provider plugins.║
╠══════════════════════════╬═══════════════════════════════════════════════════╣
║ Data / Host Leakage      ║ Temporary files written to isolated ephemeral     ║
║                          ║ folders; server directory prefixes stripped.      ║
╚══════════════════════════╩═══════════════════════════════════════════════════╝
```

---

## 🚀 Quickstart Guide

### 1. Clone & Set Up Virtual Environment

```bash
# Clone the repository
git clone https://github.com/CapedCrusader77/Bastion.git
cd Bastion

# Create virtual environment (Python 3.12+)
python -m venv venv

# Activate virtual environment
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# Linux / macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Launch the Application

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Server endpoints will be available at:
- **API Root:** `http://localhost:8000`
- **Swagger Documentation:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/api/health`

---

## 🧪 Testing Suite

Bastion includes unit tests (with mocked scanners for lightning-fast feedback) and integration tests (invoking the actual Checkov scanner engine).

```bash
# Run all unit tests
pytest tests/unit -v

# Run Checkov integration tests
pytest tests/integration -v

# Run the complete test suite
pytest
```

---

## 💻 Demonstration Workflow

### Scan a Vulnerable Terraform S3 Configuration

```bash
curl -X POST "http://localhost:8000/api/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@tests/fixtures/terraform/vulnerable.tf"
```

### Scan a Vulnerable Kubernetes Deployment

```bash
curl -X POST "http://localhost:8000/api/scan" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@tests/fixtures/kubernetes/vulnerable.yaml"
```

### Filter for High-Severity Findings Only

```bash
curl -X POST "http://localhost:8000/api/scan?severity_threshold=HIGH" \
  -H "accept: application/json" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@tests/fixtures/terraform/vulnerable.tf"
```

---

<div align="center">
  <sub>Built with ❤️ by Person 1 for the Infrastructure-as-Code Security Reviewer project.</sub>
</div>
