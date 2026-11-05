"""Pytest fixtures for unit and integration testing."""

from pathlib import Path
from typing import Any, Dict
import pytest
from fastapi.testclient import TestClient
from app.core.storage import scan_storage
from app.main import app

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def clean_storage():
    """Ensure in-memory scan storage is cleared between tests."""
    scan_storage.clear()
    yield
    scan_storage.clear()


@pytest.fixture
def client() -> TestClient:
    """FastAPI TestClient fixture."""
    return TestClient(app)


@pytest.fixture
def fixtures_dir() -> Path:
    """Path to the fixtures directory."""
    return FIXTURES_DIR


@pytest.fixture
def terraform_valid_path() -> Path:
    return FIXTURES_DIR / "terraform" / "valid.tf"


@pytest.fixture
def terraform_vulnerable_path() -> Path:
    return FIXTURES_DIR / "terraform" / "vulnerable.tf"


@pytest.fixture
def terraform_invalid_syntax_path() -> Path:
    return FIXTURES_DIR / "terraform" / "invalid_syntax.tf"


@pytest.fixture
def kubernetes_valid_path() -> Path:
    return FIXTURES_DIR / "kubernetes" / "valid.yaml"


@pytest.fixture
def kubernetes_vulnerable_path() -> Path:
    return FIXTURES_DIR / "kubernetes" / "vulnerable.yaml"


@pytest.fixture
def kubernetes_invalid_syntax_path() -> Path:
    return FIXTURES_DIR / "kubernetes" / "invalid_syntax.yaml"


@pytest.fixture
def sample_mock_checkov_output() -> Dict[str, Any]:
    """Sample raw Checkov JSON output used for unit tests without running Checkov."""
    return {
        "check_type": "terraform",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_20",
                    "bc_check_id": None,
                    "check_name": "S3 Bucket has an ACL defined which allows public READ access.",
                    "check_result": {"result": "FAILED"},
                    "file_path": "/tmp/test_dir/main.tf",
                    "file_abs_path": "/tmp/test_dir/main.tf",
                    "file_line_range": [15, 20],
                    "resource": "aws_s3_bucket.public_bucket",
                    "severity": "HIGH",
                    "description": "Public read ACL allows unrestricted anonymous download.",
                    "guideline": "https://docs.bridgecrew.io/docs/s3_1-acl-read-permissions-ceo",
                },
                {
                    "check_id": "CKV_AWS_19",
                    "bc_check_id": None,
                    "check_name": "Ensure all data stored in the S3 bucket is securely encrypted at rest",
                    "check_result": {"result": "FAILED"},
                    "file_path": "/tmp/test_dir/main.tf",
                    "file_abs_path": "/tmp/test_dir/main.tf",
                    "file_line_range": [22, 28],
                    "resource": "aws_s3_bucket.public_bucket",
                    "severity": None,  # Test null severity -> UNKNOWN mapping
                    "description": "Server-side encryption is not enabled.",
                    "guideline": None,
                },
            ],
            "passed_checks": [
                {
                    "check_id": "CKV_AWS_21",
                    "bc_check_id": None,
                    "check_name": "Ensure all data stored in the S3 bucket has versioning enabled",
                    "check_result": {"result": "PASSED"},
                    "file_path": "/tmp/test_dir/main.tf",
                    "file_line_range": [30, 35],
                    "resource": "aws_s3_bucket.public_bucket",
                    "severity": "LOW",
                }
            ],
        },
        "summary": {
            "passed": 1,
            "failed": 2,
            "skipped": 0,
            "parsing_errors": 0,
            "resource_count": 1,
            "checkov_version": "3.4.3",
        },
    }

