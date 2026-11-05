"""Unit tests for file validation, syntax checking, size limits, and sanitization."""

import pytest
from app.config import Settings
from app.core.exceptions import FileValidationError, UnsupportedFrameworkError
from app.core.security import sanitize_filename, sanitize_reported_path
from app.models.request import FrameworkType
from app.validators.file_validator import determine_framework, validate_file_content
from app.validators.k8s_validator import validate_kubernetes_yaml
from app.validators.terraform_validator import validate_terraform_syntax


def test_sanitize_filename_normal():
    """Verify standard filename passes through unchanged."""
    assert sanitize_filename("main.tf") == "main.tf"
    assert sanitize_filename("deployment.yaml") == "deployment.yaml"


def test_sanitize_filename_path_traversal():
    """Verify directory traversal patterns are stripped safely."""
    assert sanitize_filename("../../etc/passwd.tf") == "passwd.tf"
    assert sanitize_filename("..\\..\\windows\\system32\\calc.tf") == "calc.tf"
    assert sanitize_filename("folder/nested/resource.yaml") == "resource.yaml"


def test_sanitize_filename_rejects_empty():
    """Verify empty or dot-only filenames are rejected."""
    with pytest.raises(FileValidationError):
        sanitize_filename("")
    with pytest.raises(FileValidationError):
        sanitize_filename("   ")
    with pytest.raises(FileValidationError):
        sanitize_filename("....")


def test_sanitize_reported_path():
    """Verify internal server paths are stripped down to the relative filename."""
    assert sanitize_reported_path("/tmp/iac_run_12345/main.tf", "main.tf") == "main.tf"
    assert (
        sanitize_reported_path(
            "C:\\Users\\admin\\AppData\\Local\\Temp\\iac_run_123\\cluster.yaml",
            "cluster.yaml",
        )
        == "cluster.yaml"
    )
    assert sanitize_reported_path("", "fallback.tf") == "fallback.tf"


def test_determine_framework():
    """Verify framework detection from file extensions."""
    assert determine_framework("main.tf") == "terraform"
    assert determine_framework("variables.tfvars") == "terraform"
    assert determine_framework("deployment.yaml") == "kubernetes"
    assert determine_framework("service.yml") == "kubernetes"

    with pytest.raises(FileValidationError) as exc:
        determine_framework("script.sh")
    assert "Unsupported file extension" in str(exc.value)

    with pytest.raises(UnsupportedFrameworkError):
        determine_framework("main.tf", requested_framework=FrameworkType.KUBERNETES)


def test_validate_kubernetes_yaml_valid(kubernetes_valid_path):
    """Verify valid Kubernetes manifest passes validation."""
    content = kubernetes_valid_path.read_text(encoding="utf-8")
    docs = validate_kubernetes_yaml(content, filename="valid.yaml")
    assert len(docs) == 1
    assert docs[0]["kind"] == "Deployment"


def test_validate_kubernetes_yaml_invalid(kubernetes_invalid_syntax_path):
    """Verify malformed YAML syntax raises FileValidationError."""
    content = kubernetes_invalid_syntax_path.read_text(encoding="utf-8")
    with pytest.raises(FileValidationError) as exc:
        validate_kubernetes_yaml(content, filename="invalid_syntax.yaml")
    assert "Invalid YAML syntax" in str(exc.value)


def test_validate_terraform_syntax_valid(terraform_valid_path):
    """Verify valid Terraform HCL passes validation without provider init."""
    content = terraform_valid_path.read_text(encoding="utf-8")
    ast = validate_terraform_syntax(content, filename="valid.tf")
    assert "resource" in ast


def test_validate_terraform_syntax_invalid(terraform_invalid_syntax_path):
    """Verify malformed HCL raises FileValidationError."""
    content = terraform_invalid_syntax_path.read_text(encoding="utf-8")
    with pytest.raises(FileValidationError):
        validate_terraform_syntax(content, filename="invalid_syntax.tf")


def test_validate_file_content_empty_file():
    """Verify 0-byte file is rejected."""
    with pytest.raises(FileValidationError) as exc:
        validate_file_content(b"", "empty.tf")
    assert "empty (0 bytes)" in str(exc.value)


def test_validate_file_content_oversized_file():
    """Verify files exceeding max size limit are rejected."""
    custom_settings = Settings(max_upload_size_bytes=100)  # 100 bytes limit
    large_payload = b"resource \"aws_s3_bucket\" \"b\" {}" * 10
    with pytest.raises(FileValidationError) as exc:
        validate_file_content(large_payload, "large.tf", settings=custom_settings)
    assert "exceeds maximum allowed size" in str(exc.value)


def test_validate_terraform_handles_missing_providers():
    """Verify configuration referencing uninitialized custom providers parses without error."""
    tf_snippet = """
    terraform {
      required_providers {
        customcloud = {
          source  = "custom/corp/cloud"
          version = ">= 2.0"
        }
      }
    }
    resource "customcloud_virtual_machine" "vm" {
      name = "app-server"
      size = "large"
    }
    """
    ast = validate_terraform_syntax(tf_snippet, filename="custom.tf")
    assert "resource" in ast

