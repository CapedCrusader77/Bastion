"""Orchestrates file validation, size limits, extension matching, and syntax checking."""

import os
from typing import Tuple
from app.config import Settings, get_settings
from app.core.exceptions import FileValidationError, UnsupportedFrameworkError
from app.core.security import sanitize_filename
from app.models.request import FrameworkType
from app.validators.k8s_validator import validate_kubernetes_yaml
from app.validators.terraform_validator import validate_terraform_syntax


def determine_framework(filename: str, requested_framework: FrameworkType = FrameworkType.AUTO) -> str:
    """Identify the target IaC framework from the file extension or validate requested framework."""
    _, ext = os.path.splitext(filename.lower())
    settings = get_settings()

    if ext in settings.terraform_extensions:
        detected = "terraform"
    elif ext in settings.kubernetes_extensions:
        detected = "kubernetes"
    else:
        allowed = ", ".join(sorted(settings.all_supported_extensions))
        raise FileValidationError(
            f"Unsupported file extension '{ext}' for file '{filename}'. Supported extensions: {allowed}"
        )

    if requested_framework != FrameworkType.AUTO and requested_framework.value != detected:
        raise UnsupportedFrameworkError(
            f"Framework mismatch: file '{filename}' has extension '{ext}' (detected: {detected}), "
            f"but scan was requested for framework '{requested_framework.value}'."
        )

    return detected


def validate_file_content(
    content_bytes: bytes,
    raw_filename: str,
    requested_framework: FrameworkType = FrameworkType.AUTO,
    settings: Settings = None,
) -> Tuple[str, str, str]:
    """Perform comprehensive file validation.

    1. Checks filename and prevents path traversal.
    2. Rejects empty files (0 bytes).
    3. Rejects oversized files (> max_upload_size_bytes).
    4. Decodes UTF-8 text safely.
    5. Determines framework and validates syntax (HCL or YAML).

    Returns:
        Tuple of (sanitized_filename, framework, decoded_text)

    Raises:
        FileValidationError: On size, extension, character encoding, or syntax errors.
    """
    if settings is None:
        settings = get_settings()

    # 1. Sanitize filename (prevents directory traversal e.g. ../../)
    clean_name = sanitize_filename(raw_filename)

    # 2. Check for empty file
    file_size = len(content_bytes)
    if file_size == 0:
        raise FileValidationError(f"Uploaded file '{clean_name}' is empty (0 bytes).")

    # 3. Check for oversized file
    if file_size > settings.max_upload_size_bytes:
        max_mb = settings.max_upload_size_bytes / (1024 * 1024)
        actual_mb = file_size / (1024 * 1024)
        raise FileValidationError(
            f"Uploaded file '{clean_name}' exceeds maximum allowed size: "
            f"{actual_mb:.2f} MB > {max_mb:.2f} MB."
        )

    # 4. Decode content safely
    try:
        decoded_text = content_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileValidationError(
            f"File '{clean_name}' could not be decoded as UTF-8 text: {str(exc)}"
        )

    # 5. Determine framework
    framework = determine_framework(clean_name, requested_framework)

    # 6. Syntax validation without executing code
    if framework == "terraform":
        validate_terraform_syntax(decoded_text, filename=clean_name)
    elif framework == "kubernetes":
        validate_kubernetes_yaml(decoded_text, filename=clean_name)

    return clean_name, framework, decoded_text

