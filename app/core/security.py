"""Security utilities for safe file handling, path sanitization, and cleanup."""

import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional, Union
from app.core.exceptions import FileValidationError


def sanitize_filename(filename: str) -> str:
    """Sanitize the uploaded file's name to prevent path traversal and shell exploits.

    - Removes leading directory paths (e.g. `../../`, `C:\\Windows\\`).
    - Strips null bytes and control characters.
    - Permits only safe characters: alphanumeric, dots, dashes, underscores.
    - Rejects path traversal attempts explicitly.
    """
    if not filename or not filename.strip():
        raise FileValidationError("Uploaded filename is empty or missing.")

    # Check for obvious path traversal attempts before stripping
    if ".." in filename or "/" in filename or "\\" in filename:
        # Strip path traversal elements, keeping only the final component
        cleaned = os.path.basename(filename.replace("\\", "/"))
    else:
        cleaned = filename.strip()

    # Disallow null bytes
    if "\x00" in cleaned:
        raise FileValidationError("Filename contains forbidden null byte characters.")

    # Remove any characters not alphanumeric, dots, underscores, or hyphens
    sanitized = re.sub(r"[^a-zA-Z0-9._-]", "_", cleaned)

    # Ensure it's not empty or just dots
    if not sanitized or sanitized.strip(".") == "":
        raise FileValidationError(f"Invalid filename '{filename}' after sanitization.")

    return sanitized


def sanitize_reported_path(raw_path: str, fallback_filename: str) -> str:
    """Ensure that absolute server filesystem paths are never leaked in API responses.

    Replaces any internal temporary directory path (e.g. /tmp/tmp_abc123/main.tf
    or C:\\Users\\...\\AppData\\Local\\Temp\\...\\main.tf) with the clean relative filename.
    """
    if not raw_path:
        return fallback_filename

    # Extract base filename from whatever path is reported
    base = os.path.basename(raw_path.replace("\\", "/"))
    return base if base else fallback_filename


@contextmanager
def secure_temporary_directory(
    prefix: str = "iac_scan_",
    base_dir: Optional[Union[str, Path]] = None,
) -> Generator[Path, None, None]:
    """Context manager creating an isolated temporary directory with guaranteed cleanup.

    Uses tempfile.mkdtemp to create a unique directory with restricted permissions.
    Always removes the directory and all contained files upon exit, even on exceptions.
    """
    if base_dir is not None:
        Path(base_dir).mkdir(parents=True, exist_ok=True)
    temp_dir_path = tempfile.mkdtemp(
        prefix=prefix,
        dir=str(base_dir) if base_dir is not None else None,
    )
    temp_path = Path(temp_dir_path).resolve()
    try:
        yield temp_path
    finally:
        # Guaranteed cleanup of all files and folders created during scanning
        if temp_path.exists():
            shutil.rmtree(temp_path, ignore_errors=True)

