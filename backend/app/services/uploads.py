"""Upload validation.

Everything a user can control is treated as hostile: file names, extensions,
sizes, count and encoding. Validation happens before any content reaches the
scanner or the LLM.
"""

from __future__ import annotations

import re
from pathlib import Path

from app.core.config import settings
from app.core.errors import UploadTooLargeError, ValidationAppError
from app.services.scanner.base import UploadedFile

# Control characters (except tab/newline/carriage return) never belong in a file name.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitise_filename(raw_name: str | None) -> str:
    """Return a safe, browser-supplied file name or raise ``ValidationAppError``."""
    if not raw_name or not raw_name.strip():
        raise ValidationAppError("A file was uploaded without a name.")

    # Browsers may send a full Windows path; keep the last component only.
    name = raw_name.replace("\\", "/").split("/")[-1].strip()
    name = _CONTROL_CHARS_RE.sub("", name)
    name = name.strip(". ")  # no leading/trailing dots (hidden files, "..")

    if not name or name in {".", ".."}:
        raise ValidationAppError("Invalid file name.")
    if len(name) > 120:
        raise ValidationAppError(f"File name is too long (max 120 characters): {name[:40]}...")
    if ".." in name:
        raise ValidationAppError("Invalid file name: path traversal is not allowed.")
    return name


def _validate_extension(name: str) -> str:
    suffix = Path(name).suffix.lower()
    if suffix not in settings.allowed_extensions:
        allowed = ", ".join(sorted(settings.allowed_extensions))
        raise ValidationAppError(
            f"Unsupported file type {suffix or '(none)'} for {name!r}. Allowed types: {allowed}"
        )
    return suffix


def validate_and_decode(
    raw_name: str | None,
    content: bytes,
    *,
    declared_total: int | None = None,
) -> UploadedFile:
    """Validate one uploaded file and decode it to text."""
    name = sanitise_filename(raw_name)
    _validate_extension(name)

    if declared_total is not None and declared_total > settings.MAX_REQUEST_BYTES:
        raise UploadTooLargeError(
            f"Upload exceeds the maximum request size of {settings.MAX_REQUEST_BYTES} bytes."
        )

    if len(content) == 0:
        raise ValidationAppError(f"File {name!r} is empty.")
    if len(content) > settings.MAX_FILE_SIZE_BYTES:
        raise UploadTooLargeError(
            f"File {name!r} is larger than the {settings.MAX_FILE_SIZE_BYTES // 1024} KB limit."
        )

    # Reject binary content early: infra files are text.
    if b"\x00" in content:
        raise ValidationAppError(f"File {name!r} does not look like a text file.")

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationAppError(f"File {name!r} must be UTF-8 encoded text.") from exc

    text = text.lstrip("\ufeff")
    if not text.strip():
        raise ValidationAppError(f"File {name!r} contains only whitespace.")

    uploaded = UploadedFile(name=name, content=text, size_bytes=len(content))
    uploaded.file_type  # noqa: B018 - raises for an unsupported extension
    return uploaded


def validate_upload_batch(
    files: list[tuple[str | None, bytes]],
    total_bytes: int | None = None,
) -> list[UploadedFile]:
    """Validate a whole upload batch (count, total size, per-file rules, duplicates)."""
    if not files:
        raise ValidationAppError("No files were uploaded. Attach at least one .tf, .yaml or .yml file.")

    if len(files) > settings.MAX_FILES_PER_SCAN:
        raise ValidationAppError(
            f"Too many files: {len(files)}. The limit is {settings.MAX_FILES_PER_SCAN} per scan."
        )

    computed_total = total_bytes if total_bytes is not None else sum(len(content) for _, content in files)
    if computed_total > settings.MAX_REQUEST_BYTES:
        raise UploadTooLargeError(
            f"Upload size {computed_total} bytes exceeds the {settings.MAX_REQUEST_BYTES} byte limit."
        )

    validated: list[UploadedFile] = []
    seen: set[str] = set()
    for raw_name, content in files:
        uploaded = validate_and_decode(raw_name, content, declared_total=computed_total)
        if uploaded.name in seen:
            raise ValidationAppError(f"Duplicate file name {uploaded.name!r} in the same upload.")
        seen.add(uploaded.name)
        validated.append(uploaded)

    return validated
