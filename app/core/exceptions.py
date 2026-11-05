"""Custom exceptions for the IaC Security Reviewer application."""

from typing import Any, Dict, List, Optional


class IaCReviewerException(Exception):
    """Base exception for all application errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


class FileValidationError(IaCReviewerException):
    """Raised when an uploaded file violates validation rules."""

    def __init__(self, message: str, errors: Optional[List[str]] = None):
        super().__init__(message)
        self.errors = errors or [message]


class UnsupportedFrameworkError(IaCReviewerException):
    """Raised when the framework cannot be determined or is not supported."""
    pass


class ScannerExecutionError(IaCReviewerException):
    """Raised when the Checkov scanner engine encounters an execution failure."""

    def __init__(self, message: str, stderr: Optional[str] = None):
        super().__init__(message)
        self.stderr = stderr


class ScanTimeoutError(IaCReviewerException):
    """Raised when scanner execution exceeds the configured timeout."""

    def __init__(self, timeout_seconds: int):
        message = f"Scanner process timed out after {timeout_seconds} seconds."
        super().__init__(message)
        self.timeout_seconds = timeout_seconds


class ScanNotFoundError(IaCReviewerException):
    """Raised when a requested scan ID does not exist in the scan store."""

    def __init__(self, scan_id: str):
        message = f"Scan result with ID '{scan_id}' was not found."
        super().__init__(message)
        self.scan_id = scan_id

