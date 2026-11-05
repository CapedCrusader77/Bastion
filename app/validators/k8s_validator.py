"""Kubernetes manifest validation using PyYAML safe loading."""

from typing import Any, Dict, List
import yaml
from app.core.exceptions import FileValidationError


def validate_kubernetes_yaml(content: str, filename: str = "manifest.yaml") -> List[Dict[str, Any]]:
    """Validate Kubernetes YAML content without executing or deploying it.

    - Uses yaml.safe_load_all to parse all documents in a multi-doc stream.
    - Catches YAMLError syntax issues (bad indentation, invalid tokens, unclosed quotes).
    - Checks that parsed documents are dictionaries (Kubernetes resources).
    - Ensures the file is not purely comments or empty document markers.

    Raises:
        FileValidationError: If YAML syntax is malformed or structure is invalid.
    """
    if not content or not content.strip():
        raise FileValidationError(f"File '{filename}' contains no content.")

    documents: List[Dict[str, Any]] = []

    try:
        loaded_docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        # Extract line and column numbers if available in the PyYAML exception
        line_info = ""
        if hasattr(exc, "problem_mark") and exc.problem_mark is not None:
            mark = exc.problem_mark
            line_info = f" at line {mark.line + 1}, column {mark.column + 1}"
        raise FileValidationError(f"Invalid YAML syntax in '{filename}'{line_info}: {exc}")

    # Check for empty stream (e.g., file only containing comments or '---')
    valid_docs = [doc for doc in loaded_docs if doc is not None]
    if not valid_docs:
        raise FileValidationError(
            f"File '{filename}' is empty or contains only comments/document separators."
        )

    # Ensure documents are mapping objects (Kubernetes manifests are YAML dictionaries)
    for index, doc in enumerate(valid_docs, start=1):
        if not isinstance(doc, dict):
            raise FileValidationError(
                f"YAML document #{index} in '{filename}' is not a valid Kubernetes object "
                f"(expected mapping/dictionary, got {type(doc).__name__})."
            )
        documents.append(doc)

    return documents

