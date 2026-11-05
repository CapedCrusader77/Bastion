"""Terraform HCL syntax validation module.

Explains and implements syntax-level validation without requiring provider plugins or terraform init.
"""

from typing import Any, Dict
import hcl2
from lark.exceptions import LarkError
from app.core.exceptions import FileValidationError


def validate_terraform_syntax(content: str, filename: str = "main.tf") -> Dict[str, Any]:
    """Validate Terraform HCL syntax without executing terraform or initializing providers.

    Why syntax validation differs from full `terraform validate`:
    -------------------------------------------------------------
    Full `terraform validate` requires `terraform init` to download provider plugins
    (e.g. hashicorp/aws, hashicorp/azurerm) and clone remote child modules.
    In a security scanning workflow:
    1. Downloading third-party binaries or running provider code creates an arbitrary code
       execution risk when scanning untrusted files.
    2. Uploaded configuration snippets or single .tf/.tfvars files rarely include provider
       credentials or network-accessible module repositories.
    3. Static syntax validation parses HCL grammar, block structures, arguments, and bracket
       parity, validating file structure without network or provider dependencies.
    4. Missing providers, uninitialized modules, and undeclared variables are intentionally
       tolerated so valid standalone configurations can be scanned immediately.

    Raises:
        FileValidationError: If the HCL structure is syntactically invalid.
    """
    if not content or not content.strip():
        raise FileValidationError(f"File '{filename}' contains no content.")

    # Check for basic delimiter balance before AST parsing
    _check_delimiter_balance(content, filename)

    try:
        # Use python-hcl2 (Lark-based HCL2 parser) for AST grammar validation
        parsed_ast = hcl2.loads(content)
        return parsed_ast
    except LarkError as exc:
        raise FileValidationError(f"Invalid Terraform HCL syntax in '{filename}': {exc}")
    except Exception as exc:
        raise FileValidationError(f"HCL parsing error in '{filename}': {str(exc)}")


def _check_delimiter_balance(content: str, filename: str) -> None:
    """Verify that curly braces, square brackets, and parentheses are balanced."""
    stack = []
    pairs = {"}": "{", "]": "[", ")": "("}
    in_quote = False
    escape = False

    for line_idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        # Skip pure comment lines
        if stripped.startswith("#") or stripped.startswith("//"):
            continue

        for col_idx, char in enumerate(line, start=1):
            if escape:
                escape = False
                continue

            if char == "\\":
                escape = True
                continue

            if char == '"':
                in_quote = not in_quote
                continue

            if in_quote:
                continue

            if char in "{[(":
                stack.append((char, line_idx, col_idx))
            elif char in "}])":
                if not stack:
                    raise FileValidationError(
                        f"Unmatched closing '{char}' in '{filename}' at line {line_idx}, column {col_idx}."
                    )
                last_char, last_line, last_col = stack.pop()
                expected = pairs[char]
                if last_char != expected:
                    raise FileValidationError(
                        f"Mismatched closing '{char}' in '{filename}' at line {line_idx}, column {col_idx}. "
                        f"Expected closing for '{last_char}' from line {last_line}, column {last_col}."
                    )

    if stack:
        unclosed_char, line_idx, col_idx = stack.pop()
        raise FileValidationError(
            f"Unclosed '{unclosed_char}' in '{filename}' opened at line {line_idx}, column {col_idx}."
        )

