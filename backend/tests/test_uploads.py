"""Upload validation unit tests (the security-sensitive surface)."""

from __future__ import annotations

import pytest

from app.core.errors import UploadTooLargeError, ValidationAppError
from app.services.uploads import sanitise_filename, validate_and_decode, validate_upload_batch


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("main.tf", "main.tf"),
        ("C:\\Users\\dev\\project\\main.tf", "main.tf"),
        ("/tmp/nested/deploy.yaml", "deploy.yaml"),
        ("../../etc/passwd.tf", "passwd.tf"),
        ("..\\..\\windows\\system32\\evil.yml", "evil.yml"),
        (".hidden.tf", "hidden.tf"),
    ],
)
def test_sanitise_filename(raw, expected):
    assert sanitise_filename(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", ".", "..", None])
def test_sanitise_filename_rejects_bad_input(raw):
    with pytest.raises(ValidationAppError):
        sanitise_filename(raw)


def test_sanitise_filename_strips_control_characters():
    assert sanitise_filename("ma\x00in\x07.tf") == "main.tf"


def test_sanitise_filename_length_limit():
    with pytest.raises(ValidationAppError):
        sanitise_filename("a" * 200 + ".tf")


@pytest.mark.parametrize("name", ["main.tf", "deploy.yaml", "deploy.yml", "MAIN.TF"])
def test_allowed_extensions_accepted(name):
    uploaded = validate_and_decode(name, b"resource \"aws_s3_bucket\" \"b\" {\n}\n")
    assert uploaded.name == name


@pytest.mark.parametrize("name", ["script.sh", "main.TF.bak", "app.json", "noext"])
def test_disallowed_extensions_rejected(name):
    with pytest.raises(ValidationAppError):
        validate_and_decode(name, b"a: 1\n")


def test_empty_file_rejected():
    with pytest.raises(ValidationAppError):
        validate_and_decode("main.tf", b"")


def test_whitespace_only_file_rejected():
    with pytest.raises(ValidationAppError):
        validate_and_decode("main.tf", b"   \n\n\t ")


def test_binary_file_rejected():
    with pytest.raises(ValidationAppError):
        validate_and_decode("main.tf", b"\x00\x01\x02")


def test_invalid_utf8_rejected():
    with pytest.raises(ValidationAppError):
        validate_and_decode("main.tf", b"caf\xe9 = 1")


def test_utf8_bom_is_tolerated():
    uploaded = validate_and_decode("main.tf", "\ufeffresource \"a\" \"b\" {}".encode("utf-8"))
    assert not uploaded.content.startswith("\ufeff")


def test_oversized_file_rejected():
    with pytest.raises(UploadTooLargeError):
        validate_and_decode("main.tf", b"#" * (2 * 1024 * 1024 + 1))


def test_batch_rejects_duplicates():
    with pytest.raises(ValidationAppError):
        validate_upload_batch([("a.tf", b"x = 1"), ("a.tf", b"y = 2")])


def test_batch_rejects_empty_list():
    with pytest.raises(ValidationAppError):
        validate_upload_batch([])


def test_batch_detects_file_type():
    uploaded = validate_upload_batch([("main.tf", b"x = 1"), ("pod.yaml", b"kind: Pod\n")])
    assert [f.file_type.value for f in uploaded] == ["terraform", "kubernetes"]
