"""Shared pytest fixtures.

Tests always run against SQLite (``sqlite+pysqlite``) so they need no database
server; the production path stays PostgreSQL. The environment is configured
*before* importing the app so ``Settings`` picks up the test values.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# ---- environment must be set before importing app modules ----
_TMP_DB = Path(tempfile.gettempdir()) / "icsr_pytest.db"
if _TMP_DB.exists():
    _TMP_DB.unlink()
os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{_TMP_DB.as_posix()}"
os.environ["ENVIRONMENT"] = "test"
os.environ["SCANNER_MODE"] = "mock"
os.environ["LLM_PROVIDER"] = "none"
os.environ["LLM_API_KEY"] = ""
os.environ["LOG_LEVEL"] = "WARNING"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base, Finding, Scan  # noqa: E402

SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample_files"


@pytest.fixture(scope="session", autouse=True)
def _create_schema():
    """Create the schema once per test session."""
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture(autouse=True)
def _clean_tables():
    """Every test starts with an empty database and a fresh rate-limit window."""
    with SessionLocal() as session:
        session.query(Finding).delete()
        session.query(Scan).delete()
        session.commit()
    # The upload limiter is process-wide in-memory state; without a reset the
    # whole suite shares one 30/minute budget and eventually gets 429s.
    # Note: build_middleware_stack() would create fresh instances — walk the
    # cached stack that actually serves requests instead.
    current = app.middleware_stack or app.build_middleware_stack()
    while current is not None:
        for attr in ("limiter", "chat_limiter"):
            if hasattr(current, attr):
                getattr(current, attr).reset()
        current = getattr(current, "app", None)
    yield


@pytest.fixture()
def db_session():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def insecure_tf() -> Path:
    return SAMPLE_DIR / "insecure_terraform.tf"


@pytest.fixture()
def insecure_k8s() -> Path:
    return SAMPLE_DIR / "insecure_kubernetes.yaml"


@pytest.fixture()
def secure_tf() -> Path:
    return SAMPLE_DIR / "secure_terraform.tf"


@pytest.fixture()
def secure_k8s() -> Path:
    return SAMPLE_DIR / "secure_kubernetes.yaml"


def upload_file(path: Path) -> tuple[str, tuple[str, bytes, str]]:
    """Build an httpx-style multipart tuple for an upload."""
    return ("files", (path.name, path.read_bytes(), "text/plain"))
