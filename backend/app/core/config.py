"""Application settings.

Every value can be overridden by an environment variable or by the ``.env`` file
located in the repository root (or ``backend/.env`` for backend-only runs).
No secret is ever hardcoded here: API keys default to ``None``.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Repo root = .../Code security reviewer   (this file is backend/app/core/config.py)
REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = REPO_ROOT / "backend"


class Settings(BaseSettings):
    """Runtime configuration for the API."""

    model_config = SettingsConfigDict(
        env_file=(REPO_ROOT / ".env", BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---------- app ----------
    APP_NAME: str = "IaC Security Reviewer API"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: Literal["development", "production", "test"] = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    API_PREFIX: str = "/api"

    # ---------- database ----------
    # In Vercel serverless / ephemeral environments, default to /tmp SQLite.
    # Otherwise default to local SQLite for zero-config runs, overridable by DATABASE_URL.
    DATABASE_URL: str = (
        "sqlite:////tmp/icsr.db" if os.environ.get("VERCEL") else "sqlite:///./icsr.db"
    )
    DB_ECHO: bool = False
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10

    # ---------- CORS ----------
    # Comma separated list of allowed browser origins (Vite dev server by default).
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # ---------- uploads ----------
    MAX_FILE_SIZE_BYTES: int = 2 * 1024 * 1024  # 2 MB per file
    MAX_REQUEST_BYTES: int = 12 * 1024 * 1024  # 12 MB per request
    MAX_FILES_PER_SCAN: int = 10
    ALLOWED_EXTENSIONS: str = ".tf,.yaml,.yml"
    # Write-endpoint rate limits (per client IP). 0 disables the limiter.
    RATE_LIMIT_CHAT_PER_MINUTE: int = 20
    RATE_LIMIT_SCANS_PER_MINUTE: int = 30

    # ---------- scanner ----------
    SCANNER_MODE: Literal["checkov", "mock", "http"] = "mock"
    SCANNER_API_URL: str | None = None
    SCANNER_SERVICE_URL: str | None = None
    SCANNER_API_TOKEN: str | None = None
    SCANNER_TIMEOUT_SECONDS: float = 90.0

    # ---------- LLM ----------
    # provider: "none" disables network calls and uses the rule-based fallback.
    LLM_PROVIDER: Literal["none", "openai", "anthropic", "gemini"] = "none"
    LLM_API_KEY: str | None = None
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    LLM_GEMINI_BASE_URL: str = "https://generativelanguage.googleapis.com/v1beta/models"
    LLM_GEMINI_MODEL: str = "gemini-2.5-flash"
    LLM_TIMEOUT_SECONDS: float = 45.0
    LLM_MAX_RETRIES: int = 1
    LLM_MAX_CONCURRENCY: int = 4
    LLM_MAX_TOKENS: int = 900
    LLM_TEMPERATURE: float = 0.2
    LLM_CACHE_SIZE: int = 2048

    # ---------- reports ----------
    REPORT_BRAND: str = "IaC Security Reviewer"

    # ---------- pagination ----------
    DEFAULT_PAGE_SIZE: int = 10
    MAX_PAGE_SIZE: int = 100

    # ------------------------------------------------------------------ helpers
    @field_validator("DATABASE_URL")
    @classmethod
    def _normalise_db_url(cls, value: str) -> str:
        """Accept ``postgres://`` style URLs from hosting providers."""
        if value.startswith("postgres://"):
            value = value.replace("postgres://", "postgresql+psycopg://", 1)
        elif value.startswith("postgresql://"):
            value = value.replace("postgresql://", "postgresql+psycopg://", 1)
        return value

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def allowed_extensions(self) -> set[str]:
        return {ext.strip().lower() for ext in self.ALLOWED_EXTENSIONS.split(",") if ext.strip()}

    @property
    def llm_enabled(self) -> bool:
        return self.LLM_PROVIDER != "none" and bool(self.LLM_API_KEY)

    @property
    def llm_mode_label(self) -> str:
        """Short label persisted on each scan so history shows how it was enriched."""
        return f"live:{self.LLM_MODEL}" if self.llm_enabled else "fallback"

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def resolved_scanner_url(self) -> str | None:
        """Return the effective scanner endpoint URL.

        Prefers explicit SCANNER_API_URL, then falls back to Vercel internal
        service binding SCANNER_SERVICE_URL (appending /scan).
        """
        if self.SCANNER_API_URL and self.SCANNER_API_URL.strip():
            return self.SCANNER_API_URL.strip()
        if self.SCANNER_SERVICE_URL and self.SCANNER_SERVICE_URL.strip():
            base = self.SCANNER_SERVICE_URL.strip().rstrip("/")
            return f"{base}/scan"
        return None


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton (import-safe, test friendly via ``cache_clear``)."""
    return Settings()


settings = get_settings()
