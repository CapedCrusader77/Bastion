"""Application configuration module using Pydantic Settings."""

from functools import lru_cache
from typing import Optional, Set
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration settings for the IaC Security Reviewer backend."""

    app_name: str = "Infrastructure-as-Code Security Reviewer"
    app_version: str = "1.0.0"
    debug: bool = False

    # Security & upload limits
    max_upload_size_bytes: int = 5 * 1024 * 1024  # 5 MB max file size
    scanner_timeout_seconds: int = 60  # 60 seconds subprocess timeout
    temp_dir_base: Optional[str] = None  # None uses system temp directory

    # Supported file extensions
    terraform_extensions: Set[str] = {".tf", ".tfvars"}
    kubernetes_extensions: Set[str] = {".yaml", ".yml"}

    # Allowed origins for CORS (enabling Person 2's React frontend)
    cors_origins: list[str] = ["*"]

    # History retention limit (in-memory scans cache)
    max_history_entries: int = 100

    model_config = SettingsConfigDict(
        env_prefix="IAC_",
        env_file=".env",
        extra="ignore"
    )

    @property
    def all_supported_extensions(self) -> Set[str]:
        """Set of all allowed file extensions."""
        return self.terraform_extensions.union(self.kubernetes_extensions)


@lru_cache()
def get_settings() -> Settings:
    """Retrieve cached application settings instance."""
    return Settings()

