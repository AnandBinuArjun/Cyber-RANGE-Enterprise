"""Typed application configuration with secure offline-first defaults."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    cyberrange_env: Literal["development", "test", "staging", "production"] = "development"
    cyberrange_app_version: str = "0.1.0"
    cyberrange_log_level: str = "INFO"
    cyberrange_data_mode: Literal["live", "fixture"] = "fixture"

    database_url: str = "sqlite+aiosqlite:///./cyberrange_local.db"
    redis_url: str = "redis://localhost:6379/0"

    oidc_issuer: str = "https://oidc.lab.example.test"
    oidc_audience: str = "cyberrange-enterprise-api"
    oidc_algorithms: str = "HS256,RS256"
    # Only populated in automated test environments or via key management; never committed.
    oidc_verify_key: str = Field(default="")

    session_cookie_secure: bool = True
    session_cookie_httponly: bool = True
    session_ttl_seconds: int = 900

    default_lab_allowed_cidrs: str = "10.77.10.0/24,10.77.20.0/24,10.77.30.0/24"
    default_lab_allowed_connector_origins: str = "https://10.77.20.10:55000"
    emergency_stop_global: bool = False

    evidence_storage_backend: Literal["filesystem", "s3"] = "filesystem"
    evidence_storage_path: str = "./evidence_store"
    evidence_retention_days: int = 90
    telemetry_retention_days: int = 30

    @property
    def allowed_algorithms(self) -> list[str]:
        return [alg.strip() for alg in self.oidc_algorithms.split(",") if alg.strip()]


@lru_cache
def _cached_settings() -> Settings:
    return Settings()


async def get_settings() -> Settings:
    return _cached_settings()


def get_settings_sync() -> Settings:
    return _cached_settings()
