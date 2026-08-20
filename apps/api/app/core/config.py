"""Application settings.

A single ``Settings`` object drives the two deployment profiles described in
ARCHITECTURE.md [D-7]:

``local``   SQLite + inline task runner + filesystem blobs. No external services at all,
            so the desktop build and the "journalist on a plane" case work unchanged.
``server``  PostgreSQL + Redis/ARQ + object storage, multi-tenant, real auth.

Everything that differs between the two is resolved here or in ``core.providers`` — never
with scattered ``if profile == ...`` checks in business logic.
"""

from __future__ import annotations

import secrets
from enum import StrEnum
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DeploymentProfile(StrEnum):
    LOCAL = "local"
    SERVER = "server"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="VICTORIA_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    # ---- Identity -------------------------------------------------------------------
    app_name: str = "OSINT Victoria"
    api_v1_prefix: str = "/v1"
    profile: DeploymentProfile = DeploymentProfile.LOCAL
    debug: bool = False

    # ---- Storage --------------------------------------------------------------------
    data_dir: Path = Field(default=Path.home() / ".victoria")
    #: SQLAlchemy URL. Left unset it is derived from the profile (see the validator below).
    database_url: str | None = None
    redis_url: str | None = None

    # ---- Security -------------------------------------------------------------------
    #: MUST be set explicitly in the server profile; auto-generated per boot locally,
    #: which is fine there because sessions are single-user and disposable.
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_seconds: int = 14 * 24 * 3600
    jwt_algorithm: str = "HS256"
    #: Argon2id parameters — deliberately above the library defaults for a security tool.
    argon2_time_cost: int = 3
    argon2_memory_cost_kib: int = 64 * 1024
    argon2_parallelism: int = 2

    # ---- Networking / OPSEC ---------------------------------------------------------
    cors_origins: list[str] = ["http://localhost:5173", "tauri://localhost"]
    #: Applied to every connector request when set (e.g. "socks5://127.0.0.1:9050").
    egress_proxy_url: str | None = None
    egress_user_agent: str = "OSINT-Victoria/0.1 (+research)"
    egress_timeout_seconds: float = 20.0
    #: Reject connector requests that resolve to private/link-local ranges (SSRF guard).
    block_private_egress: bool = True

    # ---- Correlation budgets --------------------------------------------------------
    max_run_depth: int = 3
    max_run_tasks: int = 500
    max_requests_per_connector_per_run: int = 50
    run_wall_clock_seconds: int = 900

    # ---- Local-mode convenience -----------------------------------------------------
    #: In the local profile the desktop shell talks to a loopback sidecar with no login
    #: screen; requests are attributed to this implicit account.
    local_user_email: str = "local@victoria.invalid"

    @field_validator("data_dir")
    @classmethod
    def _expand(cls, v: Path) -> Path:
        return v.expanduser()

    @model_validator(mode="after")
    def _derive_and_check(self) -> Settings:
        self.data_dir.mkdir(parents=True, exist_ok=True)

        if self.database_url is None:
            if self.profile is DeploymentProfile.LOCAL:
                self.database_url = f"sqlite+aiosqlite:///{self.data_dir / 'victoria.db'}"
            else:
                raise ValueError("VICTORIA_DATABASE_URL is required in the server profile")

        if self.profile is DeploymentProfile.SERVER:
            # A per-boot random key in a multi-instance deployment invalidates every
            # session on restart and breaks load balancing across replicas.
            import os

            if "VICTORIA_SECRET_KEY" not in os.environ:
                raise ValueError("VICTORIA_SECRET_KEY must be set explicitly in the server profile")
        return self

    @property
    def is_local(self) -> bool:
        return self.profile is DeploymentProfile.LOCAL

    @property
    def blob_dir(self) -> Path:
        path = self.data_dir / "blobs"
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    """Cached accessor. Tests override it via ``app.dependency_overrides``/``cache_clear``."""
    return Settings()
