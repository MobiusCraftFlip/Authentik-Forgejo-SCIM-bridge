# SPDX-License-Identifier: GPL-3.0-or-later
"""Runtime configuration, read from environment variables (or a `.env` file)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # SCIM server
    scim_bearer_token: str = Field(min_length=16)
    scim_base_path: str = "/scim/v2"

    # State store
    database_url: str = "postgresql+asyncpg://scim:scim@localhost:5432/scim"
    auto_create_schema: bool = True

    # Forgejo
    forgejo_url: str
    forgejo_token: str
    forgejo_timeout: float = 15.0
    forgejo_verify_tls: bool = True
    forgejo_page_limit: int = Field(default=50, ge=1, le=100)
    forgejo_max_retries: int = Field(default=2, ge=0)  # pyforgejo retries on 5xx/408/409/429
    # ID of the authentik OIDC authentication source in Forgejo (Site Administration →
    # Authentication Sources). A Forgejo user is considered authentik-managed only when its
    # `source_id` equals this value; new users are created bound to it.
    forgejo_auth_source_id: int | None = Field(default=None, ge=1)
    # Which SCIM attribute becomes the Forgejo `login_name`. Forgejo signs an OIDC user straight
    # in when a user on the auth source has `login_name` == the token's `sub` claim, so this must
    # match the authentik provider's subject mode: `externalId` for "hashed user ID" (default;
    # authentik sends the user's uid as externalId), `userName` for "username".
    forgejo_login_name_attribute: Literal["externalId", "userName"] = "externalId"

    # Behaviour
    adopt_existing_users: bool = True
    protected_usernames: str = ""
    fallback_email_domain: str = "users.noreply.invalid"
    default_repo_permission: Literal["read", "write", "admin"] = "write"
    revoke_ssh_keys: bool = True
    revoke_access_tokens: bool = True
    retry_interval_seconds: int = Field(default=300, ge=0)
    max_step_attempts: int = Field(default=10, ge=1)

    log_level: str = "INFO"

    @field_validator("scim_base_path")
    @classmethod
    def _normalize_base_path(cls, v: str) -> str:
        v = "/" + v.strip("/")
        return "" if v == "/" else v

    @field_validator("forgejo_url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @property
    def protected(self) -> frozenset[str]:
        return frozenset(
            name.strip().lower() for name in self.protected_usernames.split(",") if name.strip()
        )

    def is_protected(self, username: str | None) -> bool:
        return bool(username) and username.lower() in self.protected

    def is_authentik_managed(self, forgejo_user: dict | None) -> bool:
        """True when the Forgejo user belongs to the configured authentik auth source.

        Without ``FORGEJO_AUTH_SOURCE_ID`` the check cannot be made and every user passes.
        """
        if forgejo_user is None:
            return False
        if self.forgejo_auth_source_id is None:
            return True
        try:
            return int(forgejo_user.get("source_id") or 0) == self.forgejo_auth_source_id
        except (TypeError, ValueError):
            return False


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
