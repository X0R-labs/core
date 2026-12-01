from __future__ import annotations

import base64
import re
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="X0R_", env_file=".env", env_file_encoding="utf-8", extra="ignore",
        hide_input_in_errors=True,
    )

    env: str = "development"
    database_url: str = "sqlite+aiosqlite:///./x0r.db"

    provider: str = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""
    chat_model: str = "gpt-4o-mini"
    embedding_model: str = "text-embedding-3-small"
    request_timeout: float = 60.0

    http_tool_allowlist: str = ""
    operator_tool_allowlist: str = "knowledge_search,calculator"
    max_tool_calls_per_step: int = Field(default=8, ge=1, le=32)
    max_upload_bytes: int = Field(default=5 * 1024 * 1024, ge=1, le=20 * 1024 * 1024)
    max_http_response_bytes: int = Field(default=256 * 1024, ge=1024, le=8 * 1024 * 1024)
    http_tool_timeout: float = Field(default=10.0, gt=0, le=60)
    bootstrap_token: str = ""
    # Server secret that caller-key secrets are derived from. Kept out of the database, so a
    # database copy alone can't sign callers. At least 32 characters. Caller keys are
    # unavailable until it's set. Changing it invalidates every caller key.
    caller_key_secret: str = ""
    cors_origins: str = "*"

    anchor_key: SecretStr = SecretStr("")
    anchor_webhook_url: str = ""

    @field_validator("anchor_key")
    @classmethod
    def _validate_anchor_key(cls, value: SecretStr) -> SecretStr:
        encoded = value.get_secret_value()
        if encoded:
            try:
                if len(_decode_anchor_key(encoded)) >= 32:
                    return value
            except ValueError:
                pass
            raise ValueError("X0R_ANCHOR_KEY must be base64url with at least 32 decoded bytes")
        return value

    @field_validator("anchor_webhook_url")
    @classmethod
    def _validate_anchor_webhook_url(cls, value: str) -> str:
        if value:
            url = urlsplit(value)
            local = url.hostname in {"localhost", "127.0.0.1", "::1"}
            if not url.hostname or not (url.scheme == "https" or (url.scheme == "http" and local)):
                raise ValueError("X0R_ANCHOR_WEBHOOK_URL requires HTTPS except on localhost")
        return value

    @property
    def anchor_key_bytes(self) -> bytes:
        return _decode_anchor_key(self.anchor_key.get_secret_value())

    @property
    def allowed_http_hosts(self) -> tuple[str, ...]:
        return tuple(h.strip().lower() for h in self.http_tool_allowlist.split(",") if h.strip())


def _decode_anchor_key(encoded: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", encoded):
        raise ValueError("invalid base64url")
    if "=" not in encoded:
        encoded += "=" * (-len(encoded) % 4)
    return base64.b64decode(encoded, altchars=b"-_", validate=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
