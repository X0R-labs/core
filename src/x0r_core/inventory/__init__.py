"""Read-only inventory of OAuth grants and application permissions."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

Kind = Literal["delegated", "application", "domain_wide"]
Coverage = Literal["user", "tenant"]


class Provider(StrEnum):
    MICROSOFT = "microsoft"
    GOOGLE = "google"


class Tag(StrEnum):
    AI = "ai"
    APPROVED = "approved"
    BLOCKED = "blocked"


class InventoryError(Exception):
    """An operator-facing error safe to store in a scan record."""


@dataclass(frozen=True)
class Grant:
    key: str
    app_id: str
    app_name: str
    kind: Kind
    coverage: Coverage
    scopes: list[str]
    publisher: str | None = None
    verified_publisher: str | None = None
    user: str | None = None
    resource: str | None = None
    resource_id: str | None = None
    native_app: bool | None = None
    anonymous: bool | None = None
