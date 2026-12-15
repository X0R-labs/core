import asyncio
import os
from collections.abc import Callable
from contextlib import suppress
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session_factory
from ..models import InventoryGrant, InventoryScan, InventoryTag, Workspace, new_id, utcnow
from . import Coverage, Grant, InventoryError, Kind, Provider, Tag
from .catalog import classify
from .google import GoogleProvider, domain_wide_grants
from .microsoft import MicrosoftProvider

DEFAULT_GRANT_LIMIT = 100
MAX_GRANT_LIMIT = 1000
MAX_GRANT_OFFSET = 2**63 - 1
STALE_SCAN_AGE = timedelta(hours=1)


class GrantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    workspace_id: str
    provider: Provider
    app_id: str
    app_name: str
    publisher: str | None
    verified_publisher: str | None
    kind: Kind
    coverage: Coverage
    user: str | None
    resource: str | None
    resource_id: str | None
    native_app: bool | None
    anonymous: bool | None
    scopes: list[str]
    is_ai: bool
    flags: list[dict[str, str]]
    tag: Tag | None = None
    first_seen: datetime
    last_seen: datetime

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class GrantPage(BaseModel):
    grants: list[GrantOut]
    next_offset: int | None


async def workspace_id(session: AsyncSession, requested: str | None) -> str:
    if requested is not None:
        if await session.get(Workspace, requested) is None:
            raise InventoryError("Unknown workspace")
        return requested
    ids = (await session.scalars(select(Workspace.id).limit(2))).all()
    if len(ids) != 1:
        raise InventoryError("Select a workspace with --workspace or X0R_INVENTORY_WORKSPACE")
    return ids[0]


async def _lock_inventory(session: AsyncSession, workspace: str) -> None:
    if session.get_bind().dialect.name == "sqlite":
        # A write statement takes SQLite's writer lock even if it matches no rows.
        await session.execute(text("UPDATE inventory_scans SET status = status WHERE 0"))
    else:
        await session.execute(
            select(Workspace.id).where(Workspace.id == workspace).with_for_update()
        )


async def list_grants(
    session: AsyncSession, workspace: str, *, provider: Provider | None = None,
    ai: bool | None = None, flagged: bool | None = None,
    limit: int = DEFAULT_GRANT_LIMIT, offset: int = 0,
) -> GrantPage:
    if not 1 <= limit <= MAX_GRANT_LIMIT or not 0 <= offset <= MAX_GRANT_OFFSET:
        raise ValueError("Invalid inventory limit or offset")
    query = (
        select(InventoryGrant, InventoryTag.tag)
        .outerjoin(InventoryTag, (InventoryTag.workspace_id == InventoryGrant.workspace_id)
                   & (InventoryTag.app_id == InventoryGrant.app_id))
        .where(InventoryGrant.workspace_id == workspace, InventoryGrant.active.is_(True))
        .order_by(InventoryGrant.provider, InventoryGrant.app_name, InventoryGrant.app_id,
                  InventoryGrant.kind, InventoryGrant.user, InventoryGrant.grant_key)
    )
    if provider is not None:
        query = query.where(InventoryGrant.provider == provider)
    if ai is not None:
        query = query.where(InventoryGrant.is_ai.is_(ai))
    if flagged is not None:
        query = query.where((func.json_array_length(InventoryGrant.flags) > 0).is_(flagged))
    rows = (await session.execute(query.limit(limit + 1).offset(offset))).all()
    return GrantPage(
        grants=[
            GrantOut.model_validate(grant).model_copy(update={"tag": Tag(tag) if tag else None})
            for grant, tag in rows[:limit]
        ],
        next_offset=offset + limit if len(rows) > limit else None,
    )


async def set_tag(session: AsyncSession, workspace: str, app_id: str, tag: Tag) -> None:
    await _lock_inventory(session, workspace)
    row = await session.get(InventoryTag, (workspace, app_id))
    if row is None:
        session.add(InventoryTag(workspace_id=workspace, app_id=app_id, tag=tag))
    else:
        row.tag = tag
    grants = await session.scalars(select(InventoryGrant).where(
        InventoryGrant.workspace_id == workspace, InventoryGrant.app_id == app_id,
        InventoryGrant.active.is_(True),
    ))
    for grant in grants:
        grant.is_ai, grant.flags = classify(grant, tag)
    await session.commit()


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise InventoryError(f"Set {name} before scanning")
    return value


def collect(client: httpx.Client, provider: Provider, dwd_csv: Path | None) -> list[Grant]:
    if provider == "microsoft":
        return list(MicrosoftProvider(
            client, _env("X0R_M365_TENANT_ID"), _env("X0R_M365_CLIENT_ID"),
            _env("X0R_M365_CLIENT_SECRET"),
        ).grants())
    imported = list(domain_wide_grants(dwd_csv)) if dwd_csv is not None else []
    google = GoogleProvider(client, Path(_env("X0R_GOOGLE_SA_FILE")), _env("X0R_GOOGLE_ADMIN"))
    return [*imported, *google.grants()]


async def _publish(
    session: AsyncSession, scan: InventoryScan, incoming: list[Grant], replace_dwd: bool,
) -> None:
    newer = await session.scalar(select(InventoryScan.id).where(
        InventoryScan.workspace_id == scan.workspace_id, InventoryScan.provider == scan.provider,
        InventoryScan.status == "success", InventoryScan.sequence > scan.sequence,
    ).limit(1))
    if newer is not None:
        scan.status = "superseded"
        return

    query = select(InventoryGrant).where(
        InventoryGrant.workspace_id == scan.workspace_id, InventoryGrant.provider == scan.provider,
    )
    if scan.provider == "google" and not replace_dwd:
        query = query.where(InventoryGrant.kind != "domain_wide")
    old = {row.grant_key: row for row in await session.scalars(query)}
    tags = dict((await session.execute(select(InventoryTag.app_id, InventoryTag.tag).where(
        InventoryTag.workspace_id == scan.workspace_id,
    ))).all())

    for item in incoming:
        attrs = asdict(item)
        attrs.pop("key")
        attrs["scopes"] = sorted(set(item.scopes))
        row = old.pop(item.key, None)
        if row is None:
            row = InventoryGrant(
                workspace_id=scan.workspace_id, provider=scan.provider, grant_key=item.key,
                first_seen=scan.finished_at, **attrs,
            )
            session.add(row)
        else:
            for name, value in attrs.items():
                setattr(row, name, value)
        row.active = True
        row.last_seen = scan.finished_at
        row.is_ai, row.flags = classify(row, tags.get(row.app_id))
    for row in old.values():
        row.active = False
    scan.status = "success"


async def _start_scan(scan_id: str, workspace: str, provider: Provider) -> None:
    async with get_session_factory()() as session:
        await _lock_inventory(session, workspace)
        now = utcnow()
        scope = (InventoryScan.workspace_id == workspace, InventoryScan.provider == provider)
        await session.execute(update(InventoryScan).where(
            *scope, InventoryScan.status == "running",
            InventoryScan.started_at < now - STALE_SCAN_AGE,
        ).values(status="failed", error="Scan was still running after 1 hour", finished_at=now))
        # Allocate under the same database lock used to publish snapshots.
        sequence = select(func.coalesce(func.max(InventoryScan.sequence), 0) + 1).where(*scope)
        session.add(InventoryScan(
            id=scan_id, workspace_id=workspace, provider=provider, status="running",
            started_at=now, sequence=sequence.scalar_subquery(),
        ))
        await session.commit()


async def _fail_scan(scan_id: str, error: str) -> InventoryScan:
    async with get_session_factory()() as session:
        await session.execute(update(InventoryScan).where(
            InventoryScan.id == scan_id, InventoryScan.status == "running",
        ).values(status="failed", error=error, finished_at=utcnow()))
        scan = await session.get_one(InventoryScan, scan_id)
        await session.commit()
        return scan


async def scan_inventory(
    workspace: str, provider: Provider, fetch: Callable[[], list[Grant]], *,
    replace_dwd: bool = False,
) -> InventoryScan:
    scan_id = new_id("inv_")
    try:
        await _start_scan(scan_id, workspace, provider)
        try:
            incoming = await asyncio.to_thread(fetch)
            if len({grant.key for grant in incoming}) != len(incoming):
                raise InventoryError("Provider returned duplicate grant IDs")
            async with get_session_factory()() as session:
                await _lock_inventory(session, workspace)
                scan = await session.get_one(InventoryScan, scan_id)
                if scan.status == "running":
                    scan.finished_at = utcnow()
                    await _publish(session, scan, incoming, replace_dwd)
                    await session.commit()
                return scan
        except InventoryError as exc:
            error = str(exc)
        except (ValueError, TypeError, AttributeError, KeyError):
            error = "Provider returned invalid inventory data"
        except SQLAlchemyError:
            error = "Could not save the inventory snapshot"
        return await _fail_scan(scan_id, error)
    except BaseException:
        with suppress(SQLAlchemyError):
            await _fail_scan(scan_id, "Scan interrupted")
        raise
