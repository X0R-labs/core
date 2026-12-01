from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
from datetime import UTC, datetime

import httpx
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .models import DecisionAnchor, PolicyDecision, WorkspacePolicy, utcnow

logger = logging.getLogger(__name__)
_push_tasks: set[asyncio.Task] = set()
_DECISION_FIELDS = (
    "workspace_id", "run_id", "agent_id", "tool", "tool_call_id", "caller_subject",
    "allowed", "reason", "policy_version", "policy_digest", "policy_revision", "source",
    "decision_key", "decided_at", "created_at",
)
_ANCHOR_FIELDS = ("workspace_id", "row_count", "legacy_rows", "head_hash", "created_at", "kind")
_HEX = re.compile(r"[0-9a-f]{64}")


def _utc_iso(value: datetime) -> str:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def _fields(row, names: tuple[str, ...]) -> dict:
    data = {name: getattr(row, name) for name in names}
    return {name: _utc_iso(value) if isinstance(value, datetime) else value
            for name, value in data.items()}


def _canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def decision_hash(row: PolicyDecision, prev_hash: str | None) -> str:
    previous = bytes.fromhex(prev_hash) if prev_hash is not None else bytes(32)
    return hashlib.sha256(previous + _canonical(_fields(row, _DECISION_FIELDS))).hexdigest()


async def lock_workspace(session: AsyncSession, workspace_id: str) -> None:
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        # Runs already flush the API key update before reaching the chain lock.
        await session.flush()
        digest = hashlib.sha256(f"decision-chain|{workspace_id}".encode()).digest()
        key = int.from_bytes(digest[:8], "big", signed=True)
        await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})
    elif dialect == "sqlite":
        # A write statement takes the writer lock even when it matches no rows.
        await session.execute(text("UPDATE policy_decisions SET row_hash = row_hash WHERE 0"))
    else:
        raise ValueError(f"Unsupported decision log database: {dialect}")


def _hashed_rows(workspace_id: str):
    return select(PolicyDecision).where(
        PolicyDecision.workspace_id == workspace_id, PolicyDecision.row_hash.is_not(None),
    )


async def _head(session: AsyncSession, workspace_id: str) -> str | None:
    # Writers allocate IDs after acquiring the lock, so IDs order each workspace chain.
    return await session.scalar(
        _hashed_rows(workspace_id).with_only_columns(PolicyDecision.row_hash)
        .order_by(PolicyDecision.id.desc()).limit(1)
    )


def _signature(data: dict, key: bytes) -> str:
    return hmac.digest(key, _canonical(data), "sha256").hex()


def _add_anchor(
    session: AsyncSession, workspace_id: str, count: int, legacy_rows: int, head: str,
    kind: str, key: bytes,
) -> dict:
    anchor = DecisionAnchor(workspace_id=workspace_id, row_count=count, legacy_rows=legacy_rows,
                            head_hash=head, created_at=utcnow(), kind=kind)
    data = _fields(anchor, _ANCHOR_FIELDS)
    anchor.signature = _signature(data, key)
    session.add(anchor)
    return {**data, "signature": anchor.signature}


async def append_decisions(
    session: AsyncSession, workspace_id: str, decisions: list[PolicyDecision],
) -> tuple[int, dict | None]:
    await lock_workspace(session, workspace_id)
    head = await _head(session, workspace_id)
    digests = {row.policy_digest for row in decisions
               if row.decision_key is not None and row.policy_digest}
    revisions = {}
    if digests:
        revisions = dict((await session.execute(
            select(WorkspacePolicy.digest, func.max(WorkspacePolicy.revision))
            .where(WorkspacePolicy.workspace_id == workspace_id,
                   WorkspacePolicy.digest.in_(digests))
            .group_by(WorkspacePolicy.digest)
        )).all())
    key = get_settings().anchor_key_bytes
    stored = 0
    anchor = None
    for row in decisions:
        if row.workspace_id != workspace_id:
            raise ValueError("Decision workspace does not match chain")
        if row.decision_key is not None and await session.scalar(
            select(PolicyDecision.id).where(
                PolicyDecision.workspace_id == workspace_id,
                PolicyDecision.decision_key == row.decision_key,
            )
        ) is not None:
            continue
        if head is not None and not _HEX.fullmatch(head):
            raise ValueError("Invalid decision chain head")
        if head is None and await session.scalar(
            select(DecisionAnchor.id).where(DecisionAnchor.workspace_id == workspace_id).limit(1)
        ) is not None:
            raise ValueError("Decision chain is missing its anchored rows")
        if row.decision_key is not None:
            row.policy_revision = revisions.get(row.policy_digest)
        row.created_at = row.created_at or utcnow()
        row.prev_hash = head
        row.row_hash = decision_hash(row, head)
        session.add(row)
        await session.flush()
        if head is None and key:
            legacy_rows = await session.scalar(select(func.count()).where(
                PolicyDecision.workspace_id == workspace_id, PolicyDecision.row_hash.is_(None),
                PolicyDecision.id < row.id,
            ))
            anchor = _add_anchor(
                session, workspace_id, 1, legacy_rows, row.row_hash, "genesis", key,
            )
        head = row.row_hash
        stored += 1
    return stored, anchor


async def write_anchor(session: AsyncSession, workspace_id: str) -> dict | None:
    key = get_settings().anchor_key_bytes
    if not key:
        raise ValueError("X0R_ANCHOR_KEY is unset")
    await lock_workspace(session, workspace_id)
    head = await _head(session, workspace_id)
    if head is None:
        return None
    count, legacy_rows, _ = await _verify_chain(session, workspace_id)
    return _add_anchor(session, workspace_id, count, legacy_rows, head, "periodic", key)


async def push_anchor(anchor: dict) -> bool:
    url = get_settings().anchor_webhook_url
    if url:
        try:
            async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
                (await client.post(url, json=anchor)).raise_for_status()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            logger.warning("Decision anchor webhook failed for %s", anchor["workspace_id"])
            return False
    return True


def schedule_anchor_push(anchor: dict | None) -> None:
    if anchor is not None and get_settings().anchor_webhook_url:
        task = asyncio.create_task(push_anchor(anchor))
        _push_tasks.add(task)
        task.add_done_callback(_push_tasks.discard)


def read_anchors(raw: object) -> dict[str, dict]:
    anchors = raw if isinstance(raw, list) else [raw]
    result = {}
    for anchor in anchors:
        if (not isinstance(anchor, dict) or set(anchor) != {*_ANCHOR_FIELDS, "signature"}
                or not isinstance(anchor["workspace_id"], str) or not anchor["workspace_id"]
                or type(anchor["row_count"]) is not int or anchor["row_count"] < 1
                or type(anchor["legacy_rows"]) is not int or anchor["legacy_rows"] < 0
                or not isinstance(anchor["head_hash"], str)
                or not _HEX.fullmatch(anchor["head_hash"])
                or not isinstance(anchor["signature"], str)
                or not _HEX.fullmatch(anchor["signature"])
                or not isinstance(anchor["created_at"], str)
                or anchor["kind"] not in ("genesis", "periodic")
                or (anchor["kind"] == "genesis" and anchor["row_count"] != 1)):
            raise ValueError("invalid anchor file")
        workspace_id = anchor["workspace_id"]
        if workspace_id in result:
            raise ValueError(f"{workspace_id}: duplicate anchor in file")
        result[workspace_id] = anchor
    if not result:
        raise ValueError("empty anchor file")
    return result


async def verify_workspace(
    session: AsyncSession, workspace_id: str, external: dict | None = None,
) -> tuple[int, bool]:
    count, _, signed = await _verify_chain(session, workspace_id, external)
    return count, signed


async def _verify_chain(
    session: AsyncSession, workspace_id: str, external: dict | None = None,
) -> tuple[int, int, bool]:
    keys = get_settings().anchor_verification_keys
    anchor = external
    if anchor is None:
        latest = await session.scalar(
            select(DecisionAnchor).where(DecisionAnchor.workspace_id == workspace_id)
            .order_by(DecisionAnchor.id.desc()).limit(1)
        )
        if latest is not None:
            anchor = {**_fields(latest, _ANCHOR_FIELDS), "signature": latest.signature}
    if anchor is not None:
        if external is not None and not keys:
            raise ValueError("X0R_ANCHOR_KEY is unset; cannot check anchor signature")
        data = {name: anchor[name] for name in _ANCHOR_FIELDS}
        signature = anchor["signature"]
        if keys and (not isinstance(signature, str) or not _HEX.fullmatch(signature)
                     or not any(hmac.compare_digest(_signature(data, key), signature)
                                for key in keys)):
            raise ValueError(f"{workspace_id}: anchor signature mismatch")

    matched = anchor is None
    head = None
    count = 0
    legacy_rows = 0
    rows = await session.stream_scalars(
        select(PolicyDecision).where(PolicyDecision.workspace_id == workspace_id)
        .order_by(PolicyDecision.id).execution_options(yield_per=500)
    )
    async for row in rows:
        if row.row_hash is None:
            if head is not None:
                reason = "unhashed row after genesis"
            elif row.prev_hash is not None:
                reason = "unhashed row has a previous hash"
            else:
                legacy_rows += 1
                continue
        elif row.prev_hash != head:
            reason = "previous hash mismatch"
        elif row.row_hash != decision_hash(row, head):
            reason = "row hash mismatch"
        else:
            head = row.row_hash
            count += 1
            if anchor and count == anchor["row_count"] and head == anchor["head_hash"]:
                matched = True
            reason = None
        if reason is not None:
            raise ValueError(f"{workspace_id}: broken row {row.id}: {reason}")
    if anchor and legacy_rows != anchor["legacy_rows"]:
        raise ValueError(f"{workspace_id}: legacy rows changed")
    if not matched:
        raise ValueError(f"{workspace_id}: rows missing after the anchor (head/count mismatch)")
    return count, legacy_rows, bool(anchor and keys)
