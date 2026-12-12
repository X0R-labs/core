from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import delete, func, null, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .models import DecisionAnchor, PolicyDecision, Run, Workspace, WorkspacePolicy, utcnow

logger = logging.getLogger(__name__)
_push_tasks: set[asyncio.Task] = set()
_DECISION_FIELDS = (
    "workspace_id", "run_id", "agent_id", "tool", "tool_call_id", "caller_subject",
    "allowed", "reason", "policy_version", "policy_digest", "policy_revision", "source",
    "decision_key", "decided_at", "created_at",
)
_ANCHOR_FIELDS = ("workspace_id", "row_count", "legacy_rows", "head_hash", "created_at", "kind")
_HEX = re.compile(r"[0-9a-f]{64}")

# Only built-in codes may pass through redaction. Hooks and remote writers accept free text.
_REASON_CODES = {
    "granted", "workspace_mismatch", "not_granted_to_agent", "not_granted_by_operator",
    "invalid_arguments", "unexpected_arguments", "unknown_tool", "authorizer_error",
    "http_destination_denied", "not_in_policy_file", "rule_caller_owns", "rule_caller_has",
    "rule_max", "rule_min", "rule_one_of", "rule_deny", "unsupported_tool_type",
    "missing_tool_call_id", "duplicate_tool_call_id", "parsed_arguments_changed",
    "caller_token_malformed", "caller_signature_invalid", "caller_wrong_audience",
    "caller_expired", "caller_token_unreadable", "invalid_idempotency_key", "invalid_request",
    "duplicate_request_id", "idempotency_key_reused", "idempotency_replayed",
    "idempotency_outcome_unknown", "idempotency_result_too_large", "tools_changed",
    "decision_not_recorded", "idempotency_in_progress",
}


class SubjectKeyUnavailable(ValueError):
    pass


def hash_subject(key: bytes, workspace_id: str, subject: str) -> str:
    workspace_key = hmac.digest(key, f"x0r-subject-v1|{workspace_id}".encode(), "sha256")
    return "h:" + hmac.digest(workspace_key, subject.encode(), "sha256").hex()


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
    head = await session.scalar(
        _hashed_rows(workspace_id).with_only_columns(PolicyDecision.row_hash)
        .order_by(PolicyDecision.id.desc()).limit(1)
    )

    if head is None:
        # An empty suffix can mean a new chain, a complete purge, or missing rows.
        _, _, head, _ = await _verify_chain(session, workspace_id)
    return head


async def _checkpoint(session: AsyncSession, workspace_id: str) -> DecisionAnchor | None:
    return await session.scalar(select(DecisionAnchor).where(
        DecisionAnchor.workspace_id == workspace_id, DecisionAnchor.kind == "checkpoint",
    ).order_by(DecisionAnchor.id.desc()).limit(1).execution_options(populate_existing=True))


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
    hash_subjects, days = (await session.execute(
        select(Workspace.hash_subjects, Workspace.retention_days)
        .where(Workspace.id == workspace_id)
    )).one()
    subject_key = get_settings().subject_key_bytes
    if hash_subjects and not subject_key:
        raise SubjectKeyUnavailable("Subject hashing requires X0R_SUBJECT_KEY")
    cutoff = utcnow() - timedelta(days=days) if days is not None else None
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
        if cutoff is not None and row.decided_at is not None and row.decided_at < cutoff:
            continue
        if row.decision_key is not None and await session.scalar(
            select(PolicyDecision.id).where(
                PolicyDecision.workspace_id == workspace_id,
                PolicyDecision.decision_key == row.decision_key,
            )
        ) is not None:
            continue
        if head is not None and not _HEX.fullmatch(head):
            raise ValueError("Invalid decision chain head")
        if row.decision_key is not None:
            row.policy_revision = revisions.get(row.policy_digest)
        if hash_subjects:
            if row.caller_subject is not None:
                row.caller_subject = hash_subject(subject_key, workspace_id, row.caller_subject)
            if row.reason not in _REASON_CODES:
                row.reason = "granted" if row.allowed else "custom_denial"
        elif row.caller_subject is not None:
            row.caller_subject = row.caller_subject[:200]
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
    count, legacy_rows, head, _ = await _verify_chain(session, workspace_id)
    if head is None:
        checkpoint = await _checkpoint(session, workspace_id)
        return _anchor_data(checkpoint) if checkpoint else None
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
                or type(anchor["row_count"]) is not int or anchor["row_count"] < 0
                or type(anchor["legacy_rows"]) is not int or anchor["legacy_rows"] < 0
                or not isinstance(anchor["head_hash"], str)
                or not _HEX.fullmatch(anchor["head_hash"])
                or not isinstance(anchor["signature"], str)
                or not _HEX.fullmatch(anchor["signature"])
                or not isinstance(anchor["created_at"], str)
                or anchor["kind"] not in ("genesis", "periodic", "checkpoint")
                or (anchor["row_count"] == 0 and (
                    anchor["kind"] != "checkpoint" or anchor["head_hash"] != bytes(32).hex()
                ))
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
    await lock_workspace(session, workspace_id)
    count, _, _, signed = await _verify_chain(session, workspace_id, external)
    return count, signed


def _anchor_data(anchor: DecisionAnchor) -> dict:
    return {**_fields(anchor, _ANCHOR_FIELDS), "signature": anchor.signature}


def _check_signature(anchor: dict, keys: tuple[bytes, ...], *, required: bool) -> None:
    if required and not keys:
        raise ValueError("X0R_ANCHOR_KEY is unset; cannot check anchor signature")
    data = {name: anchor[name] for name in _ANCHOR_FIELDS}
    signature = anchor["signature"]
    if keys and (not isinstance(signature, str) or not _HEX.fullmatch(signature)
                 or not any(hmac.compare_digest(_signature(data, key), signature) for key in keys)):
        raise ValueError(f"{anchor['workspace_id']}: anchor signature mismatch")


async def _verify_chain(
    session: AsyncSession, workspace_id: str, external: dict | None = None,
) -> tuple[int, int, str | None, bool]:
    keys = get_settings().anchor_verification_keys
    checkpoint = await _checkpoint(session, workspace_id)
    head = None
    count = 0
    if checkpoint is not None:
        _check_signature(_anchor_data(checkpoint), keys, required=False)
        count = checkpoint.row_count
        if count:
            head = checkpoint.head_hash

    anchor = external
    if anchor is None:
        # A periodic anchor may still cover retained rows beyond the checkpoint.
        latest = await session.scalar(
            select(DecisionAnchor).where(DecisionAnchor.workspace_id == workspace_id,
                                         DecisionAnchor.kind != "checkpoint")
            .order_by(DecisionAnchor.id.desc()).limit(1).execution_options(populate_existing=True)
        )
        if checkpoint and (latest is None or
                           (latest.id < checkpoint.id and latest.row_count <= count)):
            latest = checkpoint
        if latest is not None:
            anchor = _anchor_data(latest)
    if anchor is not None:
        _check_signature(anchor, keys, required=external is not None)
        if anchor["row_count"] < count:
            raise ValueError(f"{workspace_id}: anchor predates the last purge; export a new one")

    matched = anchor is None or (checkpoint is not None and anchor["row_count"] == count
                                 and anchor["head_hash"] == checkpoint.head_hash)
    legacy_rows = 0
    rows = await session.stream_scalars(
        select(PolicyDecision).where(PolicyDecision.workspace_id == workspace_id)
        .order_by(PolicyDecision.id).execution_options(yield_per=500, populate_existing=True)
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
            reason = ("rows missing before the first row" if head is None
                      else "previous hash mismatch")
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
    if checkpoint is not None:
        expected_legacy = checkpoint.legacy_rows
    else:
        expected_legacy = anchor["legacy_rows"] if anchor else legacy_rows
    if legacy_rows != expected_legacy:
        raise ValueError(f"{workspace_id}: legacy rows changed")
    if not matched:
        raise ValueError(f"{workspace_id}: rows missing after the anchor (head/count mismatch)")
    return count, legacy_rows, head, bool(anchor and keys)


async def purge_workspace(
    session: AsyncSession, workspace_id: str, now: datetime,
) -> tuple[int, int]:
    """Delete the expired prefix and clear expired run content. The caller commits."""
    await lock_workspace(session, workspace_id)
    days = await session.scalar(
        select(Workspace.retention_days).where(Workspace.id == workspace_id)
    )
    if days is None:
        return 0, 0
    cutoff = (now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)) - timedelta(days=days)
    workspace_rows = PolicyDecision.workspace_id == workspace_id
    first_kept = await session.scalar(select(func.min(PolicyDecision.id)).where(
        workspace_rows, PolicyDecision.created_at >= cutoff,
    ))
    prefix = [workspace_rows]
    if first_kept is not None:
        prefix.append(PolicyDecision.id < first_kept)
    deleted, hashed = (await session.execute(select(
        func.count(PolicyDecision.id), func.count(PolicyDecision.row_hash),
    ).where(*prefix))).one()

    async with session.begin_nested():
        runs = await session.execute(
            update(Run).where(
                Run.workspace_id == workspace_id, Run.created_at < cutoff,
                Run.status.in_(("succeeded", "failed", "blocked", "limit_exceeded")),
                or_(Run.input.is_not(None), Run.output.is_not(None), Run.steps.is_not(None),
                    Run.error.is_not(None)),
            ).values(input=None, output=None, steps=null(), error=None)
            .execution_options(synchronize_session="fetch")
        )
        if not deleted:
            return 0, runs.rowcount

        key = get_settings().anchor_key_bytes
        if hashed and not key:
            raise ValueError("Purging hashed decisions requires X0R_ANCHOR_KEY")
        _, legacy, _, _ = await _verify_chain(session, workspace_id)
        previous = await _checkpoint(session, workspace_id)
        count = (previous.row_count if previous else 0) + hashed
        head = await session.scalar(select(PolicyDecision.row_hash).where(
            *prefix, PolicyDecision.row_hash.is_not(None),
        ).order_by(PolicyDecision.id.desc()).limit(1))
        await session.execute(delete(PolicyDecision).where(*prefix))
        if key:
            # A legacy-only prefix leaves the chain at its initial zero seed.
            _add_anchor(session, workspace_id, count, legacy - (deleted - hashed),
                        head or bytes(32).hex(), "checkpoint", key)
        elif await session.scalar(select(DecisionAnchor.id).where(
            DecisionAnchor.workspace_id == workspace_id,
        ).limit(1)):
            raise ValueError("Updating the signed legacy row count requires X0R_ANCHOR_KEY")
    return deleted, runs.rowcount
