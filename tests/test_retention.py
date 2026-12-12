from __future__ import annotations

import asyncio
import hmac
import json
import sqlite3
from base64 import urlsafe_b64encode
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest
from conftest import _make_workspace
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from test_decision_chain import decision_db as decision_db
from test_decision_chain import invoke, post, runner
from test_decision_sink import DECISIONS, decision
from test_policy_upload import CALCULATOR_POLICY, ScriptedProvider, run, upload

from x0r_core import cli, db, decision_chain
from x0r_core.config import Settings, get_settings
from x0r_core.main import app

RETENTION = "/v1/workspace/retention"
NOW = datetime(2026, 1, 10, tzinfo=UTC)
CUTOFF = NOW - timedelta(days=1)
OLD = CUTOFF - timedelta(seconds=1)


@pytest.fixture
def subject_key(monkeypatch):
    key = bytes(range(32))
    monkeypatch.setenv("X0R_SUBJECT_KEY", urlsafe_b64encode(key).decode().rstrip("="))
    get_settings.cache_clear()
    yield key
    get_settings.cache_clear()


async def test_redaction_in_both_writers(client, monkeypatch, subject_key):
    defaults = {"retention_days": None, "hash_subjects": False}
    assert (await client.get(RETENTION)).json() == defaults
    plain = decision(caller_subject="user")
    await client.post(DECISIONS, json={"decisions": [plain]})
    settings = {"retention_days": None, "hash_subjects": True}
    assert (await client.put(RETENTION, json=settings)).json() == settings
    assert (await client.get(RETENTION)).json() == settings
    workspace = (await client.get("/v1/me")).json()["id"]
    key = hmac.digest(subject_key, f"x0r-subject-v1|{workspace}".encode(), "sha256")
    hashed = "h:" + hmac.digest(key, b"user", "sha256").hex()

    reason = "customer account 1234"
    await upload(
        client, CALCULATOR_POLICY + f'[rules.calculator]\ndeny = {{ reason = "{reason}" }}'
    )
    result = await run(
        client, monkeypatch, ScriptedProvider("calculator", {"expression": "2+2"}), caller={}
    )
    step = next(s for s in result["steps"] if s["type"] == "policy")
    assert result["status"] == "blocked"
    assert (step["caller_subject"], step["reason"]) == (hashed, "custom_denial")

    items = [
        decision(caller_subject="user", reason=reason, allowed=False),
        decision(caller_subject="other", reason="invalid_arguments", allowed=False),
    ]
    await client.post(DECISIONS, json={"decisions": items})
    await client.put(RETENTION, json=defaults)
    found = (await client.get(DECISIONS, params={"caller_subject": "user"})).json()
    assert [(r["caller_subject"], r["reason"]) for r in found] == [
        (hashed, "custom_denial"),
        (hashed, "custom_denial"),
        ("user", "granted"),
    ]
    await client.put(RETENTION, json=settings)
    await client.post(DECISIONS, json={"decisions": [decision(caller_subject="user")]})
    found = (await client.get(DECISIONS, params={"caller_subject": "user"})).json()
    assert found[0]["caller_subject"] == hashed
    other = (await client.get(DECISIONS, params={"caller_subject": "other"})).json()
    assert len(other) == 1 and other[0]["reason"] == "invalid_arguments"
    async with db.get_session_factory()() as session:
        assert (await decision_chain.verify_workspace(session, workspace))[0] == 5


async def test_settings_require_workspace_key(anon_client):
    assert (await anon_client.get(RETENTION)).status_code == 401
    payload = {"retention_days": None, "hash_subjects": True}
    assert (await anon_client.put(RETENTION, json=payload)).status_code == 401


async def test_missing_subject_key(client, monkeypatch, subject_key):
    payload = {"retention_days": None, "hash_subjects": True}
    assert (await client.put(RETENTION, json=payload)).status_code == 200
    monkeypatch.delenv("X0R_SUBJECT_KEY")
    get_settings.cache_clear()
    response = await client.put(RETENTION, json={**payload, "retention_days": 1})
    assert response.status_code == 422 and "X0R_SUBJECT_KEY" in response.json()["detail"]
    assert (await client.get(RETENTION)).json() == payload
    response = await client.post(DECISIONS, json={"decisions": [decision(caller_subject=None)]})
    assert response.status_code == 503 and "X0R_SUBJECT_KEY" in response.json()["detail"]
    assert (await client.get(DECISIONS)).json() == []


@pytest.mark.parametrize("encoded", ["!" * 44, urlsafe_b64encode(b"s" * 31).decode()])
def test_invalid_subject_key(encoded):
    with pytest.raises(ValidationError, match="X0R_SUBJECT_KEY") as error:
        Settings(subject_key=encoded)
    assert encoded not in str(error.value)


async def test_long_subject_lookup(client, subject_key):
    subject = "a" * 200 + "b"
    for hashing in (False, True):
        payload = {"retention_days": None, "hash_subjects": hashing}
        assert (await client.put(RETENTION, json=payload)).status_code == 200
        item = decision(caller_subject=subject)
        response = await client.post(DECISIONS, json={"decisions": [item]})
        assert response.json()["stored"] == 1
    rows = (await client.get(DECISIONS, params={"caller_subject": subject})).json()
    assert len(rows) == 2
    assert rows[0]["caller_subject"].startswith("h:") and rows[1]["caller_subject"] == subject[:200]
    rows = (await client.get(DECISIONS, params={"caller_subject": subject[:200] + "c"})).json()
    assert [row["caller_subject"] for row in rows] == [subject[:200]]


async def test_settings_limits(client):
    for days in (0, 3651, True, 1.5):
        response = await client.put(RETENTION, json={"retention_days": days, "hash_subjects": True})
        assert response.status_code == 422
    for days in (1, 3650, None):
        payload = {"retention_days": days, "hash_subjects": False}
        assert (await client.put(RETENTION, json=payload)).json() == payload


@pytest.fixture
def history(decision_db, monkeypatch):
    path, workspace, headers = decision_db
    monkeypatch.setattr(cli, "utcnow", lambda: NOW)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE workspaces SET retention_days = 1 WHERE id = ?", (workspace,))
        for name, date in (("expired", OLD), ("kept", CUTOFF)):
            conn.execute(
                "INSERT INTO runs (id, workspace_id, status, input, output, steps, prompt_tokens, "
                "completion_tokens, latency_ms, created_at) VALUES (?, ?, 'succeeded', 'prompt', "
                "'result', '[1]', 10, 5, 20, ?)",
                (
                    name,
                    workspace,
                    date.replace(tzinfo=None).isoformat(" ", timespec="microseconds"),
                ),
            )

    def append(date, n=1):
        monkeypatch.setattr(decision_chain, "utcnow", lambda: date)
        post(headers, *(decision(decided_at=date.isoformat()) for _ in range(n)))

    return path, workspace, append


def test_purge_prefix_then_append(history, tmp_path, monkeypatch):
    path, ws, append = history
    append(OLD)
    exported = tmp_path / "external.json"
    assert invoke("anchor-log", ws, "--out", str(exported)).exit_code == 0
    append(OLD)
    append(CUTOFF)
    append(OLD)  # Out of timestamp order. Keep it until the preceding decision expires.
    with closing(sqlite3.connect(path)) as conn:
        boundary = conn.execute("SELECT row_hash FROM policy_decisions WHERE id = 2").fetchone()[0]
    result = invoke("purge-log", ws)
    assert result.exit_code == 0, result.output
    assert "2 decision(s) deleted, 1 run(s) redacted" in result.output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT id FROM policy_decisions ORDER BY id").fetchall() == [
            (3,),
            (4,),
        ]
        assert conn.execute(
            "SELECT input, output, steps, prompt_tokens FROM runs ORDER BY id"
        ).fetchall() == [
            (None, None, None, 10),
            ("prompt", "result", "[1]", 10),
        ]
        assert conn.execute(
            "SELECT row_count, legacy_rows, head_hash FROM decision_anchors WHERE kind='checkpoint'"
        ).fetchone() == (2, 0, boundary)
    result = invoke("verify-log", ws, "--anchor", str(exported))
    assert (
        result.exit_code == 1
        and "anchor predates the last purge; export a new one" in result.output
    )
    assert "4 hashed row(s), anchor verified" in invoke("verify-log", ws).output
    assert "0 decision(s) deleted, 0 run(s) redacted" in invoke("purge-log", ws).output
    append(NOW)
    assert "5 hashed row(s), anchor verified" in invoke("verify-log", ws).output

    # Advance the cutoff past every row. Export and append from the empty suffix.
    monkeypatch.setattr(cli, "utcnow", lambda: NOW + timedelta(days=2))
    assert "3 decision(s) deleted" in invoke("purge-log", ws).output
    assert invoke("anchor-log", ws, "--out", str(exported)).exit_code == 0
    assert json.loads(exported.read_text())["row_count"] == 5
    append(NOW + timedelta(days=2))
    assert (
        "6 hashed row(s), anchor verified"
        in invoke("verify-log", ws, "--anchor", str(exported)).output
    )


def test_purge_all_uses_each_workspace_retention(history, decision_db):
    _, ws, append = history
    _, _, headers = decision_db
    other, key = asyncio.run(_make_workspace())
    append(OLD)
    post({"Authorization": f"Bearer {key}"}, decision())
    result = runner.invoke(cli.app, ["purge-log"])
    assert result.exit_code == 0, result.output
    assert f"{ws}: 1 decision(s) deleted, 1 run(s) redacted" in result.output
    assert f"{other}: 0 decision(s) deleted, 0 run(s) redacted" in result.output
    assert "1 hashed row(s), anchor verified" in invoke("verify-log", other).output

    async def read_run():
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.get("/v1/runs/expired", headers=headers)

    response = asyncio.run(read_run())
    assert response.status_code == 200, response.text
    run = response.json()
    assert run["input"] is run["output"] is run["steps"] is None
    assert run["id"] == "expired" and run["prompt_tokens"] == 10


def test_retry_after_purge(history, decision_db, monkeypatch):
    path, ws, _ = history
    _, _, headers = decision_db
    expired = decision(decided_at=OLD.isoformat())
    monkeypatch.setattr(decision_chain, "utcnow", lambda: OLD)
    assert post(headers, expired) == {"stored": 1, "duplicates": 0}
    assert "1 decision(s) deleted" in invoke("purge-log", ws).output
    monkeypatch.setattr(decision_chain, "utcnow", lambda: NOW)
    boundary = decision(decided_at=CUTOFF.isoformat())
    assert post(headers, expired, boundary) == {"stored": 1, "duplicates": 1}
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT decision_key FROM policy_decisions").fetchall() == [
            (boundary["decision_id"],)
        ]


def test_purge_only_finished_runs(history):
    path, ws, _ = history
    with closing(sqlite3.connect(path)) as conn, conn:
        for status in ("pending", "running", "failed"):
            conn.execute(
                "INSERT INTO runs (id, workspace_id, status, error, created_at, "
                "prompt_tokens, completion_tokens, latency_ms) "
                "SELECT ?, workspace_id, ?, 'details', created_at, 0, 0, 0 "
                "FROM runs WHERE id='expired'", (status, status),
            )
        conn.execute("UPDATE runs SET input='prompt' WHERE status IN ('pending', 'running')")
    assert "2 run(s) redacted" in invoke("purge-log", ws).output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "SELECT status, input, error FROM runs WHERE id IN ('failed', 'pending', 'running') "
            "ORDER BY id"
        ).fetchall() == [
            ("failed", None, None),
            ("pending", "prompt", "details"),
            ("running", "prompt", "details"),
        ]


def test_purge_continues_after_broken_workspace(history, decision_db, monkeypatch):
    path, ws, _ = history
    other, key = asyncio.run(_make_workspace())
    broken, healthy = sorted((ws, other))
    monkeypatch.setattr(decision_chain, "utcnow", lambda: OLD)
    for headers in (decision_db[2], {"Authorization": f"Bearer {key}"}):
        post(headers, decision(decided_at=OLD.isoformat()))
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE workspaces SET retention_days=1")
        conn.execute("UPDATE runs SET workspace_id=?", (broken,))
        conn.execute("UPDATE policy_decisions SET reason='changed' WHERE workspace_id=?", (broken,))
    result = runner.invoke(cli.app, ["purge-log"])
    assert result.exit_code == 1
    assert f"{broken}: broken row" in result.output
    assert f"{healthy}: 1 decision(s) deleted" in result.output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT workspace_id FROM policy_decisions").fetchall() == [(broken,)]
        assert conn.execute("SELECT input FROM runs WHERE id='expired'").fetchone() == ("prompt",)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("UPDATE policy_decisions SET reason='changed'", "row hash mismatch"),
        ("DELETE FROM policy_decisions", "rows missing after the anchor"),
        (
            "UPDATE decision_anchors SET signature=head_hash WHERE kind='checkpoint'",
            "signature mismatch",
        ),
        (
            "DELETE FROM decision_anchors WHERE kind='checkpoint'",
            "rows missing before the first row",
        ),
    ],
)
def test_purge_keeps_tampering_detectable(history, change, message):
    path, ws, append = history
    append(OLD)
    append(CUTOFF)
    assert invoke("anchor-log", ws).exit_code == 0
    assert invoke("purge-log", ws).exit_code == 0
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(change)
    result = invoke("verify-log", ws)
    assert result.exit_code == 1 and message in result.output


def test_checkpoint_uses_previous_verification_keys(history, monkeypatch):
    _, ws, append = history
    append(OLD, 2)
    append(NOW)
    assert invoke("purge-log", ws).exit_code == 0
    previous = get_settings().anchor_key.get_secret_value()
    monkeypatch.setenv("X0R_ANCHOR_KEY", urlsafe_b64encode(b"z" * 32).decode())
    monkeypatch.setenv("X0R_ANCHOR_PREVIOUS_KEYS", previous)
    get_settings.cache_clear()
    assert invoke("anchor-log", ws).exit_code == 0
    assert invoke("verify-log", ws).exit_code == 0
    monkeypatch.delenv("X0R_ANCHOR_PREVIOUS_KEYS")
    get_settings.cache_clear()
    assert "anchor signature mismatch" in invoke("verify-log", ws).output


def test_interrupted_purge_rolls_back(history):
    path, ws, append = history
    append(OLD)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "CREATE TRIGGER interrupt BEFORE INSERT ON decision_anchors "
            "WHEN NEW.kind='checkpoint' BEGIN SELECT RAISE(ABORT, 'interrupted'); END"
        )
    result = invoke("purge-log", ws)
    assert result.exit_code == 1 and "interrupted" in result.output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT count(*) FROM policy_decisions").fetchone() == (1,)
        assert conn.execute(
            "SELECT input, output, steps FROM runs WHERE id='expired'"
        ).fetchone() == (
            "prompt",
            "result",
            "[1]",
        )
    assert "1 hashed row(s), anchor verified" in invoke("verify-log", ws).output


def test_purge_forever_and_without_key(history, monkeypatch):
    path, ws, append = history
    append(OLD)
    monkeypatch.setenv("X0R_ANCHOR_KEY", "")
    get_settings.cache_clear()
    result = invoke("purge-log", ws)
    assert result.exit_code == 1 and "requires X0R_ANCHOR_KEY" in result.output
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE workspaces SET retention_days = NULL")
    assert "0 decision(s) deleted, 0 run(s) redacted" in invoke("purge-log", ws).output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT count(*) FROM policy_decisions").fetchone() == (1,)
        assert conn.execute("SELECT input FROM runs WHERE id='expired'").fetchone() == ("prompt",)


@pytest.mark.parametrize("hashed_suffix", [False, True])
def test_purge_only_legacy_prefix(history, tmp_path, hashed_suffix):
    path, ws, append = history
    with closing(sqlite3.connect(path)) as conn, conn:
        for day in ("2026-01-01", "2026-01-10"):
            conn.execute(
                "INSERT INTO policy_decisions "
                "(workspace_id, tool, allowed, reason, policy_version, created_at) "
                "VALUES (?, 'calculator', 1, 'granted', '3', ?)",
                (ws, day),
            )
    if hashed_suffix:
        append(NOW)
    assert "1 decision(s) deleted" in invoke("purge-log", ws).output
    if not hashed_suffix:
        exported = tmp_path / "checkpoint.json"
        result = invoke("anchor-log", ws, "--out", str(exported))
        assert result.exit_code == 0, result.output
        anchor = json.loads(exported.read_text())
        assert (anchor["kind"], anchor["row_count"], anchor["legacy_rows"]) == ("checkpoint", 0, 1)
        verified = invoke("verify-log", ws, "--anchor", str(exported))
        assert verified.exit_code == 0 and "0 hashed row(s), anchor verified" in verified.output
        append(NOW)
    assert "1 hashed row(s), anchor verified" in invoke("verify-log", ws).output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "SELECT row_count, legacy_rows FROM decision_anchors WHERE kind='checkpoint'"
        ).fetchone() == (0, 1)


def test_upgrade_existing_run_columns(history):
    path, ws, append = history
    append(OLD)
    # Recreate the three NOT NULL columns from the previous release, with data.
    with closing(sqlite3.connect(path)) as conn, conn:
        for name, kind in (("input", "TEXT"), ("output", "TEXT"), ("steps", "JSON")):
            conn.execute(f"ALTER TABLE runs ADD COLUMN old_{name} {kind} NOT NULL DEFAULT ''")
            conn.execute(f"UPDATE runs SET old_{name} = {name}")
            conn.execute(f"ALTER TABLE runs DROP COLUMN {name}")
            conn.execute(f"ALTER TABLE runs RENAME COLUMN old_{name} TO {name}")
        for name in ("retention_days", "hash_subjects"):
            conn.execute(f"ALTER TABLE workspaces DROP COLUMN {name}")
    asyncio.run(db.init_db())
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute(
            "SELECT retention_days, hash_subjects FROM workspaces"
        ).fetchone() == (None, 0)
        conn.execute("UPDATE workspaces SET retention_days = 1")
    assert "1 decision(s) deleted, 1 run(s) redacted" in invoke("purge-log", ws).output
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT input, output, steps FROM runs WHERE id='kept'").fetchone() == (
            "prompt",
            "result",
            "[1]",
        )
