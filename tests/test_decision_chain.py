from __future__ import annotations

import asyncio
import json
import sqlite3
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest
from conftest import _make_workspace
from httpx import ASGITransport, AsyncClient, Request, Response
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool
from test_decision_sink import DECISIONS, decision
from typer.testing import CliRunner

from x0r_core import db
from x0r_core.cli import app as cli
from x0r_core.config import get_settings
from x0r_core.decision_chain import decision_hash
from x0r_core.main import app
from x0r_core.models import PolicyDecision

runner = CliRunner()


@pytest.fixture
def decision_db(tmp_path, monkeypatch):
    path = tmp_path / "decisions.db"
    monkeypatch.setenv("X0R_DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("X0R_ANCHOR_KEY", urlsafe_b64encode(bytes(range(32))).decode().rstrip("="))
    monkeypatch.delenv("X0R_ANCHOR_PREVIOUS_KEYS", raising=False)
    monkeypatch.delenv("X0R_ANCHOR_WEBHOOK_URL", raising=False)
    get_settings.cache_clear()

    async def setup():
        await db.init_db()
        try:
            return await _make_workspace()
        finally:
            await db.dispose_db()

    workspace, key = asyncio.run(setup())
    yield path, workspace, {"Authorization": f"Bearer {key}"}
    asyncio.run(db.dispose_db())
    get_settings.cache_clear()


def invoke(command, workspace, *options):
    return runner.invoke(cli, [command, "--workspace", workspace, *options])


def request(headers, path, payload):
    async def send():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers=headers,
        ) as client:
            return await client.post(path, json=payload)

    return asyncio.run(send())


def post(headers, *items):
    response = request(headers, DECISIONS, {"decisions": items})
    assert response.status_code == 200, response.text
    return response.json()


def test_chain_with_legacy_rows_and_replay(decision_db, tmp_path):
    path, workspace, headers = decision_db
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("ALTER TABLE policy_decisions DROP COLUMN prev_hash")
        conn.execute("ALTER TABLE policy_decisions DROP COLUMN row_hash")
        conn.execute("DROP TABLE decision_anchors")
        conn.execute(
            "INSERT INTO policy_decisions "
            "(workspace_id, tool, allowed, reason, policy_version, created_at) "
            "VALUES (?, 'calculator', 1, 'legacy', '3', CURRENT_TIMESTAMP)", (workspace,),
        )
    async def upgrade():
        await db.init_db()
        await db.dispose_db()

    asyncio.run(upgrade())
    items = [decision(reason="granted ☃"), decision()]
    assert post(headers, *items) == {"stored": 2, "duplicates": 0}
    assert post(headers, *items) == {"stored": 0, "duplicates": 2}
    with closing(sqlite3.connect(path)) as conn:
        anchors = conn.execute("SELECT kind, row_count, legacy_rows FROM decision_anchors")
        assert anchors.fetchall() == [("genesis", 1, 1)]
    output = tmp_path / "anchor.json"
    result = invoke("anchor-log", workspace, "--out", str(output))
    assert result.exit_code == 0, result.output
    anchor = json.loads(output.read_text())
    assert (anchor["row_count"], anchor["legacy_rows"]) == (2, 1)
    result = invoke("verify-log", workspace, "--anchor", str(output))
    assert result.exit_code == 0, result.output
    assert "2 hashed row(s), anchor verified" in result.output


def test_insert_before_genesis(decision_db):
    path, workspace, headers = decision_db
    post(headers, decision())
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "INSERT INTO policy_decisions "
            "(id, workspace_id, tool, allowed, reason, policy_version, created_at) "
            "VALUES (0, ?, 'calculator', 1, 'legacy', '3', CURRENT_TIMESTAMP)", (workspace,),
        )
    for command in ("verify-log", "anchor-log"):
        result = invoke(command, workspace)
        assert result.exit_code == 1, result.output
        assert "legacy rows changed" in result.output


def test_anchor_webhook_failure(decision_db, tmp_path, monkeypatch, caplog):
    path, workspace, headers = decision_db
    webhook = "https://example.org/anchors"
    attempts = []
    post_request = AsyncClient.post

    async def fail_webhook(client, url, **kwargs):
        if url == webhook:
            attempts.append(kwargs["json"])
            return Response(503, request=Request("POST", url))
        return await post_request(client, url, **kwargs)

    monkeypatch.setattr(AsyncClient, "post", fail_webhook)
    monkeypatch.setenv("X0R_ANCHOR_WEBHOOK_URL", webhook)
    get_settings.cache_clear()
    assert post(headers, decision())["stored"] == 1
    assert f"Decision anchor webhook failed for {workspace}" in caplog.text

    output = tmp_path / "anchor.json"
    result = invoke("anchor-log", workspace, "--out", str(output))
    assert result.exit_code == 1, result.output
    assert f"Webhook delivery failed for {workspace}" in result.output
    assert "saved in the database" in result.output
    assert [anchor["kind"] for anchor in attempts] == ["genesis", "periodic"]
    assert json.loads(output.read_text()) == attempts[1]
    with closing(sqlite3.connect(path)) as conn:
        saved = conn.execute("SELECT signature FROM decision_anchors WHERE kind = 'periodic'")
        assert saved.fetchone() == (attempts[1]["signature"],)


def test_anchor_key_rotation(decision_db, tmp_path, monkeypatch):
    _, workspace, headers = decision_db
    post(headers, decision())
    output = tmp_path / "before-rotation.json"
    assert invoke("anchor-log", workspace, "--out", str(output)).exit_code == 0
    old_key = get_settings().anchor_key.get_secret_value()
    other_key = urlsafe_b64encode(b"x" * 32).decode()
    monkeypatch.setenv("X0R_ANCHOR_KEY", urlsafe_b64encode(b"y" * 32).decode())
    monkeypatch.setenv("X0R_ANCHOR_PREVIOUS_KEYS", f"{other_key}, {old_key}")
    get_settings.cache_clear()
    result = invoke("verify-log", workspace, "--anchor", str(output))
    assert result.exit_code == 0, result.output
    result = invoke("anchor-log", workspace)
    assert result.exit_code == 0, result.output

    monkeypatch.delenv("X0R_ANCHOR_PREVIOUS_KEYS")
    get_settings.cache_clear()
    result = invoke("verify-log", workspace)
    assert result.exit_code == 0, result.output
    result = invoke("verify-log", workspace, "--anchor", str(output))
    assert result.exit_code == 1, result.output
    assert "anchor signature mismatch" in result.output


@pytest.mark.parametrize(("change", "message"), [
    ("UPDATE policy_decisions SET reason = 'edited' WHERE id = 2",
     "broken row 2: row hash mismatch"),
    ("DELETE FROM policy_decisions WHERE id = 2",
     "broken row 3: previous hash mismatch"),
    ("UPDATE policy_decisions SET id = 4 WHERE id = 2",
     "broken row 3: previous hash mismatch"),
    ("DELETE FROM policy_decisions WHERE id >= 2",
     "rows missing after the anchor"),
    ("UPDATE policy_decisions SET row_hash = NULL, prev_hash = NULL WHERE id = 2",
     "broken row 2: unhashed row after genesis"),
    ("UPDATE decision_anchors SET signature = head_hash WHERE kind = 'periodic'",
     "anchor signature mismatch"),
    ("UPDATE decision_anchors SET legacy_rows = 1 WHERE kind = 'periodic'",
     "anchor signature mismatch"),
])
def test_verify_rejects_tampering(decision_db, change, message):
    path, workspace, headers = decision_db
    post(headers, *(decision() for _ in range(3)))
    result = invoke("anchor-log", workspace)
    assert result.exit_code == 0, result.output
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(change)
    result = invoke("verify-log", workspace)
    assert result.exit_code == 1, result.output
    assert message in result.output


def test_external_anchor_catches_rewritten_chain(decision_db, tmp_path):
    path, workspace, headers = decision_db
    post(headers, decision(), decision())
    exported = tmp_path / "anchor.json"
    result = invoke("anchor-log", workspace, "--out", str(exported))
    assert result.exit_code == 0, result.output

    async def rewrite():
        async with db.get_session_factory()() as session:
            head = None
            for row_id in (1, 2):
                row = await session.get(PolicyDecision, row_id)
                row.reason = "rewritten"
                row.prev_hash = head
                row.row_hash = head = decision_hash(row, head)
            await session.commit()
        await db.dispose_db()

    asyncio.run(rewrite())
    result = invoke("verify-log", workspace)
    assert result.exit_code == 1
    assert "rows missing after the anchor" in result.output
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DELETE FROM decision_anchors")
    result = invoke("verify-log", workspace, "--anchor", str(exported))
    assert result.exit_code == 1
    assert "rows missing after the anchor" in result.output


def test_chain_without_anchor_key(decision_db, monkeypatch):
    path, workspace, headers = decision_db
    monkeypatch.setenv("X0R_ANCHOR_KEY", "")
    get_settings.cache_clear()
    post(headers, decision(), decision())
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT count(*) FROM decision_anchors").fetchone() == (0,)
    result = invoke("verify-log", workspace)
    assert result.exit_code == 0, result.output
    assert "X0R_ANCHOR_KEY is unset" in result.output
    assert "2 hashed row(s), no verified anchor" in result.output


def test_concurrent_decision_writers(decision_db, monkeypatch):
    path, workspace, headers = decision_db
    engine = create_async_engine(f"sqlite+aiosqlite:///{path}", poolclass=NullPool)
    monkeypatch.setattr(db, "_engine", engine)
    db.get_session_factory()

    response = request(headers, "/v1/agents", {
        "name": "support", "system_prompt": "Answer questions", "tools": ["knowledge_search"],
    })
    assert response.status_code == 201, response.text
    agent = response.json()["id"]
    start = Barrier(6)
    item = decision()

    def write(index):
        start.wait(timeout=10)
        if index % 2:
            assert post(headers, item, decision())["stored"] >= 1
        else:
            response = request(
                headers, f"/v1/agents/{agent}/run", {"input": "warranty?"},
            )
            assert response.status_code == 200, response.text

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(write, range(6)))
    result = invoke("verify-log", workspace)
    assert result.exit_code == 0, result.output
    assert "7 hashed row(s), anchor verified" in result.output
