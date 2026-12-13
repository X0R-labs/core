"""Bind decisions to the owner of the authenticated LiteLLM key."""
import json

import pytest
from fastapi import HTTPException
from x0r_guard import Caller
from x0r_guard.identity import sign_caller

pytest.importorskip("litellm")

from litellm import ModelResponse  # noqa: E402
from litellm.proxy._types import UserAPIKeyAuth  # noqa: E402
from test_litellm_guardrail import (  # noqa: E402
    ROOT,
    checked_reply,
    guardrail_setup,  # noqa: F401
    records,
    tool_spec,
)
from test_sdk_wrapper import _call, _reply  # noqa: E402

from x0r_core.connectors.litellm import X0RGuardrail  # noqa: E402


def signed(subject, **attributes):
    return sign_caller(Caller(subject, attributes), key_id="test", secret=ROOT, audience="litellm")


async def test_key_owner_and_attributes_are_snapshotted(setup):
    guard = X0RGuardrail(on_denied="remove")
    key = UserAPIKeyAuth(metadata={
        "x0r_owner": "alice", "x0r_attributes": {"orders": ["A"], "role": "staff"},
    })
    request = {"tools": [tool_spec("lookup", {"order": {"type": "string"}}), tool_spec("view")]}
    await guard.async_pre_call_hook(key, None, request, "acompletion")
    key.metadata["x0r_attributes"]["orders"].append("B")
    request["proxy_server_request"]["headers"] = {"X-X0R-Caller": signed("other")}
    response = ModelResponse(**_reply(
        _call("lookup", {"order": "A"}, "own"), _call("lookup", {"order": "B"}, "other"),
        _call("view", {}, "staff"),
    ))
    await guard.async_post_call_success_hook(json.loads(json.dumps(request)), None, response)
    assert [call.id for call in response.choices[0].message.tool_calls] == ["own", "staff"]
    assert [(r["caller_subject"], r["reason"]) for r in records(setup[1])] == [
        ("alice", "granted"), ("alice", "rule_caller_owns"), ("alice", "granted"),
    ]


async def test_matching_subject_uses_signed_attributes(setup):
    key = UserAPIKeyAuth(metadata={"x0r_owner": "alice"})
    await checked_reply(
        X0RGuardrail(require_key_owner=True), _call("view", {}), key=key,
        token=signed("alice", role="staff"),
    )
    decision, = records(setup[1])
    assert (decision["caller_subject"], decision["allowed"]) == ("alice", True)


@pytest.mark.parametrize("call_type", ["acompletion", "aembedding"])
async def test_mismatch_refused_before_forwarding(setup, call_type, caplog):
    digest = "0123456789abcdef" * 4
    key = UserAPIKeyAuth(token=digest, metadata={"x0r_owner": "alice"})
    token = signed("other")
    request = {"proxy_server_request": {"headers": {"X-X0R-Caller": token}}}
    with pytest.raises(HTTPException) as raised:
        await X0RGuardrail().async_pre_call_hook(key, None, request, call_type)
    assert raised.value.status_code == 403
    assert raised.value.detail == "caller does not match the key owner"
    assert digest[:12] in caplog.text and digest not in caplog.text
    assert token not in caplog.text
    assert not setup[1].exists()


@pytest.mark.parametrize("token", ["", "invalid"])
async def test_invalid_token_cannot_fall_back_to_owner(setup, caplog, token):
    key = UserAPIKeyAuth(token="sk-secret", key_alias="orders-key", metadata={"x0r_owner": "alice"})
    with pytest.raises(HTTPException) as raised:
        await checked_reply(X0RGuardrail(), _call("view", {}), key=key, token=token)
    assert raised.value.status_code == 403
    assert "orders-key" in caplog.text and "sk-secret" not in caplog.text
    assert not setup[1].exists()


@pytest.mark.parametrize("metadata", [
    {"x0r_owner": None}, {"x0r_owner": 123}, {"x0r_owner": " "}, {"x0r_owner": "a" * 201},
    {"x0r_owner": "bad\nsubject"}, {"x0r_owner": "alice", "x0r_attributes": None},
    {"x0r_owner": "alice", "x0r_attributes": {"orders": [1]}},
    {"x0r_owner": "alice", "x0r_attributes": {"orders": ["A"] * 101}},
])
async def test_bad_key_metadata_refused(setup, metadata):
    key = UserAPIKeyAuth(metadata=metadata)
    with pytest.raises(HTTPException) as raised:
        await checked_reply(X0RGuardrail(), _call("view", {}), key=key)
    assert raised.value.status_code == 403
    assert not setup[1].exists()


@pytest.mark.parametrize("call_type", ["acompletion", "aembedding"])
async def test_owner_required_even_with_valid_header(setup, monkeypatch, call_type):
    monkeypatch.setenv("X0R_REQUIRE_KEY_OWNER", "true")
    headers = {"x-x0r-caller": signed("alice")}
    request = {"proxy_server_request": {"headers": headers}, "metadata": {"x0r_owner": "alice"}}
    with pytest.raises(HTTPException) as raised:
        await X0RGuardrail().async_pre_call_hook(UserAPIKeyAuth(), None, request, call_type)
    assert raised.value.status_code == 403
    assert not setup[1].exists()


def test_invalid_owner_requirement_fails_at_startup(setup, monkeypatch):
    monkeypatch.setenv("X0R_REQUIRE_KEY_OWNER", "treu")
    with pytest.raises(ValueError, match="X0R_REQUIRE_KEY_OWNER"):
        X0RGuardrail()


@pytest.mark.parametrize("subject", ["alice", None])
async def test_ownerless_key_keeps_optional_caller(setup, monkeypatch, subject):
    monkeypatch.setenv("X0R_REQUIRE_KEY_OWNER", "true")
    key = UserAPIKeyAuth(user_id="gateway-user", team_id="support")
    token = signed(subject) if subject else None
    await checked_reply(
        X0RGuardrail(require_key_owner=False), _call("refund", {"amount": 2}), key=key, token=token,
    )
    assert records(setup[1])[0]["caller_subject"] == subject
