"""Run the support agent and Core decision log together in an isolated worker."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from base64 import urlsafe_b64encode
from dataclasses import asdict
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from secrets import token_bytes
from types import SimpleNamespace

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from x0r_guard import Caller, Policy, ToolCallDenied, audience_key, sign_caller, verify_caller, wrap

from .api.v1 import post_policy_decisions
from .db import dispose_db, get_session_factory, init_db
from .decision_chain import read_anchors, verify_workspace, write_anchor
from .models import PolicyDecision, Workspace
from .schemas import PolicyDecisionsIn

REQUESTS = (
    ("Look up A-1", "lookup_order", {"order_id": "A-1"}, "granted"),
    ("Look up B-9", "lookup_order", {"order_id": "B-9"}, "rule_caller_owns"),
    ("Refund A-1 for 20", "refund_order", {"order_id": "A-1", "amount": 20}, "granted"),
    ("Refund A-2 for 500", "refund_order", {"order_id": "A-2", "amount": 500}, "rule_max"),
)


def run_isolated(as_json: bool) -> int:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("X0R_")}
    env.update(
        X0R_PROVIDER="mock", X0R_DATABASE_URL="sqlite+aiosqlite:///story.db",
        X0R_ANCHOR_KEY=urlsafe_b64encode(token_bytes(32)).decode("ascii"),
    )
    # -E and -P ignore PYTHON* settings and the working directory, but keep user-site
    # packages so a per-user install still works.
    command = [sys.executable, "-E", "-P", "-B", "-m", "x0r_core.story_demo"]
    if as_json:
        command.append("--json")
    try:
        with tempfile.TemporaryDirectory(prefix="x0r-story-demo-") as directory:
            return subprocess.run(command, cwd=directory, env=env, check=False).returncode
    except OSError as exc:
        print(f"story-demo: could not start: {exc}", file=sys.stderr)
        return 1


def _support_example():
    package = Path(__file__).resolve().parent
    examples = package / "_story_examples"
    if not examples.is_dir():
        examples = package.parents[1] / "examples"  # Editable install.
    spec = spec_from_file_location("sdk_wrapper_example", examples / "sdk_wrapper.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load the SDK wrapper example")
    example = module_from_spec(spec)
    spec.loader.exec_module(example)
    return example, examples / "policy.toml"


def _verified_caller() -> Caller:
    identity = Caller("user-42", {"orders": ("A-1", "A-2")})
    secret = token_bytes(32)
    audience = "story-demo"
    token = sign_caller(identity, key_id="demo", secret=secret, audience=audience)
    caller = verify_caller(token, keys={"demo": audience_key(secret, audience)}, audience=audience)
    if caller != identity:
        raise RuntimeError("Unexpected caller identity")
    return caller


async def _run_calls(session: AsyncSession, workspace: Workspace, caller: Caller) -> list[dict]:
    example, policy_path = _support_example()
    records, proposals, entries = [], [], []

    def create(*, messages, **kwargs):
        proposal = example.fake_call(messages[-1]["content"])
        if isinstance(proposal, str):
            raise RuntimeError(f"Expected a model tool call, got: {proposal}")
        proposals.append(proposal)
        name, arguments = proposal
        return {"choices": [{"message": {"tool_calls": [{
            "id": f"call_{len(proposals)}", "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments)},
        }]}}]}

    def lookup_order(order_id):
        entries.append(("lookup_order", {"order_id": order_id}))

    def refund_order(order_id, amount):
        entries.append(("refund_order", {"order_id": order_id, "amount": amount}))

    handlers = {"lookup_order": lookup_order, "refund_order": refund_order}
    inner = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    policy = Policy.from_file(policy_path, on_decision=records.append)
    client = wrap(inner, policy, caller=caller)
    cases = []
    for index, (prompt, tool, arguments, reason) in enumerate(REQUESTS, start=1):
        before = len(entries)
        try:
            reply = client.chat.completions.create(
                messages=[{"role": "user", "content": prompt}], tools=example.TOOLS,
            )
        except ToolCallDenied as denied:
            reply = denied.response

        allowed = reason == "granted"
        if len(records) != index or len(proposals) != index or proposals[-1] != (tool, arguments):
            raise RuntimeError(f"Expected one proposal and decision for {prompt}")
        record = records[-1]
        if (record.tool, record.allowed, record.reason, record.caller_subject) != (
            tool, allowed, reason, caller.subject,
        ):
            raise RuntimeError(f"Unexpected decision for {prompt}: {record.reason}")

        payload = PolicyDecisionsIn(decisions=[asdict(record)])
        stored = await post_policy_decisions(payload, session, workspace)
        if stored.stored != 1:
            raise RuntimeError(f"Could not store the decision for {prompt}")
        for call in reply["choices"][0]["message"]["tool_calls"] or []:
            function = call["function"]
            handlers[function["name"]](**json.loads(function["arguments"]))
        if entries[before:] != ([(tool, arguments)] if allowed else []):
            raise RuntimeError(f"Unexpected tool execution for {prompt}")
        cases.append({"tool": tool, **arguments, "allowed": record.allowed,
                      "reason": record.reason, "handler_calls": len(entries) - before})
    return cases


async def _check_log(session: AsyncSession, workspace_id: str, count: int) -> int:
    anchor = await write_anchor(session, workspace_id)
    if anchor is None or anchor["row_count"] != count:
        raise RuntimeError("Expected a signed anchor covering all four decisions")
    await session.commit()
    path = Path("anchor.json")
    path.write_text(json.dumps(anchor, indent=2) + "\n", encoding="utf-8")
    external = read_anchors(json.loads(path.read_text(encoding="utf-8")))[workspace_id]
    if await verify_workspace(session, workspace_id, external) != (count, True):
        raise RuntimeError("Expected all decisions and the signed anchor to verify")
    await session.commit()

    row_id = await session.scalar(select(PolicyDecision.id).where(
        PolicyDecision.workspace_id == workspace_id, PolicyDecision.allowed.is_(False),
    ).order_by(PolicyDecision.id).limit(1))
    if row_id is None:
        raise RuntimeError("Expected a denied row to tamper with")
    await session.execute(text("UPDATE policy_decisions SET allowed = 1 WHERE id = :id"),
                          {"id": row_id})
    await session.commit()
    try:
        await verify_workspace(session, workspace_id, external)
    except ValueError as exc:
        if str(exc) != f"{workspace_id}: broken row {row_id}: row hash mismatch":
            raise
        return row_id
    raise RuntimeError("Verification accepted the tampered log")


async def demonstrate() -> dict:
    caller = _verified_caller()
    try:
        await init_db()
        async with get_session_factory()() as session:
            workspace = Workspace(name="Support story demo", plan="demo")
            session.add(workspace)
            await session.commit()
            calls = await _run_calls(session, workspace, caller)
            row_id = await _check_log(session, workspace.id, len(calls))
    finally:
        await dispose_db()
    return {
        "caller": caller.subject,
        "caller_verified": True,
        "calls": calls,
        "log": {"decisions": len(calls), "verified": True, "anchor_verified": True,
                "tampered_row": row_id},
    }


def _print_summary(report: dict) -> None:
    reasons = {"granted": "policy granted", "rule_caller_owns": "caller does not own order",
               "rule_max": "refund exceeds 50"}
    print(f"Support agent for {report['caller']} (signed caller token verified)")
    print(f"{'Tool':<15} {'Order':<6} {'Amount':>6}  {'Decision':<8} {'Runs':>4}  Reason")
    for case in report["calls"]:
        decision = "allowed" if case["allowed"] else "denied"
        print(f"{case['tool']:<15} {case['order_id']:<6} {case.get('amount', '-'):>6}  "
              f"{decision:<8} {case['handler_calls']:>4}  {reasons[case['reason']]}")
    print(f"log verified ({report['log']['decisions']} decisions, signed anchor)")
    print(f"tampered row {report['log']['tampered_row']} detected")


def main() -> int:
    try:
        report = asyncio.run(demonstrate())
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"story-demo: {exc}", file=sys.stderr)
        return 1
    if "--json" in sys.argv:
        print(json.dumps(report, indent=2))
    else:
        _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
