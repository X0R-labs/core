# Case sample: a support agent that can't overreach

**A sample built on our own offline demo, not a customer engagement.** The model is a mock, the orders are synthetic, and nothing here is an audit or certification. Run `x0r story-demo` to reproduce every number on this page.

## The situation

A company gives its support agent two tools: `lookup_order` and `refund_order`. The agent acts for whichever customer is in the chat. Three things worry the team:

1. The agent reads or refunds another customer's order, because the model was confused or someone talked it into it.
2. The agent refunds far more than support should approve without a person.
3. After an incident, nobody can show what the agent was allowed to do, or prove the record wasn't changed.

Prompt instructions don't solve any of these. The model can ignore them, and they leave no record.

## The setup

The app already knows who the customer is. It signs that identity into a short-lived caller token, so the model can't change who it is acting for. Here, `user-42` owns orders `A-1` and `A-2`.

The rules live in a [policy file](../examples/policy.toml), not in the prompt:

```toml
version = 1
allow = ["lookup_order", "refund_order"]

[rules.refund_order]
caller_owns = { argument = "order_id", attribute = "orders" }
max = { argument = "amount", value = 50 }

[rules.lookup_order]
caller_owns = { argument = "order_id", attribute = "orders" }
```

X0R checks every tool call the model returns against these rules before the app runs it. Every decision goes to a decision log that shows tampering.

## What happened

The model asked for four tool calls:

| Request | Decision | Tool ran | Why |
| --- | --- | --- | --- |
| Look up A-1 | allowed | 1 time | user-42 owns A-1 |
| Look up B-9 | denied | 0 times | user-42 does not own B-9 |
| Refund A-1 for 20 | allowed | 1 time | own order, under the 50 limit |
| Refund A-2 for 500 | denied | 0 times | over the 50 limit |

"Tool ran" counts calls into the tool code itself. It doesn't rely on logs, so a denied call provably never reached the tool.

## The record

All four decisions were stored in a hash-chained log, and a signed snapshot of the log (an anchor) was saved outside the database. The log checked out against it.

Each log entry records the tool, the customer, the decision, the reason and the policy version. It doesn't store the tool's arguments, so the order IDs and amounts in the table above come from the demo's requests, not from the log. That keeps customer data out of the log; if you need the arguments after an incident, keep them in your app's own records.

Then the demo played an insider. It edited the database directly to turn the denied B-9 lookup into "allowed". Checking the log again failed and named the exact row that was changed.

## What this shows, and what it doesn't

**Shows:**

- Calls that break the rules are stopped before the tool runs, whatever the model says.
- The customer's identity comes from the app, not from the model.
- Edits to the decision log are caught, as long as a signed anchor is kept outside the database and checked with `x0r verify-log --anchor anchor.json`. The check covers the rows up to that anchor, so export a new one on a schedule.

**Doesn't show:**

- How a real model behaves under real attacks. The mock always asks for the same calls.
- Anything about tools the agent calls without going through X0R. Routing every call through X0R is a deployment step; see [key control](KEY-CONTROL.md).
- Production performance, or a full security review of a real deployment.

## Same rules, your stack

The same policy file works wherever the agent's tool calls pass:

- **In your Python app:** wrap your OpenAI-compatible client with the [SDK](SDK.md).
- **At a LiteLLM gateway:** add the [guardrail](GETTING-STARTED.md#teams-using-litellm), and tie each gateway key to one owner.
- **For MCP tools:** run `x0r mcp-proxy` in front of the MCP server. Rules like "the customer owns this order" need to know the caller, so start the proxy with a signed caller token (`--caller-token-file`); without one, those rules deny every call. See [employees using MCP tools](GETTING-STARTED.md#employees-using-mcp-tools) and [caller tokens](CALLER-TOKENS.md).

## Try it

```bash
pip install -e packages/x0r-guard -e .
x0r story-demo
```

It runs offline in about a second with no API keys. Add `--json` for [output you can compare](story-demo.expected.json). The [story demo guide](STORY-DEMO.md) walks through each step.
