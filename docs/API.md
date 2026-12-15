# API

Base URL: `http://localhost:8000`  
Auth: `Authorization: Bearer x0r_...` or `X-API-Key: x0r_...`  
Interactive docs: `/docs` (OpenAPI at `/openapi.json`)

Every response is workspace-scoped by the key. Ids from another workspace return `404`.

## Ops

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | Public. Provider and version. |
| `GET` | `/` | Public. Endpoint map. |

## Workspaces

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/workspaces` | Requires `X-Bootstrap-Token` when enabled. Returns the raw key **once**. |
| `GET` | `/v1/me` | Current workspace. |
| `GET` | `/v1/workspace/retention` | Returns `retention_days` and `hash_subjects`. Defaults are `null` (keep forever) and `false`. |
| `PUT` | `/v1/workspace/retention` | Replaces both settings. Send `retention_days` (1–3650 or `null`) and `hash_subjects` (boolean). Enabling hashing requires `X0R_SUBJECT_KEY` on Core or the request returns 422. |

```bash
curl -s localhost:8000/v1/workspaces \
  -H "X-Bootstrap-Token: $X0R_BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme","plan":"trial","monthly_token_quota":200000}'
```

## Documents

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/documents` | JSON body: `title`, `content`, optional `source`, `mime`, `meta`, `embed`. |
| `POST` | `/v1/documents/upload` | `multipart/form-data`; UTF-8 text files; optional `?title=`. |
| `GET` | `/v1/documents` | `?limit=` 1–500. Includes `chunk_count`. |
| `DELETE` | `/v1/documents/{id}` | Removes the document and its chunks. |

```bash
curl -s localhost:8000/v1/documents \
  -H "Authorization: Bearer $X0R_KEY" -H "Content-Type: application/json" \
  -d '{"title":"Refund policy","content":"Full refund within 30 days..."}'
```

## Retrieval

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/search` | `{ "query": "...", "k": 5 }`. Returns scored passages with document ids. |

## Agents

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/agents` | `name`, `system_prompt`, `tools`, `model`, `temperature`, `max_steps`. |
| `GET` | `/v1/agents` | List. |
| `GET` | `/v1/agents/{id}` | Fetch. |
| `DELETE` | `/v1/agents/{id}` | Delete. |
| `POST` | `/v1/agents/{id}/run` | `{ "input": "...", "caller": { "subject": "user-42", "attributes": { "role": "support" } } }` → run with transcript. `caller` is optional: who the run acts for, as asserted by the app holding the API key (subject 1–200 chars, up to 20 attributes of ≤200 chars). Tool rules see it; the decision log stores the subject. |

Built-in tools: `knowledge_search`, `calculator`, `http_get` (operator-allowlisted).

```bash
curl -s localhost:8000/v1/agents \
  -H "Authorization: Bearer $X0R_KEY" -H "Content-Type: application/json" \
  -d '{
    "name": "Support assistant",
    "system_prompt": "Answer only from the knowledge base.",
    "tools": ["knowledge_search"],
    "temperature": 0.1,
    "max_steps": 5
  }'
```

A run returns:

```json
{
  "id": "run_...",
  "status": "succeeded",
  "output": "...",
  "steps": [
    {"type": "model", "tool_calls": [{"name": "knowledge_search", "arguments": {"query": "..."}}]},
    {"type": "tool", "tool": "knowledge_search", "result": {"count": 3, "results": ["..."]}},
    {"type": "model", "content": "..."}
  ],
  "prompt_tokens": 812,
  "completion_tokens": 140,
  "latency_ms": 1180
}
```

## Runs

If a policy decision cannot be saved during an agent or eval run, the response is `503`
with `detail.message` and `detail.run_id`. Core skips the tool for that decision. Earlier
tools in the run may already have run. Check `GET /v1/runs/{run_id}` for saved progress.
If the first decision commit fails, nothing was saved and `run_id` is `null`.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/v1/runs` | `?limit=` 1–200, newest first. |
| `GET` | `/v1/runs/{id}` | Run and transcript. After a retention purge, `input`, `output`, `steps`, and `error` can be `null`. |
| `PUT` | `/v1/policy` | Upload `{policy: "<TOML text>"}` (up to 64 KiB in UTF-8). Uploading the current file again returns the same revision. |
| `GET` | `/v1/policy` | Current `revision`, `digest`, `policy`, and `created_at`. Returns 404 before the first upload. |
| `POST` | `/v1/policy/decisions` | Accepts up to 100 SDK `decisions` and returns `{stored, duplicates}`. Decision UUIDs are unique per workspace. Decisions with `decided_at` older than the retention cutoff are skipped and counted in `duplicates`. |
| `GET` | `/v1/policy/decisions` | Tool authorization log, newest first. `?limit=` 1–200, `?allowed=true\|false`, `?run_id=`, `?tool_call_id=`, `?caller_subject=`. Rows include the tool-call ID, caller subject, policy digest and revision, source, decision key, and decision time. No argument values. |

Pass the original subject to `caller_subject`. It matches plain entries by the first
200 characters and hashed entries by the full subject when Core has the hashing key.

The `tool_call_id` filter accepts original IDs up to 4096 characters. For IDs over
200 characters, the log stores `sha256:` plus the hex digest of the full ID. The run
transcript keeps the original ID.

## Access inventory

Use the same workspace key as for `GET /v1/policy/decisions`.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/v1/inventory` | Current grants from the last successful scan for each provider. Optional filters are `provider=microsoft\|google`, `ai=true\|false`, and `flagged=true\|false`. |
| `PUT` | `/v1/inventory/tags/{app_id}` | Send `{"tag":"ai"}`, `{"tag":"approved"}`, or `{"tag":"blocked"}`. Replaces the current tag for this app ID in the workspace and returns `app_id` and `tag`. |

The response contains a `grants` array and a `next_offset` field. The `limit` defaults
to 100 and accepts values from 1 to 1000. The `offset` defaults to 0. Pass
`next_offset` as `offset` with the same filters to fetch the next page. A
`next_offset` of `null` marks the last page. The CLI lists all pages automatically.

Each grant includes app identity, publisher information when available, grant
kind, coverage and user, scopes or role names, AI classification, the workspace
tag, flags with `code` and `reason`, and `first_seen` and `last_seen` as UTC
timestamps. Microsoft grants include the resource API. Google OAuth grants
include `native_app` and `anonymous` when supplied. Run scans with the CLI.
See [setup and flag meanings](ACCESS-INVENTORY.md).

## Evals

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/v1/evals` | `{ agent_id, name, cases: [{ input, expected }] }`. |
| `GET` | `/v1/evals` | List suites. |
| `POST` | `/v1/evals/{id}/run` | `{ "threshold": 0.45 }` → per-case scores and pass rate. |

Scoring is recall of the expected terms (see `services/evals.py`); swap in an LLM judge
behind the same contract when semantic grading matters.

## Usage

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/v1/usage` | Current period, quota, remaining, percent, breakdown by kind. |

Starting a run after recorded usage reaches `monthly_token_quota` returns `429` with `X-Quota-Used` and `X-Quota-Limit`
headers. Quota admission rejection happens **before** the model call. A tool-policy
denial follows a model tool request and can still incur model usage.

## Errors

| Status | Meaning |
| --- | --- |
| `401` | Missing, malformed, or revoked key |
| `403` | Workspace creation without a valid bootstrap token |
| `404` | Not found **or** belongs to another workspace |
| `413` | Upload exceeds `X0R_MAX_UPLOAD_BYTES` |
| `415` | Upload is not UTF-8 text |
| `429` | Monthly token quota exhausted |
| `502` | The agent run failed; body includes `run_id` for inspection |

## Execution policy outcomes

The run response may return `blocked` for a tool policy denial or `limit_exceeded` for a step/tool-call limit. These are HTTP 200 run records with a non-success status; clients must inspect `status`. Policy decisions appear as `type: policy` steps. Existing tools must be permitted by both the agent and `X0R_OPERATOR_TOOL_ALLOWLIST`; HTTP additionally needs the host allowlist. See [SECURITY-MODEL.md](SECURITY-MODEL.md) for behavior and limitations.

### Input and evaluation limits

Document content: 1,000,000 characters. Run/evaluation input and agent system prompts: 32,000 characters. Search queries: 8,000 characters. Evaluation suites: up to 100 cases. Invalid payloads return 422; enforce a body-size limit at ingress as well.

Evaluation results include run `status`. Only succeeded runs can pass; blocked, failed and limit-exceeded cases score zero. A quota stop returns 429 while preserving earlier completed run/usage records; inspect `/v1/runs` and `/v1/usage` for that work. This does not introduce atomic budget reservations or a hard cost guarantee.
