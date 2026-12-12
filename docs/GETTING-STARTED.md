# Getting started with X0R

The Python packages and Docker image will be available on PyPI and GHCR after the
first tagged release. Until then, use the Git commands below.

## Developers

Install the guard with `pip install x0r-guard`. Before the first release, install it
directly from Git:

```bash
pip install 'x0r-guard @ git+https://github.com/X0R-labs/core.git#subdirectory=packages/x0r-guard'
```

Wrap your OpenAI-compatible client to check tool calls before running them. This
example uses an existing `client`, `model`, and `tools` list with a `lookup_order` tool.

```python
from x0r_guard import Caller, Policy, wrap

guarded = wrap(client, Policy(allow=["lookup_order"]))
reply = guarded.chat.completions.create(
    model=model,
    messages=[{"role": "user", "content": "Look up order A-1."}],
    tools=tools,
    x0r_caller=Caller("user-42"),
)
tool_calls = reply.choices[0].message.tool_calls
```

See the [SDK guide](SDK.md) for policy settings and a runnable example.

## Platform and IT teams

Set these secrets before starting Core. Keep the caller key secret stable across
restarts so existing caller tokens can still be verified.

```bash
export X0R_CALLER_KEY_SECRET="$(openssl rand -hex 32)"
export X0R_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
```

After the first release, run the image from GHCR:

```bash
docker run --rm -p 127.0.0.1:8000:8000 \
  -e X0R_CALLER_KEY_SECRET -e X0R_BOOTSTRAP_TOKEN \
  -e X0R_DATABASE_URL=sqlite+aiosqlite:////data/x0r.db \
  -v x0r-data:/data ghcr.io/x0r-labs/core:0.1.0
```

Before the first release, build Core from Git with Docker Compose:

```bash
git clone https://github.com/X0R-labs/core.git
cd core
docker compose up --build -d
```

To run Core from the same checkout without Docker, use
`pip install ./packages/x0r-guard .` and then `x0r serve`.

From a shell with the same bootstrap token, create a workspace. Save the API key
from the response. Core returns it only once.

```bash
curl -fsS http://localhost:8000/v1/workspaces \
  -H "X-Bootstrap-Token: $X0R_BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme","plan":"trial","monthly_token_quota":200000}'
```

Set `X0R_KEY` to that API key. From the repository checkout, upload the example
workspace policy with `jq` and `curl`.

```bash
jq -Rs '{policy: .}' examples/policy.toml | curl -fsS -X PUT \
  http://localhost:8000/v1/policy \
  -H "Authorization: Bearer $X0R_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @-
```

Use a file whose tool names match those in your app or Core agents. Core runs require
the file's allowlist and rules in addition to the existing agent and operator checks.
The response includes the digest and revision. `GET /v1/policy` returns the current file.
Each run uses the revision that was current when it started.

Use the same TOML file in your SDK app and pass the policy to `wrap()` to send its
decisions to this workspace.

```python
import os

from x0r_guard import Policy, core_sink

policy = Policy.from_file(
    "examples/policy.toml",
    on_decision=core_sink("http://localhost:8000", os.environ["X0R_KEY"]),
)
```

View both Core and SDK decisions in the workspace log.

```bash
curl -fsS http://localhost:8000/v1/policy/decisions \
  -H "Authorization: Bearer $X0R_KEY"
```

See [Caller tokens](CALLER-TOKENS.md) to set up signed caller identities.

## Employees using MCP tools

Configure your MCP client to launch `x0r mcp-proxy`. For a local stdio server, start
from the [Claude Desktop example](../examples/mcp/claude_desktop_config.json)
and replace the paths and command with your own. Use a
[TOML policy](../examples/policy.toml) to specify which tools and arguments employees
can use.

Check the policy against the server's tool schemas before using the proxy.

```bash
x0r mcp-proxy --check --policy /path/to/policy.toml -- orders-mcp
```

For a Streamable HTTP server, the MCP client still uses stdio. Pass the endpoint
with `--upstream` in place of the server command.

```bash
x0r mcp-proxy --policy /path/to/policy.toml --decision-log /path/to/decisions.jsonl \
  --upstream https://orders.example.com/mcp --upstream-token-env ORDERS_MCP_TOKEN
```

HTTPS is required except for localhost and loopback IP addresses. If the upstream
requires a bearer token, set the environment variable named by `--upstream-token-env`.
For an HTTP policy check, use `--check --upstream URL` with the same token option if needed.

The check lists each tool's allow-list and schema status. It exits with status 1
when an allowed tool uses a schema the guard cannot check.

For live use, specify `--decision-log /path/to/decisions.jsonl` to save decisions
locally, `--core-url https://core.example.com` with `X0R_API_KEY` to save them to
Core, or both. A call is denied if a configured destination fails to save the decision.
Use `--block-resources` or `--block-prompts` to disable those MCP methods.
The guard supports typed arrays, nested objects and local schema references up to
five levels deep, alongside scalar types and constraints. Every object rejects
undeclared keys, including with `additionalProperties: true`. Stdio messages
larger than 8 MB end the proxy session. See the
[guard schema rules](SECURITY-MODEL.md) for details.

If your policy uses caller rules, as the sample TOML policy does, set
`X0R_CALLER_KEY` to the base64url audience verification key in the MCP client's
environment and add `--caller-token-file /path/to/token` to the proxy options. Issue
[caller tokens](CALLER-TOKENS.md) for the `mcp` audience or set `--audience` to
match your issuer. The proxy reads the file before every tool call.

For safe retries within a proxy session, send a string of 1 to 200 characters in
`tools/call`'s `params._meta.idempotencyKey`. For the same caller, tool and
arguments, the proxy checks policy again, records the decision and replays the
stored response with the retry's request ID. Reusing the key for a different call
is denied with `idempotency_key_reused`. A matching call still in flight is
denied with `idempotency_in_progress`. If the upstream outcome is unknown or the
response body exceeds 1 MiB, a retry is denied with
`idempotency_outcome_unknown` or `idempotency_result_too_large`, respectively.
The proxy keeps replay entries for up to 10 minutes, evicting the oldest first
to stay within 1,000 entries and 32 MiB of stored JSON bodies. Replay memory
lives in the proxy process. Restarting the proxy forgets the keys.

## Teams using LiteLLM

Install the connector and the LiteLLM proxy dependencies in the gateway environment.
From this checkout:

```bash
pip install ./packages/x0r-guard '.[litellm]' 'litellm[proxy]'
export X0R_POLICY_FILE="$PWD/examples/policy.toml"
export X0R_DECISION_LOG="$PWD/litellm-decisions.jsonl"
litellm --config examples/litellm/config.yaml
```

Set `OPENAI_API_KEY` and `LITELLM_MASTER_KEY` before starting the gateway. Set
`DATABASE_URL` to the gateway's PostgreSQL database for virtual keys and spend logs. Use
`orders-chat` as the model and send your tool definitions in `tools`. The example
enables the guardrail by default for both hooks. It rejects streaming and legacy
`functions` requests before the provider call, then checks each returned chat tool
call against the request schemas and the TOML policy.

Issue one virtual key per person or service with `POST /key/generate`. Include
`"metadata": {"x0r_owner": "user-42", "x0r_attributes": {"orders": ["A-1"]}}`.
The guardrail uses that owner and the optional attributes when there is no caller
header. Set `X0R_REQUIRE_KEY_OWNER=true` to refuse keys without an owner.
LiteLLM spend logs record each gateway model call per key. X0R records each tool
decision against the owner. The [key control guide](KEY-CONTROL.md) includes the
key issuance command and managed laptop setup.

To accept signed `X-X0R-Caller` headers, set `X0R_CALLER_KEY` to the base64url
verification key for the `litellm` audience, or set `X0R_CALLER_AUDIENCE` to match
your issuer. For an owner-bound key, a matching token supplies the caller attributes.
An invalid token or a different subject gets HTTP 403 before the model call.
When owners are optional, an ownerless key uses the signed caller, or no caller if
the header is absent. An invalid token on an ownerless key denies every returned
tool call. See [Caller tokens](CALLER-TOKENS.md).

The default `on_denied: raise` returns HTTP 400 with denied tool names and reasons.
Set `on_denied: remove` to return the reply with denied calls removed. Each decision
is recorded with source `litellm` and the policy digest. Configure a JSON Lines log
with `X0R_DECISION_LOG`, a Core sink with `X0R_CORE_URL` and `X0R_API_KEY`, or both.
A sink failure withholds the reply. The corresponding `litellm_params` settings are
`policy_file`, `on_denied`, `caller_key`, `audience`, `require_key_owner`, `decision_log`, `core_url`, and
`api_key`. Explicit settings take precedence over the environment.

## Checking the decision log

Set `X0R_ANCHOR_KEY` on Core and where you run the CLI to the same base64url-encoded
secret of at least 32 bytes. Core signs a genesis anchor with the first chained decision
in each workspace. Set `X0R_ANCHOR_WEBHOOK_URL` to send anchors to an HTTPS endpoint
you control (HTTP is allowed on localhost).
For key rotation, list old keys in `X0R_ANCHOR_PREVIOUS_KEYS`, comma-separated with the same encoding and minimum length. Only `X0R_ANCHOR_KEY` signs new anchors.

```sh
x0r anchor-log --workspace ws_... --out anchor.json
x0r verify-log --workspace ws_... --anchor anchor.json
```

Core's genesis webhook delivery is best-effort. It logs a failed delivery and the
request can still succeed. Run `anchor-log` periodically. If webhook delivery fails,
the command names the affected workspaces and exits 1. Their anchors are saved in the
database. Keep an exported anchor outside the database even when using a webhook.

Without `--anchor`, verification uses the latest anchor in the database. To detect a
full rewrite, pass an independently stored export or webhook copy to `--anchor`. It
protects the chained decisions it covers and the count of earlier, unhashed rows.
Omitting `--workspace` checks or anchors all workspaces. Without a verification key,
`verify-log` checks only internal consistency. Someone who can write to the database
can rewrite the chain and pass that check.

Upgrade all Core writers at once. During a rolling upgrade, an old writer can append
an unhashed row after genesis, which `verify-log` reports as a break.

## Retention and redaction

Use the workspace API key with `GET /v1/workspace/retention` to read the settings.
Send both fields with `PUT /v1/workspace/retention` to replace them.

Before enabling hashing, set `X0R_SUBJECT_KEY` on every Core instance to the same
base64url-encoded secret of at least 32 random bytes. Generate one with
`python -c "import secrets; print(secrets.token_urlsafe(32))"` and keep it outside
the database. Core derives a separate HMAC key for each workspace. Keep the secret
stable so lookups can match existing hashes. If the secret is missing while hashing
is enabled, decision writes fail.

```sh
curl -X PUT localhost:8000/v1/workspace/retention \
  -H "Authorization: Bearer $X0R_KEY" -H 'Content-Type: application/json' \
  -d '{"retention_days":30,"hash_subjects":true}'
```

Retention defaults to `null` (keep forever) and accepts 1 through 3650 days.
Hashing defaults to off. When enabled, new decisions and their policy steps store
caller subjects as workspace-specific HMAC-SHA256 digests and replace custom reason
text with a stable code. Existing decisions keep their original values.
Use `GET /v1/policy/decisions?caller_subject=X` with the original subject to find
both plain and hashed entries, even after turning hashing off.

Run the purge from cron with the Core database URL and signing key in its environment.
This entry runs daily at 02:00 for all workspaces.

```cron
0 2 * * * /usr/local/bin/x0r purge-log
```

Use `--workspace ws_...` to purge one workspace. The purge deletes expired decisions
in chain order up to the first retained decision and clears input, output, steps,
and error from finished runs older than the cutoff. Run IDs and usage remain available.
If a workspace purge fails, the command reports the error, continues with the other
workspaces, and exits 1. Purging hashed decisions
requires `X0R_ANCHOR_KEY` to sign a checkpoint. Re-export anchors after a purge
with `x0r anchor-log --workspace ws_... --out anchor.json` and keep the export
outside the database. The current and previous keys verify checkpoint signatures.

## Releasing

1. In GitHub, create the `pypi` environment under **Settings → Environments**.
2. On [PyPI](https://pypi.org/manage/account/publishing/), add a pending trusted
   publisher for each project, `x0r-guard` and `x0r-core`. For both, enter owner
   `X0R-labs`, repository `core`, workflow `release.yml`, and environment `pypi`.
3. Set both package versions to the release version and tag the release commit:

   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```

   The workflow publishes both packages to PyPI and tags the GHCR image with
   the version and `latest`. For anonymous pulls, set the GHCR package visibility
   to public after the first push.
