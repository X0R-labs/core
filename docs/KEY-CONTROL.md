# Key control on managed laptops

## Issue one gateway key per person or service

Keep provider credentials in LiteLLM. Configure its PostgreSQL database and spend
logs, enable the X0R guardrail, and set `X0R_REQUIRE_KEY_OWNER=true` on the gateway.
X0R trusts `x0r_owner` and `x0r_attributes` in key metadata as the caller's identity.
Anyone who can create a key or edit its metadata can claim any owner, so only
administrators should be able to call `/key/generate` or `/key/update`. Don't give
users self-service key creation.
See [Teams using LiteLLM](GETTING-STARTED.md#teams-using-litellm).

From an admin shell, set `GATEWAY` to the HTTPS gateway origin and issue a virtual key.
Use a stable subject for the owner. Include attributes only when policy needs them.

```sh
curl -fsS "$GATEWAY/key/generate" \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" -H 'Content-Type: application/json' \
  -d '{"key_alias":"orders-alice","key_type":"llm_api","models":["orders-chat"],
       "metadata":{"x0r_owner":"alice","x0r_attributes":{"orders":["A-1","A-2"]}}}'
```

Deliver the returned `key` to Alice through your secret manager. LiteLLM spend
logs track every gateway model call by virtual key, including plain chat. X0R
records each allowed or denied tool decision against Alice. A request refused
at the owner check produces a gateway warning and no tool decision.

## Route managed devices through the gateway

- Enforce outbound access with an egress firewall or secure web gateway. Allow
  laptops to reach the gateway. Allow only the gateway to reach provider APIs.
  Cover the providers and regions you use, including `api.openai.com`,
  `api.anthropic.com`, `generativelanguage.googleapis.com`, `*.openai.azure.com`,
  `bedrock-runtime.*.amazonaws.com`, `api.mistral.ai`, `api.groq.com` and `openrouter.ai`.
- Apply the same provider list in managed DNS as an extra layer. Direct IP
  connections and DNS-over-HTTPS (DoH) can bypass DNS filtering. Block known DoH
  endpoints at egress and enforce the network policy for direct IP connections.
- Push client settings through MDM. Set `OPENAI_BASE_URL` to `$GATEWAY/v1` and
  configure the client's API key with its owner's virtual key. Use non-streaming
  chat completions. For clients that use `ANTHROPIC_BASE_URL`, point it at the
  gateway too. The current guardrail refuses the native Messages endpoint.
- Push an MCP client config that launches `x0r mcp-proxy` with the policy, decision
  sink and upstream server. Use the [example client config](../examples/mcp/claude_desktop_config.json)
  and the [MCP setup guide](GETTING-STARTED.md#employees-using-mcp-tools).

Browser chat apps need separate enterprise workspace controls and audit logs.
See [What X0R does not cover](PHASE-4-PLAN.md#what-x0r-does-not-cover).

## Verify it

On a managed laptop, probe a provider without sending credentials. Expect a network
failure or your organization's block page. A provider response, even HTTP 401,
means the laptop can still reach the provider.

```sh
curl -iS --max-time 10 https://api.openai.com/v1/models
```

Set `GATEWAY` to the gateway origin and `GATEWAY_KEY` to Alice's virtual key. This
request should return HTTP 200 and a chat reply. Find it under her key in LiteLLM's
spend logs.

```sh
chat() {
  curl -sS -w '\nHTTP %{http_code}\n' "$GATEWAY/v1/chat/completions" \
    -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' "$@" \
    -d '{"model":"orders-chat","stream":false,"messages":[{"role":"user","content":"Say hi"}]}'
}
chat
```

With caller verification configured, have the issuer mint a fresh token for a
different subject and the gateway audience. Set `OTHER_CALLER_TOKEN` to that token
and repeat the same request. Expect HTTP 403 with `caller does not match the key owner`.

```sh
chat -H "X-X0R-Caller: $OTHER_CALLER_TOKEN"
```
