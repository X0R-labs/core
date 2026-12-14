# X0R story demo

Install Core from the checkout with `pip install -e packages/x0r-guard -e .`.
Then run `x0r story-demo` for the summary or `x0r story-demo --json` for
[stable JSON](story-demo.expected.json). The command needs no API keys, network,
server, or `.env`. It ignores inherited `X0R_` settings and removes its temporary
SQLite database and anchor file when it exits.

1. The support agent from [the SDK example](../examples/sdk_wrapper.py) verifies a
   signed caller token for `user-42`, who owns orders `A-1` and `A-2`.
2. The mock model asks to look up `A-1` and `B-9`, then refund `A-1` for 20 and
   `A-2` for 500. The [policy file](../examples/policy.toml) allows lookups and
   refunds only on the caller's orders and caps each refund at 50. The table counts
   entries into each handler, so both denials show zero runs.
3. Core stores all four decisions in a hash chain and exports a signed anchor to
   a file outside the database. The same verification used by `x0r verify-log`
   checks the chain against that anchor.
4. The demo uses SQL to flip the denied lookup of `B-9` to allowed. Verification
   then reports the exact changed row.

The demo uses a mock model and synthetic orders and provides no audit assurance.
To detect rewrites or deletions reliably, keep a signed anchor outside the database
and check against it with `x0r verify-log --anchor anchor.json`. Without `--anchor`,
`verify-log` only checks anchors stored in the database, which a rewrite can remove.
