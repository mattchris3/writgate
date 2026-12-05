# writgate

*No agent action without a writ.*

writgate turns an OpenAPI spec into safe [MCP](https://modelcontextprotocol.io) tools for AI agents. Every call is checked against a permission policy and written to a tamper-evident, hash-chained audit log before it happens.

It's built for teams that own an API, such as a fintech exposing a payments API, and want agents like Claude to use it without handing over the keys to everything.

> **Status:** pre-release. v0.1 is being built. See the [v0.1 spec](docs/SPEC.md).

## How it works

| | |
|---|---|
| **01 · Point at your OpenAPI spec** | Each operation becomes one MCP tool, with a typed input schema. Writes are marked destructive. |
| **02 · Set a policy** | Allow or deny tools by name. Deny by default, and deny always wins. Denied tools are hidden from the agent. |
| **03 · Every call is written down** | An *intent* record before the request, an *outcome* record after. No record, no action. Secrets are masked. |
| **04 · Verify & recover** | `writgate audit verify` checks the hash chain and checkpoints. `writgate audit recover` settles interrupted calls by Idempotency-Key. |

## Quickstart

Coming with v0.1:

```sh
go install github.com/mattchris3/writgate@latest

export WRITGATE_UPSTREAM_API_KEY=sk_test_...
writgate serve --spec ./openapi.json --upstream https://api.example.com --policy writgate.yaml
```

```yaml
# writgate.yaml
allow: [readonly, create_refund]
deny:  [cancel_refund]
```

### See what a spec turns into

This works today:

```sh
$ writgate tools ./openapi.json
create_charge            POST    /charges                           destructive
list_charges             GET     /charges                           readonly
get_charge               GET     /charges/{charge_id}               readonly
create_refund            POST    /charges/{charge_id}/refunds       destructive
list_refunds             GET     /charges/{charge_id}/refunds       readonly
cancel_refund            DELETE  /refunds/{refund_id}               destructive

6 tools
```

The last column shows the policy groups each tool falls in. Add `--json` for the full MCP `tools/list` result, with input and output schemas.

### Serve it to Claude Code

This also works today, over stdio:

```sh
go install github.com/mattchris3/writgate@latest

claude mcp add payments \
  -e WRITGATE_UPSTREAM_API_KEY=sk_test_local \
  -- writgate serve --spec ./examples/payments-api/openapi.json --upstream http://localhost:8000 \
     --policy ./examples/payments-api/writgate.yaml
```

The upstream API key is read only from `WRITGATE_UPSTREAM_API_KEY`. It is never a flag and never comes from the agent. Logs go to stderr, because stdout is the MCP channel. Add `-v` to log each tool's policy decision.

### Serve it over HTTP

For an agent that isn't on the same machine, serve over Streamable HTTP:

```sh
export WRITGATE_UPSTREAM_API_KEY=sk_test_local
export WRITGATE_HTTP_KEY=$(openssl rand -hex 24)

writgate serve --transport http --listen 127.0.0.1:8080 \
  --spec ./examples/payments-api/openapi.json --upstream http://localhost:8000

claude mcp add --transport http payments http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer $WRITGATE_HTTP_KEY"
```

- The endpoint is `/mcp`. Every request must carry the key in `WRITGATE_HTTP_KEY` as a bearer token, or it gets a 401. The key is at least 16 characters and, like the upstream key, is read only from the environment.
- A request a browser sends from another site is refused with a 403, so a web page can't reach a writgate on your machine.
- It is stateless: each request stands alone and gets a JSON response, so several instances can sit behind a load balancer. Each instance needs its own audit log file.
- `/healthz` answers 200 without a key.
- writgate speaks plain HTTP. To listen beyond localhost, put TLS in front of it.
- On Ctrl-C or SIGTERM, calls in flight get 30 seconds to finish, so their outcomes are recorded.

### Audit log

Every call is written to `writgate.audit.jsonl`, one JSON object per line. Use `--audit-log` to put it elsewhere.

```json
{"v":1,"seq":1,"time":"2026-12-02T18:09:37.623Z","type":"intent","call_id":"01a237f2-…","client":"claude-code/2.1.0","tool":"create_refund","arguments":{"Idempotency-Key":"refund-1","amount":500,"charge_id":"ch_1"},"rule":"allow create_refund","policy":"sha256:b545…","request":{"method":"POST","url":"http://localhost:8000/charges/ch_1/refunds","idempotency_key":"refund-1"},"prev":""}
{"v":1,"seq":2,"time":"2026-12-02T18:09:37.671Z","type":"outcome","call_id":"01a237f2-…","intent_seq":1,"tool":"create_refund","result":"completed","duration_ms":45,"response":{"status":201,"bytes":260,"truncated":false,"body":{"id":"re_1","amount":500,"status":"pending"}},"prev":"sha256:083f…"}
{"v":1,"seq":3,"time":"2026-12-02T18:09:38.626Z","type":"denied","call_id":"01a237f2-…","client":"claude-code/2.1.0","tool":"cancel_refund","arguments":{"refund_id":"re_1"},"rule":"default deny","policy":"sha256:b545…","prev":"sha256:4a3a…"}
```

- **Intent, then outcome.** The intent is on disk before the request is sent. If it can't be written, the call is refused. An intent with no outcome means the result is unknown.
- **`result`** is `completed` (a response came back; see `response.status`), `not_sent` or `unknown`.
- **`prev`** is the SHA-256 of the line before, which chains the records together.
- **Secrets are masked.** Mark a field `format: password` or `x-writgate-sensitive: true` in the spec and its value is written as `"[redacted]"` in arguments, URLs and responses. The upstream API key is never written.

### Verify the log

```sh
$ writgate audit verify
writgate.audit.jsonl: 5 records
chain:       ok, every record follows the one before it
checkpoints: ok, 3 read from writgate.audit.checkpoints.jsonl, the newest matching one covers record 5

OK
```

Change one character in the log and it says where:

```sh
$ writgate audit verify
writgate.audit.jsonl: 5 records
chain:       BROKEN
...
TAMPERED OR DAMAGED, 1 problem(s):
  records 4-5: record 5 does not carry the hash of the line before it: record 4 was changed, or records were swapped here
```

- The **chain** catches a record that was edited, removed, added or moved.
- **Checkpoints** ("record 5 had this hash at this time") are written to a second file and to stderr every 100 records, after 60 seconds, and at shutdown. They catch a log rewritten with all its hashes recomputed, or cut short. Send the stderr copy somewhere the machine running writgate can't rewrite.
- It also lists calls whose **result is unknown**: an intent with no outcome.
- The exit code is 1 when the log isn't intact, so it can run in a scheduled job.

### Recover interrupted calls

If writgate is killed mid-refund, the log has an intent and no outcome: the refund may or may not have happened. On its next start, or with `writgate audit recover`, writgate asks the API by Idempotency-Key and writes down the answer:

```sh
$ writgate audit recover --spec ./openapi.json --upstream https://api.example.com
record 1  create_refund  applied      the API has re_Ty7VpulJYRYJ8ihUaODX for this Idempotency-Key

1 call(s) settled
```

- The spec says where to look: `x-writgate-lookup: list_refunds` on the write operation, naming a read-only operation with an `idempotency_key` query parameter.
- Recovery only reads. It never sends the write again.
- Until a call is settled, the same action under a **different** key is refused, so an agent can't refund twice by retrying. A retry with the **same** key goes through.
- An API with no lookup by key leaves the call `unknown`, for a person to settle.

### Policy

```yaml
# writgate.yaml
allow: [readonly, create_refund]
deny:  [cancel_*]
```

- A rule is a tool name, with `*` as a wildcard, or one of the groups `readonly` and `destructive`. Groups come from what the operation does (its HTTP method), not from its name.
- **Deny by default.** A tool no `allow` rule matches is denied. With no `--policy`, only `readonly` tools are allowed.
- **Deny wins** over allow, whatever the order.
- A denied tool is left out of `tools/list`. Calling it anyway returns "Denied by writgate policy: <tool> is not allowed" and sends nothing to the API.
- A mistake in the file (an unknown key such as `alow:`, a missing `allow` list, a rule with a space) stops writgate at startup.

## Development

Requires Go 1.26 or later.

```sh
make test   # go test -race ./...
make lint   # golangci-lint run
make build  # ./writgate
make e2e    # needs Docker: writgate against the real payments API
```

`make e2e` starts the payments API with Postgres and Redis, then runs the built binary through the demo story: an agent refunds a duplicate charge, a forced call is denied, `audit verify` passes and then catches a hand-edited line, and a refund interrupted by a crash is recovered on restart. CI runs it on every pull request.

## Licence

[Apache-2.0](LICENSE)
