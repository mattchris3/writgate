# writgate

*No agent action without a writ.*

writgate turns an OpenAPI spec into safe [MCP](https://modelcontextprotocol.io) tools for AI agents. Every call is checked against a permission policy and written to a tamper-evident, hash-chained audit log before it happens.

It's built for teams that own an API, such as a fintech exposing a payments API, and want agents like Claude to use it without handing over the keys to everything.

![An AI agent asks writgate for an action. writgate checks the policy, writes the call to the audit log, then sends it to your API](docs/hero.svg)

## How it works

- **Point it at your OpenAPI spec.** Each operation becomes one MCP tool with a typed input schema. Writes are marked destructive.
- **Set a policy.** Allow or deny tools by name. Deny is the default and deny always wins. Denied tools are hidden from the agent.
- **Ask a person.** Put a tool on the `ask` list and each call waits until someone approves it.
- **Every call is written down.** An intent record goes to disk before the request and an outcome record after it. No record, no action. Secrets are masked.
- **Verify and recover.** `writgate audit verify` checks the hash chain and checkpoints. `writgate audit recover` settles interrupted calls by Idempotency-Key.

A call goes through in this order. Nothing reaches the API before its record is on disk.

```mermaid
sequenceDiagram
    participant A as Agent
    participant W as writgate
    participant L as Audit log
    participant P as Your API
    A->>W: tools/call create_refund
    W->>W: check the policy
    W->>L: intent (fsync)
    W->>P: POST /charges/ch_1/refunds
    P-->>W: 201 Created
    W->>L: outcome
    W-->>A: result
    Note over W,L: If denied, one denied record is written and nothing is sent
    Note over W,P: If no reply comes, the result is unknown until recovery asks the API
```

## Demo

![Terminal recording: an agent refunds a duplicate charge and is refused a new one; a refund interrupted by a crash is recovered; a hand-edited log is caught](docs/demo.gif)

Three scenes against the mock payments API in `examples/payments-api`:

1. The agent sees four of the API's six tools, refunds the duplicate charge, and is refused when it tries to create one.
2. writgate is killed after the API made a refund but before the reply arrived. `audit verify` lists the call as unknown, and `audit recover` finds it by its Idempotency-Key.
3. One number in the log is edited by hand, and `audit verify` names the records.

The agent in the recording is a scripted stand-in (`examples/demo/agent`), so it plays the same way every time; `sh examples/demo/record.sh` records it again. [docs/DEMO.md](docs/DEMO.md) is the same story with Claude Code as the agent.

### Try it in a browser

With Docker, one command starts the mock API and a page where each button runs the real writgate: change the policy, refund a charge, kill writgate mid-call and recover, edit the log and watch it get caught.

```sh
docker compose -f examples/console/compose.yaml up --build
```

Then open <http://localhost:8090>.

## Quickstart

Sixty seconds, with Docker and [Claude Code](https://claude.com/claude-code). It starts a mock payments API, charges a customer twice by mistake, and gives Claude a writgate that may look things up and refund, nothing else.

```sh
go install github.com/mattchris3/writgate@latest

git clone https://github.com/mattchris3/writgate && cd writgate/examples/payments-api
docker compose up -d --build --wait
sh scripts/seed_demo.sh

claude mcp add payments \
  -e WRITGATE_UPSTREAM_API_KEY=sk_test_local \
  -- writgate serve --spec "$PWD/openapi.json" --upstream http://localhost:8000 \
     --policy "$PWD/writgate.yaml" --audit-log "$PWD/demo.audit.jsonl"
```

Start `claude` and ask: *"Customer cus_42 says they were charged twice for order 1002. Find the duplicate and refund it."* Then check what it did:

```sh
writgate audit verify demo.audit.jsonl
```

[docs/DEMO.md](docs/DEMO.md) carries on from here: the agent is refused a charge, a hand-edited log is caught, and a refund interrupted by a crash is recovered.

## Install

**Download a binary** for macOS, Linux or Windows from the [latest release](https://github.com/mattchris3/writgate/releases/latest). On an Apple silicon Mac:

```sh
curl -sSL https://github.com/mattchris3/writgate/releases/latest/download/writgate_darwin_arm64.tar.gz | tar xz writgate
./writgate version
```

`checksums.txt` on the release page has the SHA-256 of every file.

**Run with Docker.** The image holds only writgate, with no shell and no root user:

```sh
docker run --rm ghcr.io/mattchris3/writgate:latest version
```

To serve from it, mount a folder with your spec and policy, which is also where the audit log goes, and listen on all of the container's interfaces:

```sh
export WRITGATE_UPSTREAM_API_KEY=sk_live_...
export WRITGATE_HTTP_KEY=$(openssl rand -hex 32)
docker run --rm -p 127.0.0.1:8080:8080 --user "$(id -u):$(id -g)" \
  -e WRITGATE_UPSTREAM_API_KEY -e WRITGATE_HTTP_KEY \
  -v "$PWD:/data" -w /data ghcr.io/mattchris3/writgate:latest \
  serve --spec openapi.json --upstream https://api.example.com --policy writgate.yaml \
  --transport http --listen 0.0.0.0:8080
```

**With Go:** `go install github.com/mattchris3/writgate@latest`

## Use it with your API

```sh
export WRITGATE_UPSTREAM_API_KEY=sk_live_...
writgate serve --spec ./openapi.json --upstream https://api.example.com --policy writgate.yaml
```

```yaml
# writgate.yaml
allow: [readonly, create_refund]
deny:  [cancel_*]
```

writgate needs an OpenAPI 3.0 or 3.1 spec and nothing else from the API. Three optional marks in the spec help: `x-writgate-sensitive: true` keeps a field's value out of the log, `x-writgate-lookup` names the read-only operation recovery uses to find a write by its Idempotency-Key, and `x-writgate-identity` lists the arguments that make two writes the same action. A mark writgate can't use, because it is misspelled or in the wrong place, stops it at startup.

### See what a spec turns into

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

The last column shows the policy groups each tool falls in. Add `--json` for the full MCP `tools/list` result, with the input schemas.

### Serve it to Claude Code

Over stdio, Claude Code starts writgate itself:

```sh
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
- When several programs call, give each its own key: set `WRITGATE_PROGRAM_KEYS="daily-check=$KEY1,agent=$KEY2"` instead of `WRITGATE_HTTP_KEY`. The audit log then names the program behind each call as `program`, and only the program that asked for an approval can read its result. To take a key away, leave it out and restart; the other programs keep theirs, but calls still waiting for a person are cancelled by the restart.
- A request a browser sends from another site is refused with a 403, so a web page can't reach a writgate on your machine.
- At most 600 tool calls a minute are accepted, over stdio too. Change it with `--max-calls`; 0 turns it off.
- It is stateless: each request stands alone and gets a JSON response, so several instances can sit behind a load balancer. Each instance needs its own audit log, and the guard against sending an action twice works within one instance.
- `/healthz` answers 200 without a key.
- writgate speaks plain HTTP. To listen beyond localhost, put TLS in front of it.
- When a client hangs up or cancels, its call is cancelled and the result counts as unknown. Keep `--timeout` (30 seconds) shorter than the client's own, because a client that gives up without saying so isn't noticed.
- On Ctrl-C or SIGTERM, calls in flight get 30 seconds to finish, so their outcomes are recorded.

### Ask a person first

Put a tool on the `ask` list and writgate holds each call until a person approves it:

```yaml
# writgate.yaml
allow: [readonly]
ask:   [create_refund]
```

```sh
export WRITGATE_APPROVER_KEYS="matthew=$(openssl rand -hex 24),anna=$(openssl rand -hex 24)"
```

The agent is told at once that its call is waiting, with an approval number, and asks the `get_approval` tool for the result. People decide at `--approvals-listen` (default `127.0.0.1:8090`), each with their own key:

```sh
curl -H "Authorization: Bearer $KEY" "http://127.0.0.1:8090/approvals?status=waiting"
curl -H "Authorization: Bearer $KEY" -X POST http://127.0.0.1:8090/approvals/$ID/approve
curl -H "Authorization: Bearer $KEY" -X POST http://127.0.0.1:8090/approvals/$ID/reject -d '{"reason":"wrong customer"}'
```

They see the exact request, and whether the same thing was approved in the last day. writgate sends that request, once. The log records whose key approved it, and `audit verify` fails if the approval is missing or the request differs. Waiting calls are dropped after 24 hours (`--approval-expiry`) and when writgate stops.

### Audit log

Every call is written to `writgate.audit.jsonl`, one JSON object per line. Use `--audit-log` to put it elsewhere, or [keep it in Postgres](#keep-the-log-in-postgres).

```json
{"v":1,"seq":1,"time":"2026-12-02T18:09:37.623Z","type":"intent","call_id":"01a237f2-…","client":"claude-code/2.1.0","tool":"create_refund","arguments":{"Idempotency-Key":"refund-1","amount":500,"charge_id":"ch_1"},"rule":"allow create_refund","policy":"sha256:b545…","request":{"method":"POST","url":"http://localhost:8000/charges/ch_1/refunds","idempotency_key":"refund-1"},"prev":""}
{"v":1,"seq":2,"time":"2026-12-02T18:09:37.671Z","type":"outcome","call_id":"01a237f2-…","intent_seq":1,"tool":"create_refund","result":"completed","duration_ms":45,"response":{"status":201,"bytes":260,"truncated":false,"body":{"id":"re_1","amount":500,"status":"pending"}},"prev":"sha256:083f…"}
{"v":1,"seq":3,"time":"2026-12-02T18:09:38.626Z","type":"denied","call_id":"01a237f2-…","client":"claude-code/2.1.0","tool":"cancel_refund","arguments":{"refund_id":"re_1"},"rule":"default deny","policy":"sha256:b545…","prev":"sha256:4a3a…"}
```

- **Intent, then outcome.** The intent is on disk before the request is sent. If it can't be written, the call is refused. An intent with no outcome means the result is unknown.
- **`result`** is `completed` (a response came back; see `response.status`), `not_sent` or `unknown`. A write answered with a 5xx or a 408 is `unknown`: a gateway can give up after the API has acted.
- **Long arguments are cut.** Arguments over 16 KB are logged with the longest ones replaced by their size and hash.
- **`prev`** is the SHA-256 of the line before, which chains the records together.
- **Secrets are masked.** Mark a field `format: password` or `x-writgate-sensitive: true` in the spec, for a request or any response, and its value is written as `"[redacted]"` in arguments, URLs and responses. The upstream API key is never written, and it is removed from results too if the API repeats it.

### Keep the log in Postgres

Where a machine's disk goes away with it, as on Cloud Run, a file isn't enough. With `--audit-postgres` the log and its checkpoints go to a database instead. Create the tables as the database's owner, and give writgate a login that can only read and add:

```sh
writgate audit schema | psql "$OWNER_URL"
psql "$OWNER_URL" -c "CREATE ROLE writgate LOGIN PASSWORD '...'" \
  -c "GRANT SELECT, INSERT ON writgate_log, writgate_checkpoints TO writgate"

export WRITGATE_AUDIT_POSTGRES_URL="postgres://writgate:...@db.example.com/audit?sslmode=verify-full"
writgate serve --audit-postgres --spec ./openapi.json --upstream https://api.example.com
```

- **No log, no call.** While the database can't be reached, every call is refused, reads too. writgate goes on by itself once it is back. It first checks that the newest record is the one it wrote last, and stops for good if it isn't.
- **What happened is still written down.** The result of a call that was on its way is kept and written when the database is back. If writgate stops before that, the call is looked up at its next start, like after any crash.
- **One log has one writer.** A second writgate waits 30 seconds for the first to stop, then gives up. Several can share a database when each has a schema and a login of its own. Connect to the database itself, not through a pooler such as PgBouncer: a pooler breaks this lock.
- **Keep writgate's output as well.** Whoever owns the database can rewrite the log and the checkpoints in it, but not the checkpoints your log collector already has. `writgate audit verify --audit-postgres --checkpoints saved-output.txt` compares the two.
- `audit verify`, `audit recover` and `audit settle` take `--audit-postgres` too. An existing file isn't moved over: the database starts a new log, so keep the file.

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
- It also lists calls whose **result is unknown**: an intent with no outcome, or an outcome that doesn't say if the call was applied.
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
- Until a call is settled, the same action under a **different** key is refused, so an agent can't refund twice by retrying. A retry with the **same** key goes through; if the first is old, writgate asks the API about it first, and refuses if it happened. PUT and DELETE can be repeated freely.
- "The same action" means the same tool and the same required arguments. For the payments API that is any refund on the same charge, whatever its amount or reason. For an API with other required fields, such as a free-text reason, name the ones that count with `x-writgate-identity: [charge_id]`.
- A refused retry makes writgate ask the API again, so a call is usually settled without a restart. The same goes for two at once: the second is refused until the first is answered.
- When the first turns out to have happened, retries are told so and refused for a minute. A second call that is really meant goes through after that, with a new key.
- "Nothing under this key" settles a call only once it is older than the timeout plus a minute, because the API may still be working on it. For `audit recover` that is 90 seconds (`--settle-after`).
- A call that can't be looked up stays `unknown`, and the same action stays refused, until a person has checked it. Stop writgate and record the answer: `writgate audit settle --record 7 --result applied --note "Ann, seen in the dashboard"` (or `not_applied`).
- At startup writgate warns about each allowed write it can't fully protect, and says what the spec is missing.

### Policy

```yaml
# writgate.yaml
allow: [readonly, create_refund]
deny:  [cancel_*]
```

- A rule is a tool name, with `*` as a wildcard, or one of the groups `readonly` and `destructive`. Groups come from what the operation does (its HTTP method), not from its name.
- **Deny by default.** A tool no `allow` rule matches is denied. With no `--policy`, only `readonly` tools are allowed.
- **Deny wins** over `ask`, and `ask` over `allow`, whatever the order.
- A denied tool is left out of `tools/list`. Calling it anyway returns "Denied by writgate policy: <tool> is not allowed" and sends nothing to the API.
- A mistake in the file (an unknown key such as `alow:`, a missing `allow` list, a rule that matches no tool, a second YAML document) stops writgate at startup.

## Threat model

writgate assumes the agent is not trusted: it can be wrong, be misled by what it reads, and retry when unsure. It limits which operations the agent can call, keeps the API key away from it, records every call before it happens, and makes later edits to that record detectable.

It does not judge a call's arguments (no refund cap yet), and the audit log is tamper-evident, not tamper-proof: someone who can rewrite the log and every copy of its checkpoints leaves no trace. [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) lists each threat, its defence and the limits.

## Development

Requires Go 1.26 or later.

```sh
make test   # go test -race ./...
make lint   # golangci-lint run
make build  # ./writgate
make e2e    # needs Docker: writgate against the real payments API
```

`make e2e` starts the payments API with Postgres and Redis, then runs the built binary through the demo story: an agent refunds a duplicate charge, a forced call is denied, `audit verify` passes and then catches a hand-edited line, and a refund interrupted by a crash is recovered on restart. It also keeps a log in Postgres. CI runs it on every pull request.

`go test ./...` skips the tests that need a database unless `WRITGATE_TEST_POSTGRES_URL` names one. They create a schema and a login each, and remove them again.

The design decisions are in the [v0.1 spec](docs/SPEC.md).

## Licence

[Apache-2.0](LICENSE)
