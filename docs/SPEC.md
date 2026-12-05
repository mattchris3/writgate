# writgate v0.1 spec

*No agent action without a writ.*

writgate reads an OpenAPI spec and serves each operation as an MCP tool. It enforces a permission policy and writes a tamper-evident, hash-chained audit log of every call. It's for teams that own an API (e.g. a fintech payments API) and want AI agents to use it safely.

This spec was decided through a set of planning tickets (numbered below). Agreed with Matthew, 17–21 Nov 2026.

---

## 1. Identity (ticket 01)

- Name **writgate**. Repo `github.com/mattchris3/writgate`, Go module of the same path, binary `writgate`.

## 2. Foundations (02, 03)

- MCP: official `modelcontextprotocol/go-sdk`, **pinned to v1.8.x** (v1.9 changes stateless session behaviour). Permissions and audit live in our own small middleware, behind our own interface.
- OpenAPI: `pb33f/libopenapi` (pinned) plus `libopenapi-validator`. Accept **OpenAPI 3.0.x and 3.1.x**. Reject Swagger 2.0 with "convert to 3.x first". 3.2 is out of scope. Remote `$ref`s are off by default and enabled with a flag.
- Go 1.26 (required by libopenapi).

## 3. Operation → tool (04)

- One operation becomes one tool.
- **Name:** `x-writgate-name`, or else the operationId (with FastAPI's `_<path>_<method>` suffix stripped), or else `<method>_<path>`. Allowed characters `[A-Za-z0-9_-]`, up to 64.
- **Description:** summary, then description, then the call, e.g. "(POST /charges)". `annotations.title` is the summary.
- **Annotations:** GET/HEAD get `readOnlyHint`; PUT/DELETE get `idempotentHint`. Every write is `destructiveHint: true` unless `x-writgate-destructive: false`.
- **Input schema:** flat. Path, query and header params plus the body's top-level fields go in one object; the body is nested under `body` only on a clash or when it isn't an object. Required fields are marked, `additionalProperties: false`, all `$ref`s are inlined, FastAPI's auto-titles are dropped, and `anyOf [X, null]` collapses to X. Cookie params aren't supported. Auth/security headers are never exposed.
- `Idempotency-Key` is an ordinary argument the agent supplies.
- Other extensions: `x-writgate-sensitive: true` on a parameter or schema property keeps its value out of the audit log, and `x-writgate-lookup` names a write's recovery lookup (both in section 6).
- Arguments are validated before any request is sent; a failure is a tool error, with plain-language messages.
- **2xx:** the JSON body as text. If there's a response schema, it becomes the `outputSchema` and the body is also returned as `structuredContent`. 204 has a fixed message.
- **4xx/5xx and unreachable upstream:** `isError: true`, "HTTP <code> <text> from <METHOD> <path>: <body>". FastAPI 422 is flattened to `loc: msg; …`.

## 4. Permissions (05)

- A YAML file passed with `--policy writgate.yaml`, containing `allow:` and `deny:` lists.
- Rules match **tool names** with `*` wildcards, plus the groups `readonly` and `destructive`.
- **Deny by default.** With no policy file, only `readonly` tools are allowed. **Deny wins** over allow, whatever the order.
- Denied tools are left out of `tools/list`. A forced call returns "Denied by writgate policy: <tool> is not allowed" and is audited.
- One policy per instance. The upstream API key comes only from an env var.

## 5. Transport (07)

- **stdio** by default, for Claude Code and Claude Desktop.
- **Streamable HTTP**, behind `--transport http`: `Stateless: true`, `JSONResponse: true`, `PropagateRequestCancellation: true`, plus the Origin check (a cross-site browser request gets a 403). The endpoint is `/mcp` on `--listen` (default `127.0.0.1:8080`); `/healthz` answers 200 without a key. On shutdown, calls in flight get 30 seconds to finish. The legacy SSE transport is not built.
- HTTP auth is a static bearer key, checked with `auth.RequireBearerToken` (`AllowMissingExpiration: true`). The key is read only from the env var `WRITGATE_HTTP_KEY`, is at least 16 characters, is compared in constant time, and is kept out of the audit log. There's no inbound auth on stdio.
- The upstream key comes from an env var (Secret Manager on Cloud Run) and is never passed through from the client.

## 6. Audit log (06)

- **Format and destination:** JSON Lines through a **sink interface**. v0.1 ships a file sink (`--audit-log path`) and a stdout sink (`--audit-log -`, not available over stdio, where stdout carries MCP). On Cloud Run, stdout goes to Cloud Logging. A Postgres sink (`--audit-postgres`) comes in week 3.
- **Record fields:** every record has `v` (format version, 1), `seq`, `time` (UTC, milliseconds), `type` (`intent` / `outcome` / `denied` / `recovered`), `call_id` (UUIDv7), `tool`, and last `prev`, the SHA-256 of the previous line's exact bytes.
  - `intent` and `denied` add `client` (the MCP client's name and version, or over HTTP its User-Agent when it sent neither; a label, not a verified identity), `arguments`, `rule` (the policy rule that decided) and `policy` (digest of the policy file).
  - `intent` adds `request`: `method`, `url`, `idempotency_key`.
  - `outcome` adds `intent_seq`, `result`, `duration_ms`, and `response`: `status`, `bytes`, `truncated`, and the body as `body` (JSON, up to 16 KB) or `body_text` (anything else, cut to 16 KB).
  - `result` is `completed` (a response came back, whatever its status), `not_sent` (the request never left, e.g. invalid arguments) or `unknown` (sent, no response). `error` says why for the last two.
  - Readers ignore fields they don't know, so adding a field doesn't change `v`.
- **Redaction:** the API key and auth headers are never written. Values of fields marked `format: password` or `x-writgate-sensitive: true` become `"[redacted]"` everywhere: in arguments, the URL and the response body. A value masked that way is also removed wherever else it appears (if it is 8 characters or longer), and the record lists what was replaced in `redacted`. Redaction happens before the body is cut. A test proves a marked value never appears anywhere in a record.
- **Two records per allowed call:** an intent record before the upstream request, and an outcome record after, linked by call ID. A denied call gets one record, and so does a call to a tool that doesn't exist.
- **Fail closed:**
  - There is no way to serve without an audit log. The default file is `writgate.audit.jsonl`.
  - The intent is flushed to disk before the request is sent. If it can't be written, the call is refused.
  - If the outcome can't be written, the agent still gets the real result (an error would invite a retry of a call that already happened), an operator-visible error is raised, and the orphaned intent means "result unknown".
  - After any failed write the log is stopped and every later call is refused until writgate is restarted.
  - On startup a final line cut off by a crash is removed.
- **Recovery:**
  - A call's result is unknown when its intent has no outcome (writgate stopped in between) or its outcome says no response came back.
  - On startup and with `writgate audit recover --spec FILE --upstream URL [LOG]`, writgate looks each one up upstream by Idempotency-Key (read-only) and writes a `recovered` record: `intent_seq`, the lookup `request` and `response`, and a `result` of `applied`, `not_applied` or `unknown`, with the reason in `error`.
  - **Which lookup:** the write operation names it in the spec, `x-writgate-lookup: <read-only tool>`. That tool must have an `idempotency_key` query parameter; it is called with the arguments the two tools share plus the key. A bad name stops writgate at startup.
  - **Applied** means a returned object carries the same `idempotency_key`. The response is a list, or an object with a `data` list. An empty list or a 404 is `not_applied`. Anything else is `unknown`: no lookup named, no key, the API unreachable, or results that don't show the key (an API that ignored the parameter must not count as a match). An unknown call is tried again on the next run.
  - A read-only call, or one whose request was never built, is settled as `not_applied` without a lookup.
  - While a call is unresolved, a new attempt at the same action (same tool and arguments) under a different key is refused and written as `denied`. A retry with the same key is let through, and once the API accepts it the earlier attempt is recorded as `applied`.
  - The upstream record is the source of truth; the key is the shared reference used to find it. APIs with no lookup by key (the Stripe style, where the only check is to replay the request) are left `unknown` in v0.1, for a person to settle.
- **Tamper evidence:**
  - **Hash chain:** each record's `prev` is the SHA-256 of the previous line's exact bytes.
  - **Head-hash checkpoints:** `{"v", "time", "seq", "hash"}`, saying record `seq` had this hash at this time. They are appended to a separate file (`--audit-checkpoints`, by default `<log>.checkpoints.jsonl` next to the log) and printed to stderr (Cloud Logging with a retention lock; Postgres later). One is written every 100 records (`--checkpoint-every`), 60 s after a record that has none (`--checkpoint-interval`), and at shutdown. A checkpoint that can't be written stops the log.
  - The chain catches an edited, removed, added or reordered record. Checkpoints catch what it can't: a log rewritten from some point on with every hash recomputed, or cut short. Records after the newest checkpoint can still be removed from the end unnoticed, and checkpoints kept on the same disk only stop someone who can't rewrite both files; keep the stderr copy somewhere else.
  - **One writer:** the log file is locked while writgate runs, so a second writgate on the same log refuses to start.
  - **Verify:** `writgate audit verify [--checkpoints FILE] [LOG]` checks the chain, every checkpoint, and that each outcome answers a real intent. It names the records affected, lists "result unknown" calls, and exits 1 if the log isn't intact. It only reads, so it can run while writgate serves.

## 7. Demo target: payments API (08)

A FastAPI (async) app with PostgreSQL and Redis, built separately (P1.12).

- **Endpoints**, with explicit operationIds, summaries and response models:
  - `create_charge`: POST /charges
  - `list_charges`: GET /charges
  - `get_charge`: GET /charges/{charge_id}
  - `create_refund`: POST /charges/{charge_id}/refunds
  - `list_refunds`: GET /charges/{charge_id}/refunds
  - `cancel_refund`: DELETE /refunds/{refund_id}
- **Behaviour:** charges succeed immediately, and a few test customer IDs fail them. Refunds are `pending` for about 30 s and then settle. Over-refunding is rejected.
- **Money:** integers in minor units, a 3-letter currency, GBP by default.
- **Idempotency:** `Idempotency-Key` is **required** on every POST. The same key with the same body replays the response; with a different body it returns 409. Keys are kept in Redis for 24 h and also stored on the created object.
- **Lookup by key:** `GET /charges?idempotency_key=…` and the refunds equivalent, for writgate's recovery.
- **The rest:** a static bearer key; prefixed IDs (`ch_`, `re_`, `cus_`); `limit` + `starting_after` pagination, newest first.
- Ledger endpoints come in week 3.

## 8. Definition of done (09)

- **Demo:** Claude Code with writgate over stdio. HTTP mode is tested locally. The Cloud Run deploy is week 3.
- **Demo story:** "A support agent fixes a duplicate charge."
  1. With `allow: [readonly, create_refund]`, the agent finds the duplicate and refunds it.
  2. `create_charge` and `cancel_refund` are hidden, and a forced call is denied and logged.
  3. `audit verify` passes; a hand-edited line is then caught and its range named.
  4. writgate is killed mid-refund, and the refund is recovered on restart.
- **Tests:**
  - Unit tests for mapping, policy, redaction (the "never appears" test), the chain with checkpoints and verify, and recovery.
  - One end-to-end test against the real payments API (Docker Compose: API + Postgres + Redis), in GitHub Actions with a linter. It is `e2e/`, behind the build tag `e2e`, and runs the built binary through the demo story over stdio and one call over HTTP.
  - No coverage-percentage target.
- **Docs** (in the repo: README + `docs/`):
  - A 60-second quickstart and the demo GIF.
  - An **architecture hero in the meuze.ai style**: numbered 01–04 blocks (Point at your OpenAPI spec → Set a policy → Every call is written down → Verify & recover), dark teal (~#163847), code-style panels, and status chips such as "policy: deny wins" and "chain verified". Mermaid detail diagrams go lower down.
  - A short threat model. Say "tamper-evident, hash-chained audit log", never "blockchain".
- **Release:** a `v0.1.0` tag and `go install github.com/mattchris3/writgate@v0.1.0`. Binaries and a Docker image come in week 3.
- **Target:** 1 Dec 2026, a target rather than a cutoff. It ships when all of the above is true.

## Later (not v0.1)

- **Week 3:** undo / compensating actions, the "needs approval" state, argument-value limits (e.g. refund caps), the Postgres audit sink, the ledger module and endpoints, the Cloud Run deploy, binaries and a Docker image.
- **Later still:**
  - The retail POS demo and a GitHub Pages docs site.
  - Extra README diagrams beyond the hero.
  - OAuth (needed for remote Desktop/claude.ai use with real auth).
  - Auto-filling the Idempotency-Key.
  - Matching rules by path, method or tag.
