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
- **Input schema:** flat. Path, query and header params plus the body's top-level fields go in one object; the body is nested under `body` only on a clash or when it isn't an object. Required fields are marked, `additionalProperties: false`, all `$ref`s are inlined together with what is written beside them (FastAPI puts marks and defaults there), except that a schema that refers back to itself goes under `$defs`, FastAPI's auto-titles are dropped, and `anyOf [X, null]` collapses to X. Cookie params aren't supported. Auth/security headers are never exposed.
- `Idempotency-Key` is an ordinary argument the agent supplies. A header or body field spelled another way (`X-Idempotency-Key`, `idempotency_key`) counts as one too.
- Other extensions: `x-writgate-sensitive: true` on a parameter or schema property keeps its value out of the audit log, `x-writgate-lookup` names a write's recovery lookup, and `x-writgate-identity` lists the arguments that say what a write acts on (all in section 6). A mark in a place where it has no effect (beside a `$ref` to anything but a schema, for one), a misspelled one, or a value that is neither true nor false stops writgate at startup: whoever wrote it believes a value is kept out of the log. This is checked in the spec file itself, not in other files it refers to.
- Arguments are validated before any request is sent; a failure is a tool error, with plain-language messages. A path argument must stay one path segment: it may not be empty, `.` or `..`, or contain a slash, backslash or control character, however often it is percent-decoded. A URL over 16 KB or a header value over 8 KB is not sent, nor is a header value with a space at either end, a control character or a character outside ASCII: servers read those in different ways, so recovery could look for another key than the API stored.
- **2xx:** the JSON body as text. An object is also returned as `structuredContent`. There is no `outputSchema`: a client that checks the answer against one drops an answer that doesn't fit (another 2xx status, no body, a missing field), and the agent then takes a payment that went through for a failure. 204 has a fixed message.
- **4xx/5xx and unreachable upstream:** `isError: true`, "HTTP <code> <text> from <METHOD> <path>: <body>". FastAPI 422 is flattened to `loc: msg; …`.

## 4. Permissions (05)

- A YAML file passed with `--policy writgate.yaml`, containing `allow:`, `ask:` and `deny:` lists.
- Rules match **tool names** with `*` wildcards, plus the groups `readonly` and `destructive`.
- **Deny by default.** With no policy file, only `readonly` tools are allowed. **Deny wins** over ask, and ask over allow, whatever the order. A tool on the `ask` list is held for a person (section 9). A writgate from before `ask` refuses to start on a policy that has it.
- A rule that matches no tool stops writgate at startup (the groups may match nothing), and so does a second YAML document.
- Denied tools are left out of `tools/list`. A forced call returns "Denied by writgate policy: <tool> is not allowed" and is audited.
- One policy per instance. The upstream API key comes only from an env var.

## 5. Transport (07)

- **stdio** by default, for Claude Code and Claude Desktop.
- **Streamable HTTP**, behind `--transport http`: `Stateless: true`, `JSONResponse: true`, `PropagateRequestCancellation: true`, plus the Origin check (a cross-site browser request gets a 403). The endpoint is `/mcp` on `--listen` (default `127.0.0.1:8080`); `/healthz` answers 200 without a key. On shutdown, calls in flight get 30 seconds to finish. The SDK passes a hang-up on only for clients on protocol 2026-07-28 or later, so writgate watches the HTTP request itself. The legacy SSE transport is not built.
- A call nobody waits for any more is cancelled, and its result is `unknown`: when an HTTP client hangs up or sends `notifications/cancelled`, and over stdio also when the client closes the session or writgate is stopped. Two limits: a client that gives up without a word and keeps its connection open can't be noticed, nor can one that hangs up while the answer is on its way, so `--timeout` should be shorter than the client's own. Over HTTP a cancel notice comes in a request of its own and names only the call's id. It is matched by that id within the same key, and the client's address, and by its User-Agent when that fits more than one call; if several are left it is ignored. So programs that share a key and an address can cancel each other's calls by using their ids. That call is then `unknown` and can be looked up.
- At most `--max-calls` tool calls a minute are accepted (default 600), from all clients together. In any 60 seconds no more than that get through. The first refusal of a run is written as `denied`.
- HTTP auth is a static bearer key, checked with `auth.RequireBearerToken` (`AllowMissingExpiration: true`). The key is read only from the env var `WRITGATE_HTTP_KEY`, is at least 16 characters, is compared in constant time, and is kept out of the audit log. Instead of it, `WRITGATE_PROGRAM_KEYS` holds `name=key,name=key`, one key for each program; setting both stops writgate at startup, so an old shared key can't stay valid unnoticed. All programs share one policy and one `--max-calls`. Keys are read at startup, so adding or removing one takes a restart. There's no inbound auth on stdio.
- The upstream key comes from an env var (Secret Manager on Cloud Run) and is never passed through from the client.

## 6. Audit log (06)

- **Format and destination:** JSON Lines through a **sink interface**. v0.1 ships a file sink (`--audit-log path`) and a sink for any writer. `serve` takes only a file or a database: recovery has to read the log back. With `--audit-postgres` both the log and its checkpoints are in Postgres, below, and no file is written.
- **Record fields:** every record has `v` (format version, 1), `seq`, `time` (UTC, milliseconds), `type` (`intent` / `outcome` / `denied` / `recovered` / `held` / `decided`), `call_id` (UUIDv7), `tool`, and last `prev`, the SHA-256 of the previous line's exact bytes.
  - `intent` and `denied` add `program` (whose key the call came with, from `WRITGATE_PROGRAM_KEYS`; left out for a shared key and over stdio), `client` (the MCP client's name and version, or over HTTP its User-Agent when it sent neither; a label, not a verified identity), `arguments`, `rule` (the policy rule that decided) and `policy` (digest of the policy file).
  - `intent` adds `request`: `method`, `url`, `idempotency_key`; and for a write `action`, a hash that is the same for every wording of the same action. It is keyed with the API key and the tool's input schema, so it can't be used to guess a sensitive value, and left out when there is no API key.
  - `held` and `decided` are written for a call that needs a person (section 9), and its `intent` then adds `held_seq`.
  - `denied` adds `intent_seq` when an earlier call is the reason.
  - `outcome` adds `intent_seq`, `result`, `duration_ms`, and `response`: `status`, `bytes`, `truncated`, and the body as `body` (JSON, up to 16 KB) or `body_text` (anything else, cut to 16 KB).
  - `result` is `completed` (a response came back), `not_sent` (the request never left: invalid arguments, or no connection to the API) or `unknown` (sent, and no response came back, or a write was answered with a 3xx, 5xx or 408). `error` says why for the last two.
  - `arguments` hold at most 16 KB. Beyond that the longest are replaced by `"[cut: N bytes, sha256:…]"`, the hash being of the redacted value. Arguments that aren't a JSON object are never sent, and only their size is written. The same goes for arguments that don't fit the tool's schema, with the names of those the tool has: a misspelled field name, an object sent as text or a person's name typed where an id belongs would show what must stay out. The reason is told to the agent, not logged. Names the agent picks are cut to 100 bytes and `error` to 2 KB.
  - Readers ignore fields they don't know, so adding a field doesn't change `v`.
- **Redaction:** the API key and auth headers are never written. Values of fields marked `format: password` or `x-writgate-sensitive: true` become `"[redacted]"` everywhere: in arguments, the URL and the response body. Field names are matched whatever their capitals. The mark counts whatever media type the reply is described under (Spring writes `*/*`), on the field itself, on a whole request body, inside `allOf`/`anyOf`/`oneOf`, on list items and map values, and in every response, errors included. When the schema of a response can't be read, none of the tool's responses are logged, with a warning at startup. A value masked that way is also removed wherever else it appears, field names, percent-encoded or JSON-escaped forms, JSON held as text and other ways to write a number (`0012345678` as `12345678`) included (if it is 8 characters or longer; a shorter one matches unrelated text by chance, so it is only masked in its own field and in the URL). A response that names a sensitive field but isn't one JSON value is withheld, and so is text inside one with the field's name before a `:`, `=` or `>`; that text and the value after the name are then removed elsewhere too, such as from the URL. A long word in free text can be masked that way by accident. The record lists what was replaced in `redacted`, at most 100 places. Redaction happens before the body is cut. A test proves a marked value of 8 characters or more never appears anywhere in a record.
- **Two records per allowed call:** an intent record before the upstream request, and an outcome record after, linked by call ID. A denied call gets one record, and so does a call to a tool that doesn't exist.
- **Fail closed:**
  - There is no way to serve without an audit log. The default file is `writgate.audit.jsonl`.
  - The intent is flushed to disk before the request is sent. If it can't be written, the call is refused.
  - If the outcome can't be written, the agent still gets the real result (an error would invite a retry of a call that already happened), an operator-visible error is raised, and the orphaned intent means "result unknown".
  - After any failed write the log is stopped and every later call is refused until writgate is restarted. A database that can't be reached is the exception: see Postgres.
  - On startup a final line cut off by a crash is removed.
- **Postgres** (`--audit-postgres`, with the URL in `WRITGATE_AUDIT_POSTGRES_URL` because it holds a password):
  - Two tables, `writgate_log` and `writgate_checkpoints`, each with `seq` (primary key) and `line`, the exact text that was hashed. The chain is the same as in a file. `writgate audit schema` prints the SQL. writgate never creates them, so its login needs only SELECT and INSERT; at startup it warns if the login can do more, or if the connection to another machine isn't encrypted. Triggers refuse UPDATE, DELETE and TRUNCATE for the owner too.
  - **One writer:** a session advisory lock on the log. At startup writgate waits up to 30 seconds for the lock or for a database that is starting.
  - **Out of reach:** a record that must be stored first is tried for 10 seconds, over a new connection if needed. If that fails the call is refused, and nothing is sent. Later calls try again, so no restart is needed. A record that doesn't have to be stored first, such as an outcome, is tried for 3 seconds and then kept in memory, and written in its place in the chain before anything else.
  - **No answer to a write:** the record may or may not have been stored. After reconnecting, writgate compares the newest line with the one it sent. If the record is there it isn't written again; if the newest line is the one before, it is. Any other line means that something else wrote to the log, and stops writgate for good. A refused call whose intent may have been stored gets a `not_sent` outcome; a held or approved one is `cancelled`.
  - A decision to reject counts at once, also during an outage. An approval counts only once it is stored; if it can't be, the approver gets a 503 and the agent has to ask again.
- **Recovery:**
  - A call's result is unknown when its intent has no outcome (writgate stopped in between) or its outcome is `unknown`.
  - On startup and with `writgate audit recover --spec FILE --upstream URL [LOG]`, writgate looks each one up upstream by Idempotency-Key (read-only) and writes a `recovered` record: `intent_seq`, the lookup `request` and `response`, and a `result` of `applied`, `not_applied` or `unknown`, with the reason in `error`.
  - **Which lookup:** the write operation names it in the spec, `x-writgate-lookup: <read-only tool>`. That tool must have an `idempotency_key` query parameter; it is called with the key and, of the arguments the two tools share, those it requires and every header. Another shared argument could say where to look (an account) or be a filter on something that has changed since (a status), so while nothing is found the lookup is asked again with those, up to three, in every combination. A bad name stops writgate at startup.
  - **Applied** means a returned object carries the same `idempotency_key`, and doesn't show another amount or target than the call's: then it may be the result of a different call, and this one is `unknown`. Values are compared the way an API may rewrite them (`10` and `"10.00"`, a date with a time added, a phone number without spaces), and the target's own `id` isn't compared with that of what the call made. The response is a list, or an object with a `data` list. It says only that the API has a record of the call: `error` shows that object's id and status, which can be a failure such as a declined charge. An empty list is `not_applied` once the call is older than the timeout plus a minute (`--settle-after` for `audit recover`); before that the API may still be working on it. Anything else is `unknown`: a 404 (a wrong base URL gives one too), no lookup named, no key, the API unreachable, a key that was redacted in the log, a status other than 200, an empty list with a `Link` to a next page or with any field beside it that isn't known to be harmless (an empty value, `has_more: false`, a page size, `status: ok` and the like are), or an empty list when the lookup couldn't be told all it may need to look in the right place (a header it doesn't take, an argument redacted in the log, more than three optional ones, or an `account` in the call that may be the lookup's `account_id`: the same name but for `id` at the end), an empty list with a header that counts more or names a next page, or results that don't show the key (an API that ignored the parameter must not count as a match). An unknown call is tried again on the next run.
  - The lookup runs even if the policy denies that tool to the agent. It only reads, and the agent learns no more than the id and status.
  - A read-only call, or one whose request was never built, is settled as `not_applied` without a lookup.
  - While a write is in progress or unresolved, a new attempt at the same action under a different key is refused and written as `denied`. The same action is the same tool with the same values for the arguments in `x-writgate-identity: [name, …]`, or without that mark the required ones (for an object or a list of objects, the fields each requires in turn; `refund.amount` or `items.sku` names one); a tool that requires none is compared on all of them. The key is left out, numbers are compared by value, also when they are sent as text ("1.1" and "1.10" are the same), and an argument that is null or has its default value counts as left out, as is an object with nothing else in it. A required argument an agent may reword, such as a reason, needs the mark. Sensitive arguments are compared too, through the `action` hash. After the API key or the tool's input schema has changed, the arguments in the log are compared instead: what is masked there, or only one of the calls has, then counts as the same. A tool that got another name is known by its method and path. At startup writgate warns about each allowed write that takes no key, names no lookup, or doesn't require what it acts on. PUT and DELETE are exempt, because repeating one changes nothing more.
  - An Idempotency-Key stands for one action. Once the API has accepted a call with it, or while such a call is in progress or unresolved, the same key for another action of that tool is refused: the API would answer with the first one's result, and if the request got lost nothing could tell the two apart. After a restart this holds for keys whose calls carry an `action` hash made with the same API key and input schema.
  - An attempt that meets an unresolved call first looks that call up. `not_applied` lets the new one through; `applied` refuses it, saying what was found, and goes on doing so for a minute, also over a restart, for retries already on their way. Several lost tries with one key are told as one. The same happens when recovery found it at startup or from the command line, and no agent has been told since. `unknown` refuses it.
  - A retry with the same key is let through while the first may still be running, and once the API accepts it the earlier attempt is recorded as `applied`. After that the API may have forgotten the key, so the first is looked up: a call found `applied` is refused under its own key for good, and one found `not_applied` goes through. If the lookup can't tell, the retry goes through for 12 hours after the first call, and is refused after that.
  - One call can reach the API as two requests: when it drops a reused connection, Go's HTTP client sends a request with an `Idempotency-Key` again by itself. That is safe with an API that honours the key.
  - The upstream record is the source of truth; the key is the shared reference used to find it. APIs with no lookup by key (the Stripe style, where the only check is to replay the request) are left `unknown` in v0.1, for a person to settle.
  - **By a person:** `writgate audit settle --record N --result applied|not_applied --note TEXT [LOG]` adds a `recovered` record with the rule `settled by a person` for a call whose result is unknown, while writgate isn't running.
- **Tamper evidence:**
  - **Hash chain:** each record's `prev` is the SHA-256 of the previous line's exact bytes.
  - **Head-hash checkpoints:** `{"v", "time", "seq", "hash"}`, saying record `seq` had this hash at this time. They are appended to a separate file (`--audit-checkpoints`, by default `<log>.checkpoints.jsonl` next to the log) and printed to stderr (Cloud Logging with a retention lock; Postgres later). One is written every 100 records (`--checkpoint-every`), 60 s after a record that has none (`--checkpoint-interval`), and at shutdown. A checkpoint that can't be written stops the log.
  - The chain catches an edited, removed, added or reordered record. Checkpoints catch what it can't: a log rewritten from some point on with every hash recomputed, or cut short. Records after the newest checkpoint can still be removed from the end unnoticed, and checkpoints kept on the same disk only stop someone who can't rewrite both files; keep the stderr copy somewhere else.
  - **One writer:** the log is locked while writgate runs, so a second writgate on the same log refuses to start.
  - **Verify:** `writgate audit verify [--checkpoints FILE] [LOG]` checks the chain, every checkpoint, and that each outcome answers a real intent, and that each call that needed a person was approved, once, exactly as it was sent. It names the records affected, lists "result unknown" calls, and exits 1 if the log isn't intact. It only reads, so it can run while writgate serves.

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
  - An **architecture hero**: one flat picture of the agent, writgate, your API and the audit log, in plain type with no numbering, chips or bordered cards. Mermaid detail diagrams go lower down.
  - A short threat model. Say "tamper-evident, hash-chained audit log", never "blockchain".
- **Release:** a `v0.1.0` tag and `go install github.com/mattchris3/writgate@v0.1.0`. Binaries and a Docker image come in week 3.
- **Target:** 1 Dec 2026, a target rather than a cutoff. It ships when all of the above is true.

## 9. Ask a person

A tool on the policy's `ask` list can be called, but each call waits until a person approves it.

- **The agent gets an answer at once:** "waiting for a person", with an approval number, which is the call's `call_id`. It also comes as `structuredContent` (`status`, `approval_id`, `expires`). Nothing has been sent. The tool's description says that this will happen.
- **`get_approval`** is a tool writgate adds when the policy has an `ask` list. With the number it returns the call's own result once that was sent, or why it wasn't: rejected (with the person's reason), expired, or cancelled. It knows calls for a day after they were decided, or less when there are more than 1,000 or they take too much memory. It reads writgate's memory, so it is not in the audit log, but it counts towards `--max-calls`. It can't approve, reject or list. A spec with a tool of that name stops writgate at startup.
- **writgate sends the request itself,** exactly as it was when it was held. It is kept in memory only. A person sees the method, URL, headers and body with nothing masked, but not the API key. `not_given` lists the arguments the agent left out, also inside objects and lists, with what the API says about each and the default, because leaving out an amount can mean all of it. `approved_before` lists the approvals of the same action that writgate still knows, a day at most: an agent that gave up waiting can ask again under a new key. After a restart with another API key or spec it can list one whose masked values differ. Characters that don't show, or that change the direction of text, are escaped.
- **People decide at an address of their own,** `--approvals-listen` (default `127.0.0.1:8090`), whichever transport the agent uses:
  - `GET /approvals` lists the calls held in the last day, newest first; `?status=waiting` filters. `GET /approvals/{id}` shows one.
  - `POST /approvals/{id}/approve` sends it and answers once the API has. `POST /approvals/{id}/reject` drops it, with an optional body `{"reason": "..."}` of up to 500 characters that the agent is told. The call's marked values are masked when the reason is logged, and a reason that holds one written differently, such as an IBAN in groups of four, is not logged at all.
  - A second decision gets a 409. The first one counts, also when they arrive at the same moment.
- **Keys:** `WRITGATE_APPROVER_KEYS` holds `name=key,name=key`, one key for each person. Each is at least 16 characters and different from the others, from the keys programs call with and from the API key. Without it a policy with an `ask` list stops writgate at startup. The agent's key gets a 401 here, and an approver's key a 401 at the agent's address.
- **An approval belongs to the program that asked.** With named keys, `get_approval` tells another program that the number is unknown, and another program that asks for the same action is refused. The person sees `program`.
- **Time:** a call nobody decides on is dropped after `--approval-expiry` (default 24 hours). When writgate stops, the calls still waiting are cancelled, and after a crash the next start does so. Over stdio it stops when the agent's session ends. At most 200 calls wait at once, and their requests take at most 32 MB together.
- **The same call again** gets the first one's number while that waits, also under a new Idempotency-Key, and its result afterwards when it has the same key and was accepted or rejected. After a restart a person is asked again, because writgate no longer has the request to compare. A repeat is logged as `denied`, with the first one's record number. The same action (section 6) with other arguments, a header argument too, is refused while the first waits. A call that would be refused because of an earlier unknown result is refused before a person is asked, and that is checked again when it is approved.
- **Records,** all with the same `call_id`:
  - `held`: what an `intent` has, plus `expires`. It is on disk before the agent gets the number.
  - `decided`: `held_seq`, `result` (`approved`, `rejected`, `expired` or `cancelled`), `by` (whose key it was) and the reason in `error`. An approval is on disk before anything is sent.
  - Then the usual `intent`, with `held_seq`, and `outcome`; or `denied`, with `held_seq`, when an approved call is not sent after all.
- **`audit verify`** reports a call whose rule asks for a person and that has no approval before it, was sent twice for one, or isn't the request that was approved. It lists the calls still waiting.

## Later (not v0.1)

- **Week 3:** undo / compensating actions, argument-value limits (e.g. refund caps), the ledger module and endpoints, the Cloud Run deploy, binaries and a Docker image.
- **Later still:**
  - The retail POS demo and a GitHub Pages docs site.
  - Extra README diagrams beyond the hero.
  - OAuth (needed for remote Desktop/claude.ai use with real auth).
  - Auto-filling the Idempotency-Key.
  - Matching rules by path, method or tag.
