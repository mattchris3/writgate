# Threat model

What writgate v0.1 protects against, what it doesn't, and what it assumes. It is short on purpose: every claim here is backed by a test or stated as a limit.

## The setting

An AI agent is given tools that act on a real API. The agent is not trusted: it can be wrong, it can be talked into things by text it reads (prompt injection), and it retries when it is unsure. The team that owns the API runs writgate between the two.

| Party | Trusted? |
|---|---|
| The operator, who writes the policy and runs writgate | Yes |
| The upstream API | Yes. Its answers are taken as the truth |
| The agent, and anything it reads | No |
| The people who approve calls | Yes, each with a key of their own |
| Whoever can reach the HTTP port | No, unless they hold the key |
| Whoever can later edit the audit log file | No |

## What writgate does about it

| Threat | Defence |
|---|---|
| The agent calls an operation it shouldn't | Deny by default; deny wins. Denied tools are hidden, and a forced call is refused before anything is sent, and recorded. |
| The agent makes a harmful call to a tool it may use | On the `ask` list each call waits for a person, who sees the exact request. writgate sends that request itself, once. A rejected, expired or cancelled one is never sent. |
| The agent approves its own call | Approving needs a key the agent doesn't have, at another address. No tool can approve, reject or list. |
| Someone removes or changes an approval in the log | `writgate audit verify` ties each call that needed a person to its approval, and to the request that was approved. |
| An argument turns an allowed call into another operation | A path argument must stay one segment. One that is empty, is `.` or `..`, or holds a slash, encoded or not, is refused and nothing is sent. |
| A typo in the policy silently allows or denies | Unknown keys, a missing `allow` list, malformed rules, rules that match no tool and a second YAML document stop writgate at startup. |
| The agent gets hold of the API key | The key is read from an environment variable by writgate only. It is never a tool argument, never written to the log, and removed from any result that repeats it. |
| An action happens with no record of it | The intent record is on disk (fsync), or committed to the database, before the request is sent. If it can't be written, the call is refused. After a failed write every later call is refused: until a restart with a file, until the database can be reached again with Postgres. |
| Secrets end up in the log | Fields marked `format: password` or `x-writgate-sensitive` are masked by name, and their values and both keys are scrubbed wherever else they appear, percent-encoded, JSON-escaped or as a field name too. A call or a reply that names a sensitive field and can't be read reliably is not logged at all. The marks count in requests and in every response, errors included. |
| Someone edits, removes, adds or reorders log records afterwards | Each record carries the hash of the one before. `writgate audit verify` names the damaged range. |
| Someone rewrites the whole log with fresh hashes, or cuts the end off | Checkpoints (record number, hash, time) go to a second file and to stderr. A rewritten or shortened log no longer matches them. |
| writgate dies mid-write and nobody knows if money moved | The call is listed as "result unknown". Recovery asks the API by Idempotency-Key, read-only, and records the answer. |
| The agent retries an unsettled write under a new Idempotency-Key and pays twice | The same action (same tool, same identifying arguments, however they are written) under a different key is refused while the first is in progress, and until it is settled if its result is unknown. A 3xx, a 5xx, a 408 or a client that hung up or cancelled counts as unknown. A call found to have happened is reported to the agent before a second one can go out. |
| A flood of calls overloads the API or fills the disk with log | At most 600 calls a minute (`--max-calls`). Long arguments are cut in the log, and a run of refusals over the limit is one record. |
| A web page makes the operator's browser call a local writgate | Cross-site browser requests get a 403. Requests arriving on localhost with a foreign Host header are refused. |
| A stranger on the network calls the HTTP endpoint | Every request needs the bearer key, compared in constant time. |
| Two writgates write one log and corrupt the chain | The log is locked, in Postgres too; the second one refuses to start (files: Unix only). |
| writgate's login to the log database is stolen | With only the rights the README gives it, it can read and add records, not change or remove them. An added record breaks the chain or takes the next number, which stops writgate. |

## What it does not do

- **It does not judge arguments.** A tool is allowed or not. If `create_refund` is allowed, any refund the API accepts goes through. Limits on values, such as a refund cap, are planned, not built. Put a tool on the `ask` list when a person should judge each call.
- **It does not stop a misled agent from misusing an allowed tool.** Prompt injection can still cause a bad, permitted call. The policy bounds the damage, and the log shows what happened.
- **An approval is as good as the person's attention.** writgate shows the request, not whether it is right. The agent's reasons can be wrong or made up.
- **The log shows whose key approved, not who held it.** Keep the approvers' keys where the agent can't read them. An agent on the same machine, such as one that starts writgate over stdio, may be able to read its configuration. Then run writgate elsewhere, over HTTP.
- **An approval is not a lock.** What the person looked at, such as a balance, can change before they decide. The API has to refuse a request that no longer fits.
- **The log is tamper-evident, not tamper-proof.** Someone who can rewrite the log and every copy of the checkpoints leaves no trace. With the checkpoints file on the same disk, that is anyone with write access to the machine. Send the stderr copy to a log collector that machine can't rewrite. In Postgres the same holds for whoever owns the database: compare it with the saved copy, `writgate audit verify --audit-postgres --checkpoints FILE`.
- **Records after the newest checkpoint can be removed unnoticed.** By default that is at most 100 records or 60 seconds of them.
- **The guard against paying twice lives in one writgate.** Two instances don't see each other's calls. It also relies on the spec: an optional argument that changes what a call acts on is not compared, and a required reason that is worded differently makes a new action, unless `x-writgate-identity` names the arguments that count. Text is compared as written, so `GBP` and `gbp` are two actions, and so are the same order lines in another order.
- **It compares less exactly inside a schema that refers back to itself**, and in a request with more than 200 `$ref`s. There a default typed out on a retry makes a new action. Startup warns about such tools.
- **Agents that share a key are not kept apart.** Over HTTP one can cancel another's call by its id. The call is recorded as unknown and looked up later.
- **It can't always tell that an agent stopped waiting.** Not if the agent says nothing and keeps its connection open, nor if it hangs up while the answer is on its way. Keep `--timeout` shorter than the agent's own.
- **It trusts an API to remember an Idempotency-Key for 12 hours.** With a shorter memory, a retry with the same key could be carried out twice when the lookup can't answer.
- **Recovery can look in the wrong place.** If the lookup needs something the spec doesn't connect to the call, such as an account under a different name, "nothing found" is believed.
- **After a restart, a used key is known only while the API key and the tool's arguments stay the same.** Otherwise it can be sent for another action, and the API decides.
- **A value in the wrong field is logged when it fits there.** A customer's name in a free-text reason looks like any reason. Mark the field to mask it. What a person types is logged too: a note for `audit settle` as it is, and a reason for a rejection without the call's marked values of 8 characters or more.
- **Short secrets are masked only in their own field.** Under 8 characters, a value the API repeats elsewhere stays in the log. So does one it encodes in another way, such as base64.
- **Path arguments can't contain a slash.** An API that expects one, such as a file path, can't be served.
- **It trusts the API.** If the API reports a refund that didn't happen, or hides one that did, recovery records the wrong answer.
- **APIs with no lookup by Idempotency-Key can't be recovered automatically.** Those calls stay "unknown" until a person records what happened with `writgate audit settle`.
- **The client name in the log is a label.** It is whatever the agent called itself. `program` is not: it says whose key the call came with, when the keys have names.
- **A key is all there is to a program, and there is no TLS.** Whoever has a program's key is that program. With one shared `WRITGATE_HTTP_KEY` every agent is the same caller, and can ask for the result of an approval whose number it knows. With `WRITGATE_PROGRAM_KEYS` each has its own, but all have the same policy and share the call limit and the 200 places for waiting calls, so one can use them up for the others. What people see at the approvals address is not masked. Put TLS in front before listening beyond localhost. Per-user identity (OAuth) is not built.
- **Refused HTTP requests are not in the audit log.** A 401 or 403 never became a tool call. Use the access log of whatever sits in front.
- **Text that only hints at a marked field can slip through.** A value is recognised in JSON, and after the field's name and a `:`, `=` or `>`; not in a filter such as `email eq '...'`.
- **Very large webs of schemas make startup slow.** Dozens of schemas that all refer to each other can take minutes and gigabytes.
- **The file lock does nothing on Windows.**
- **The lock in Postgres belongs to a connection.** Behind a pooler that shares connections, such as PgBouncer in transaction mode, two writgates can both think they have it. The database still refuses a second record with the same number, but until then each may send the same action. Connect directly.
- **A database that is down stops every call**, including reads.
- **What happened during an outage is in memory until the database is back.** If writgate dies before that, recovery asks the API about writes. That a person rejected a call, or what a read returned, is lost.
- **A compromised host is out of scope.** Anyone who can read writgate's environment has the API key.

## Wording

writgate's log is a tamper-evident, hash-chained audit log. It is not a blockchain: there is one writer and no consensus.
