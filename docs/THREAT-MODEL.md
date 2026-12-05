# Threat model

What writgate v0.1 protects against, what it doesn't, and what it assumes. It is short on purpose: every claim here is backed by a test or stated as a limit.

## The setting

An AI agent is given tools that act on a real API. The agent is not trusted: it can be wrong, it can be talked into things by text it reads (prompt injection), and it retries when it is unsure. The team that owns the API runs writgate between the two.

| Party | Trusted? |
|---|---|
| The operator, who writes the policy and runs writgate | Yes |
| The upstream API | Yes. Its answers are taken as the truth |
| The agent, and anything it reads | No |
| Whoever can reach the HTTP port | No, unless they hold the key |
| Whoever can later edit the audit log file | No |

## What writgate does about it

| Threat | Defence |
|---|---|
| The agent calls an operation it shouldn't | Deny by default; deny wins. Denied tools are hidden, and a forced call is refused before anything is sent, and recorded. |
| A typo in the policy silently allows or denies | Unknown keys, a missing `allow` list and malformed rules stop writgate at startup. |
| The agent gets hold of the API key | The key is read from an environment variable by writgate only. It is never a tool argument, never returned, and never written to the log. |
| An action happens with no record of it | The intent record is on disk (fsync) before the request is sent. If it can't be written, the call is refused. After any failed write, every later call is refused. |
| Secrets end up in the log | Fields marked `format: password` or `x-writgate-sensitive` are masked by name, and their values and both keys are scrubbed wherever else they appear. |
| Someone edits, removes, adds or reorders log records afterwards | Each record carries the hash of the one before. `writgate audit verify` names the damaged range. |
| Someone rewrites the whole log with fresh hashes, or cuts the end off | Checkpoints (record number, hash, time) go to a second file and to stderr. A rewritten or shortened log no longer matches them. |
| writgate dies mid-write and nobody knows if money moved | The call is listed as "result unknown". Recovery asks the API by Idempotency-Key, read-only, and records the answer. |
| The agent retries an unsettled write under a new Idempotency-Key and pays twice | The same action under a different key is refused until the first is settled. |
| A web page makes the operator's browser call a local writgate | Cross-site browser requests get a 403. Requests arriving on localhost with a foreign Host header are refused. |
| A stranger on the network calls the HTTP endpoint | Every request needs the bearer key, compared in constant time. |
| Two writgates write one log and corrupt the chain | The log file is locked; the second one refuses to start (Unix). |

## What it does not do

- **It does not judge arguments.** A tool is allowed or not. If `create_refund` is allowed, any refund the API accepts goes through. Limits on values, such as a refund cap, and an approval step are planned, not built.
- **It does not stop a misled agent from misusing an allowed tool.** Prompt injection can still cause a bad, permitted call. The policy bounds the damage, and the log shows what happened.
- **The log is tamper-evident, not tamper-proof.** Someone who can rewrite the log and every copy of the checkpoints leaves no trace. With the checkpoints file on the same disk, that is anyone with write access to the machine. Send the stderr copy to a log collector that machine can't rewrite.
- **Records after the newest checkpoint can be removed unnoticed.** By default that is at most 100 records or 60 seconds of them.
- **It trusts the API.** If the API reports a refund that didn't happen, or hides one that did, recovery records the wrong answer.
- **APIs with no lookup by Idempotency-Key can't be recovered automatically.** Those calls stay "unknown" for a person to settle.
- **The client name in the log is a label.** It is whatever the agent called itself.
- **HTTP has one shared key and no TLS.** Everyone with the key is the same caller. Put TLS in front before listening beyond localhost. Per-user identity (OAuth) is not built.
- **Refused HTTP requests are not in the audit log.** A 401 or 403 never became a tool call. Use the access log of whatever sits in front.
- **The file lock does nothing on Windows.**
- **A compromised host is out of scope.** Anyone who can read writgate's environment has the API key.

## Wording

writgate's log is a tamper-evident, hash-chained audit log. It is not a blockchain: there is one writer and no consensus.
