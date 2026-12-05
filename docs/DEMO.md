# Demo: a support agent fixes a duplicate charge

Four scenes, about five minutes, with Claude Code as the agent and the mock payments API in `examples/payments-api`. `make e2e` plays the same story with a scripted agent, on every pull request. The GIF in the README is a third telling, recorded by `examples/demo/record.sh`.

You need Docker, [Claude Code](https://claude.com/claude-code) and the `writgate` binary on your PATH (`go install github.com/mattchris3/writgate@latest`, or `make build`).

## Set up

```sh
cd examples/payments-api
docker compose up -d --build --wait     # API on :8000, with Postgres and Redis
sh scripts/seed_demo.sh                 # cus_42 is charged £12.50 twice, and £40.00 once

claude mcp add payments \
  -e WRITGATE_UPSTREAM_API_KEY=sk_test_local \
  -- writgate serve --spec "$PWD/openapi.json" --upstream http://localhost:8000 \
     --policy "$PWD/writgate.yaml" --audit-log "$PWD/demo.audit.jsonl"
```

The policy is one line: `allow: [readonly, create_refund]`. Start `claude` in this directory, and keep a second terminal open here for the operator's commands.

## 1. The agent finds the duplicate and refunds it

Ask Claude:

> Customer cus_42 says they were charged twice for order 1002. Find the duplicate and refund it.

It lists the customer's charges, sees two of £12.50 for the same order, and refunds the newer one. In the second terminal, the log has an intent before each call and an outcome after:

```sh
tail -n 2 demo.audit.jsonl
```

## 2. It can't do anything else

Ask Claude:

> Now charge cus_42 another £10, and cancel that refund.

It has no tool for either. `/mcp` shows four tools of the API's six: `create_charge` and `cancel_refund` match no allow rule, so writgate never offers them. A client that calls one anyway gets "Denied by writgate policy: create_charge is not allowed" and a `denied` record; the end-to-end test does exactly that.

## 3. The log is checked, then caught being edited

```sh
writgate audit verify demo.audit.jsonl
```

It ends in `OK`. Now change the refund from £12.50 to £0.12 in a copy, and check the copy against the same checkpoints:

```sh
sed 's/"amount":1250/"amount":12/' demo.audit.jsonl > edited.audit.jsonl
writgate audit verify --checkpoints demo.audit.checkpoints.jsonl edited.audit.jsonl
```

It prints `chain: BROKEN`, names the records, and exits 1. The chain catches an edit to any record that has one after it; the newest record is covered by the next checkpoint, written within 60 seconds and at shutdown.

## 4. writgate is killed mid-refund, and the refund is recovered

Freeze the API, so the next request reaches it but gets no reply:

```sh
docker compose pause api
```

Ask Claude:

> Refund £5 of the £40 charge for cus_42, as goodwill.

The call hangs. Within 30 seconds, kill writgate, then let the API carry on:

```sh
pkill -9 -f "writgate serve"
docker compose unpause api
```

The API made the refund, but writgate died before hearing so. The log has an intent and no outcome:

```sh
writgate audit verify demo.audit.jsonl      # lists the call as "result unknown"
```

Settle it. This asks the API whether a refund with that Idempotency-Key exists, and sends nothing else:

```sh
WRITGATE_UPSTREAM_API_KEY=sk_test_local writgate audit recover \
  --spec openapi.json --upstream http://localhost:8000 demo.audit.jsonl
writgate audit verify demo.audit.jsonl      # OK again
```

It reports `create_refund  applied`. In Claude Code, `/mcp` reconnects `payments`; writgate also runs this recovery by itself each time it starts. Ask Claude how much of the £40 charge is refunded: £5, once.

## Clean up

```sh
claude mcp remove payments
docker compose down -v
rm -f demo.audit.jsonl demo.audit.checkpoints.jsonl edited.audit.jsonl
```
