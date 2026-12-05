#!/bin/sh
# Seed the demo: customer cus_42 is charged £12.50 twice by mistake, and
# once, correctly, £40.00. Needs the API on localhost:8000 (docker compose up).
#
#   sh scripts/seed_demo.sh
set -eu

API=${PAYMENTS_API_URL:-http://localhost:8000}
KEY=${PAYMENTS_API_KEY:-sk_test_local}
RUN=$(date +%s)

charge() { # amount description idempotency-key
  curl -sS --fail-with-body "$API/charges" \
    -H "Authorization: Bearer $KEY" \
    -H "Idempotency-Key: $3" \
    -H 'Content-Type: application/json' \
    -d "{\"amount\": $1, \"customer_id\": \"cus_42\", \"description\": \"$2\"}" |
    sed 's/.*"id":"\([^"]*\)".*/\1/'
}

echo "order 1001, £40.00:           $(charge 4000 'Order 1001' "seed-$RUN-1001")"
echo "order 1002, £12.50:           $(charge 1250 'Order 1002' "seed-$RUN-1002")"
echo "order 1002, £12.50 (again):   $(charge 1250 'Order 1002' "seed-$RUN-1002-retry")"
