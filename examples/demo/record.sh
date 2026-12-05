#!/bin/sh
# Record docs/demo.gif. Needs only Docker and curl.
#
#   sh examples/demo/record.sh
#
# It restarts the mock payments API with an empty database, seeds the
# duplicate charge, and plays demo.tape in a terminal recorder. The agent on
# screen is the scripted stand-in in ./agent, not a model.
set -eu

cd "$(dirname "$0")/../.."
ROOT=$PWD
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin" "$WORK/demo"

echo "building writgate and the scripted agent for Linux..."
docker run --rm -v "$ROOT":/src -v "$WORK/bin":/out -v writgate-gomod:/go/pkg/mod -v writgate-gocache:/root/.cache/go-build \
  -w /src -e CGO_ENABLED=0 golang:1.26 sh -c 'go build -o /out/writgate . && go build -o /out/agent ./examples/demo/agent'

echo "starting the payments API with an empty database..."
cd examples/payments-api
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build --wait
sh scripts/seed_demo.sh | tee "$WORK/seed.txt"
cp openapi.json writgate.yaml "$WORK/demo/"
cat > "$WORK/demo/env.sh" <<ENV
export PATH=/demo-bin:\$PATH
export WRITGATE_UPSTREAM_API_KEY=sk_test_local
export PAYMENTS_API_URL=http://api:8000
export ORDER=$(sed -n 1p "$WORK/seed.txt" | awk '{print $NF}')
export DUPLICATE=$(sed -n 3p "$WORK/seed.txt" | awk '{print $NF}')
PS1='\[\e[36m\]\$\[\e[0m\] '
ENV

echo "recording..."
docker run --rm --network payments-api_default \
  -v "$WORK/demo":/demo -v "$WORK/bin":/demo-bin:ro -v "$ROOT/examples/demo":/tape:ro -v "$ROOT/docs":/out \
  -w /demo ghcr.io/charmbracelet/vhs:latest /tape/demo.tape

docker compose down -v >/dev/null 2>&1
echo "wrote docs/demo.gif"
