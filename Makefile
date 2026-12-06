.PHONY: build test e2e lint console

build:
	go build -o writgate .

test:
	go test -race ./...

# Needs Docker. Runs writgate against the real payments API.
e2e:
	cd examples/payments-api && docker compose up -d --build --wait
	go test -tags e2e -count=1 ./e2e

lint:
	golangci-lint run

# Needs Docker. Serves the console on http://localhost:8090.
console:
	docker compose -f examples/console/compose.yaml up --build
