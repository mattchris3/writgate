.PHONY: build test e2e lint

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
