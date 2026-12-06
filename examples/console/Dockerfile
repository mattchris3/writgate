# The console and the writgate binary it drives. Build from the repo root:
#   docker build -f examples/console/Dockerfile .
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/writgate . && CGO_ENABLED=0 go build -o /out/console ./examples/console

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/writgate /out/console /usr/local/bin/
COPY examples/payments-api/openapi.json /demo/openapi.json
ENV TMPDIR=/tmp
EXPOSE 8090
ENTRYPOINT ["console", "--listen", "0.0.0.0:8090", "--writgate", "/usr/local/bin/writgate", "--spec", "/demo/openapi.json"]
