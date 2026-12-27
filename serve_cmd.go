package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/secret"
	"github.com/mattchris3/writgate/internal/server"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// apiKeyEnv holds the upstream API key. It is only ever read from the
// environment, so it never appears in argv, shell history or a config file.
const apiKeyEnv = "WRITGATE_UPSTREAM_API_KEY"

// httpKeyEnv holds the key HTTP clients must send as a bearer token. Like
// the upstream key, it is only ever read from the environment.
const httpKeyEnv = "WRITGATE_HTTP_KEY"

// programKeysEnv is used instead of httpKeyEnv when several programs call,
// as "name=key,name=key". The audit log then says which one made a call.
const programKeysEnv = "WRITGATE_PROGRAM_KEYS"

// approverKeysEnv holds the keys of the people who approve calls, as
// "name=key,name=key".
const approverKeysEnv = "WRITGATE_APPROVER_KEYS"

// defaultAuditLog is where the audit log goes when --audit-log isn't given.
// There is no way to serve without one.
const defaultAuditLog = "writgate.audit.jsonl"

// runServe implements `writgate serve`: serve an OpenAPI spec's operations
// as MCP tools, over stdio or HTTP. Over stdio, stdout is the MCP channel,
// so every log line goes to stderr.
func runServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	spec := fs.String("spec", "", "OpenAPI 3.0/3.1 spec file (required)")
	up := fs.String("upstream", "", "base URL of the API, e.g. https://api.example.com (required)")
	transport := fs.String("transport", "stdio", "MCP transport: stdio or http")
	listenOn := fs.String("listen", "127.0.0.1:8080", "address to listen on with --transport http")
	policyFile := fs.String("policy", "", "policy file with allow, ask and deny lists (default: only readonly tools)")
	auditPath := fs.String("audit-log", defaultAuditLog, `audit log file, or "-" for stdout`)
	cpPath := fs.String("audit-checkpoints", "", "checkpoints file (default: next to the audit log)")
	cpEvery := fs.Int("checkpoint-every", 100, "write a checkpoint after this many audit records")
	cpInterval := fs.Duration("checkpoint-interval", 60*time.Second, "write a checkpoint this long after a record that has none")
	remote := fs.Bool("allow-remote-refs", false, "fetch $refs over HTTP(S)")
	timeout := fs.Duration("timeout", 30*time.Second, "timeout for each upstream request")
	maxCalls := fs.Int("max-calls", 600, "most tool calls a minute, from all clients together; 0 for no limit")
	approveOn := fs.String("approvals-listen", "127.0.0.1:8090", "address where people approve calls, when the policy has an ask list")
	expiry := fs.Duration("approval-expiry", server.DefaultApprovalExpiry, "how long a call waits for a person before it is dropped")
	verbose := fs.Bool("v", false, "log each tool decision to stderr")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s=... writgate serve --spec FILE --upstream URL [flags]\n\n", apiKeyEnv)
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nWith --transport http, clients must send the key in %s as a bearer token.\nTo give each program its own, set %s to name=key,name=key instead.\n", httpKeyEnv, programKeysEnv)
		fmt.Fprintf(stderr, "A policy with an ask list needs the keys of the people who approve in %s, as name=key,name=key.\n", approverKeysEnv)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *spec == "" || *up == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	var programs []server.NamedKey
	switch *transport {
	case "stdio":
	case "http":
		var err error
		if programs, err = programKeys(); err != nil {
			fmt.Fprintf(stderr, "writgate: %v\n", err)
			return 2
		}
	default:
		fmt.Fprintf(stderr, "writgate: unknown transport %q; use stdio or http\n", *transport)
		return 2
	}

	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	if *auditPath == "-" {
		// Over stdio, stdout carries the MCP messages. Over HTTP it could
		// take the log, but recovery needs a file to read back.
		fmt.Fprintln(stderr, `writgate: --audit-log - (stdout) can't be used with serve; give a file`)
		return 2
	}
	if *cpPath == "" {
		*cpPath = checkpointsPath(*auditPath)
	}
	if *cpEvery < 1 || *cpInterval <= 0 {
		fmt.Fprintln(stderr, "writgate: --checkpoint-every and --checkpoint-interval must be positive")
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "writgate: --timeout must be positive")
		return 2
	}
	if *maxCalls < 0 {
		fmt.Fprintln(stderr, "writgate: --max-calls must not be negative")
		return 2
	}
	if *expiry <= 0 {
		fmt.Fprintln(stderr, "writgate: --approval-expiry must be positive")
		return 2
	}
	opts := audit.Options{
		Every:    *cpEvery,
		Interval: *cpInterval,
		// Also on stderr, where a log collector can keep them out of
		// reach of whoever can write the files.
		OnCheckpoint: func(line []byte) { fmt.Fprintf(stderr, "writgate: checkpoint %s\n", line) },
	}
	var secrets []string
	inUse := []string{os.Getenv(apiKeyEnv)}
	for _, p := range programs {
		secrets = append(secrets, p.Key)
		inUse = append(inUse, p.Key)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Over HTTP, calls in flight finish after a signal. Over stdio the
	// session ends at once and nobody would get their results.
	var cancelled context.Context
	if *transport == "stdio" {
		cancelled = ctx
	}
	// The policy is read first: a mistake in it should stop the server
	// before anything else happens.
	pol := policy.Default()
	if *policyFile != "" {
		var err error
		if pol, err = policy.Load(*policyFile); err != nil {
			fmt.Fprintf(stderr, "writgate: %v\n", err)
			return 1
		}
	}
	var people http.Handler
	var approvals *server.Approvals
	if len(pol.Ask) > 0 {
		approvers, err := server.ParseKeys(os.Getenv(approverKeysEnv), inUse...)
		if err != nil {
			fmt.Fprintf(stderr, "writgate: the policy asks a person, so %s must hold the approvers' keys as name=key,name=key: %v\n", approverKeysEnv, err)
			return 2
		}
		for _, a := range approvers {
			secrets = append(secrets, a.Key)
		}
		approvals = server.NewApprovals(*expiry)
		if people, err = approvals.Handler(approvers, logger); err != nil {
			fmt.Fprintf(stderr, "writgate: %v\n", err)
			return 2
		}
	}
	srv, log, err := buildServer(ctx, cancelled, *spec, *up, pol, *policyFile, *auditPath, *cpPath, opts, *remote, *timeout, *maxCalls, secrets, approvals, logger)
	if err != nil {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	defer func() {
		if err := log.Close(); err != nil {
			fmt.Fprintf(stderr, "writgate: close audit log: %v\n", err)
		}
	}()

	if approvals != nil {
		// If either address stops, so does the other: calls that nobody can
		// approve shouldn't be taken.
		var stopAll context.CancelFunc
		ctx, stopAll = context.WithCancel(ctx)
		ln, err := listen(*approveOn, logger)
		if err != nil {
			stopAll()
			fmt.Fprintf(stderr, "writgate: approvals: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "writgate: approvals on http://%s%s\n", ln.Addr(), server.ApprovalsPath)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer stopAll()
			if err := serveUntil(ctx, ln, people); err != nil {
				fmt.Fprintf(stderr, "writgate: approvals: %v\n", err)
			}
		}()
		// Runs before the log is closed.
		defer func() {
			stopAll()
			<-done
			approvals.Close()
		}()
	}

	if *transport == "http" {
		err = serveHTTP(ctx, srv, *listenOn, programs, logger, stderr)
	} else {
		err = srv.Run(ctx, &mcp.StdioTransport{})
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	return 0
}

// programKeys reads the keys programs may call with over HTTP: either one
// without a name or a list with names. Setting both is refused, so an old
// shared key can't stay valid unnoticed.
func programKeys() ([]server.NamedKey, error) {
	one, named := os.Getenv(httpKeyEnv), os.Getenv(programKeysEnv)
	switch {
	case one != "" && named != "":
		return nil, fmt.Errorf("set %s or %s, not both", httpKeyEnv, programKeysEnv)
	case named != "":
		keys, err := server.ParseKeys(named, os.Getenv(apiKeyEnv))
		if err != nil {
			return nil, fmt.Errorf("%s must hold name=key,name=key: %w", programKeysEnv, err)
		}
		return keys, nil
	case len(one) < server.MinHTTPKey:
		return nil, fmt.Errorf("--transport http needs a key of at least %d characters in %s, or named keys in %s", server.MinHTTPKey, httpKeyEnv, programKeysEnv)
	}
	return []server.NamedKey{{Key: one}}, nil
}

// shutdownGrace is how long calls in flight get to finish after a signal,
// so their outcome records are written.
const shutdownGrace = 30 * time.Second

// serveHTTP serves srv on addr until ctx is done, then lets calls in
// flight finish.
func serveHTTP(ctx context.Context, srv *mcp.Server, addr string, keys []server.NamedKey, logger *slog.Logger, stderr io.Writer) error {
	h, err := server.HTTPHandler(srv, keys, logger)
	if err != nil {
		return err
	}
	ln, err := listen(addr, logger)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "writgate: serving MCP on http://%s%s\n", ln.Addr(), server.MCPPath)
	return serveUntil(ctx, ln, h)
}

func listen(addr string, logger *slog.Logger) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() {
		logger.Warn("listening beyond this machine over plain HTTP; put TLS in front", "addr", ln.Addr().String())
	}
	return ln, nil
}

// serveUntil serves h until ctx is done, then lets requests in flight
// finish.
func serveUntil(ctx context.Context, ln net.Listener, h http.Handler) error {
	hs := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan error, 1)
	go func() { done <- hs.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	grace, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := hs.Shutdown(grace); err != nil {
		return fmt.Errorf("shut down: %w", err)
	}
	return nil
}

func buildServer(ctx, cancelled context.Context, spec, up string, pol *policy.Policy, policyFile, auditPath, cpPath string, opts audit.Options, remoteRefs bool, timeout time.Duration, maxCalls int, secrets []string, approvals *server.Approvals, logger *slog.Logger) (*mcp.Server, *audit.Log, error) {
	key := os.Getenv(apiKeyEnv)
	if key == "" {
		logger.Warn("no upstream API key set; requests are sent without Authorization", "env", apiKeyEnv)
	}
	if key != "" && len(key) < secret.MinLen {
		logger.Warn("the upstream API key is too short to be removed from results and the audit log if the API repeats it", "shortest", secret.MinLen)
	}
	// Values to keep out of the audit log wherever they turn up.
	secrets = append([]string{key}, secrets...)
	doc, err := openapi.LoadFile(spec, openapi.Options{AllowRemoteRefs: remoteRefs, Logger: logger})
	if err != nil {
		return nil, nil, err
	}
	ts, warnings, err := tools.Build(doc)
	if err != nil {
		return nil, nil, err
	}
	for _, w := range warnings {
		logger.Warn(w)
	}
	if policyFile != "" {
		if err := policy.Check(pol, ts); err != nil {
			return nil, nil, fmt.Errorf("policy %s: %w", policyFile, err)
		}
	}
	client, err := upstream.New(up, upstream.Options{
		APIKey:    key,
		Timeout:   timeout,
		UserAgent: "writgate/" + resolveVersion(),
	})
	if err != nil {
		return nil, nil, err
	}
	// The audit log is opened last, so a mistake in the flags above doesn't
	// leave an empty log file behind.
	log, err := openAudit(auditPath, cpPath, opts)
	if err != nil {
		return nil, nil, err
	}
	logger.Info("audit log open", "path", auditPath, "checkpoints", cpPath)

	// The API can take a call up to the timeout, and a little longer.
	settleAfter := timeout + time.Minute

	// Settle what an earlier run left unknown before taking new calls.
	unresolved, err := recoverPending(ctx, auditPath, &recovery.Recoverer{Client: client, Tools: ts, Log: log, Secrets: secrets, SettleAfter: settleAfter},
		func(s recovery.Settled) {
			logger.Warn("recovered a call with an unknown result", "record", s.Intent.Seq, "tool", s.Intent.Tool, "result", s.Result, "detail", s.Detail)
		})
	if err != nil {
		_ = log.Close()
		return nil, nil, err
	}
	found, spent, err := recovery.History(auditPath)
	if err != nil {
		_ = log.Close()
		return nil, nil, err
	}
	past, err := recovery.Approvals(auditPath)
	if err != nil {
		_ = log.Close()
		return nil, nil, err
	}
	srv, err := server.New(server.Config{
		Name:           "writgate",
		Version:        resolveVersion(),
		Tools:          ts,
		Client:         client,
		Policy:         pol,
		Audit:          log,
		Secrets:        secrets,
		Unresolved:     unresolved,
		Found:          found,
		Spent:          spent,
		Stop:           cancelled,
		SettleAfter:    settleAfter,
		CallsPerMinute: maxCalls,
		Approvals:      approvals,
		PastApprovals:  past,
		Logger:         logger,
	})
	if err != nil {
		_ = log.Close()
		return nil, nil, err
	}
	return srv, log, nil
}

// openAudit opens the audit log and its checkpoints file for writing.
func openAudit(auditPath, cpPath string, opts audit.Options) (*audit.Log, error) {
	sink, err := audit.OpenFile(auditPath)
	if err != nil {
		return nil, err
	}
	cps, err := audit.OpenFile(cpPath)
	if err != nil {
		_ = sink.Close()
		return nil, err
	}
	opts.Checkpoints = cps
	log, err := audit.New(sink, opts)
	if err != nil {
		_, _ = sink.Close(), cps.Close()
		return nil, fmt.Errorf("%s: %w", auditPath, err)
	}
	return log, nil
}

// recoverPending settles the calls the log at auditPath leaves unknown and
// returns the ones that are still unknown afterwards.
func recoverPending(ctx context.Context, auditPath string, r *recovery.Recoverer, report func(recovery.Settled)) ([]audit.Record, error) {
	pending, err := recovery.Pending(auditPath)
	if err != nil {
		return nil, err
	}
	settled, err := r.Run(ctx, pending)
	var unresolved []audit.Record
	for _, s := range settled {
		report(s)
		if s.Result == audit.ResultUnknown {
			unresolved = append(unresolved, s.Intent)
		}
	}
	return unresolved, err
}
