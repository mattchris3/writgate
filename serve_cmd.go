package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/server"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// apiKeyEnv holds the upstream API key. It is only ever read from the
// environment, so it never appears in argv, shell history or a config file.
const apiKeyEnv = "WRITGATE_UPSTREAM_API_KEY"

// defaultAuditLog is where the audit log goes when --audit-log isn't given.
// There is no way to serve without one.
const defaultAuditLog = "writgate.audit.jsonl"

// runServe implements `writgate serve`: serve an OpenAPI spec's operations
// as MCP tools over stdio. stdout is the MCP channel, so every log line
// goes to stderr.
func runServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	spec := fs.String("spec", "", "OpenAPI 3.0/3.1 spec file (required)")
	up := fs.String("upstream", "", "base URL of the API, e.g. https://api.example.com (required)")
	transport := fs.String("transport", "stdio", "MCP transport: stdio")
	policyFile := fs.String("policy", "", "policy file with allow and deny lists (default: only readonly tools)")
	auditPath := fs.String("audit-log", defaultAuditLog, `audit log file, or "-" for stdout`)
	cpPath := fs.String("audit-checkpoints", "", "checkpoints file (default: next to the audit log)")
	cpEvery := fs.Int("checkpoint-every", 100, "write a checkpoint after this many audit records")
	cpInterval := fs.Duration("checkpoint-interval", 60*time.Second, "write a checkpoint this long after a record that has none")
	remote := fs.Bool("allow-remote-refs", false, "fetch $refs over HTTP(S)")
	timeout := fs.Duration("timeout", 30*time.Second, "timeout for each upstream request")
	verbose := fs.Bool("v", false, "log each tool decision to stderr")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s=... writgate serve --spec FILE --upstream URL [flags]\n\n", apiKeyEnv)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *spec == "" || *up == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if *transport != "stdio" {
		fmt.Fprintf(stderr, "writgate: transport %q is not available yet; use stdio\n", *transport)
		return 2
	}

	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	if *auditPath == "-" {
		// Over stdio, stdout carries the MCP messages.
		fmt.Fprintln(stderr, `writgate: --audit-log - (stdout) can't be used with the stdio transport; give a file`)
		return 2
	}
	if *cpPath == "" {
		*cpPath = checkpointsPath(*auditPath)
	}
	if *cpEvery < 1 || *cpInterval <= 0 {
		fmt.Fprintln(stderr, "writgate: --checkpoint-every and --checkpoint-interval must be positive")
		return 2
	}
	opts := audit.Options{
		Every:    *cpEvery,
		Interval: *cpInterval,
		// Also on stderr, where a log collector can keep them out of
		// reach of whoever can write the files.
		OnCheckpoint: func(line []byte) { fmt.Fprintf(stderr, "writgate: checkpoint %s\n", line) },
	}
	srv, log, err := buildServer(*spec, *up, *policyFile, *auditPath, *cpPath, opts, *remote, *timeout, logger)
	if err != nil {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	defer func() {
		if err := log.Close(); err != nil {
			fmt.Fprintf(stderr, "writgate: close audit log: %v\n", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	return 0
}

func buildServer(spec, up, policyFile, auditPath, cpPath string, opts audit.Options, remoteRefs bool, timeout time.Duration, logger *slog.Logger) (*mcp.Server, *audit.Log, error) {
	// The policy is read first: a mistake in it should stop the server
	// before anything else happens.
	pol := policy.Default()
	if policyFile != "" {
		var err error
		if pol, err = policy.Load(policyFile); err != nil {
			return nil, nil, err
		}
	}
	key := os.Getenv(apiKeyEnv)
	if key == "" {
		logger.Warn("no upstream API key set; requests are sent without Authorization", "env", apiKeyEnv)
	}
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

	// Settle what an earlier run left unknown before taking new calls.
	unresolved, err := recoverPending(context.Background(), auditPath, &recovery.Recoverer{Client: client, Tools: ts, Log: log, Secrets: []string{key}},
		func(s recovery.Settled) {
			logger.Warn("recovered a call with an unknown result", "record", s.Intent.Seq, "tool", s.Intent.Tool, "result", s.Result, "detail", s.Detail)
		})
	if err != nil {
		_ = log.Close()
		return nil, nil, err
	}
	srv, err := server.New(server.Config{
		Name:       "writgate",
		Version:    resolveVersion(),
		Tools:      ts,
		Client:     client,
		Policy:     pol,
		Audit:      log,
		Secrets:    []string{key},
		Unresolved: unresolved,
		Logger:     logger,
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
