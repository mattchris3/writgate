package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/server"
	"github.com/mattchris3/writgate/internal/version"
)

func TestVersionLine(t *testing.T) {
	v, c, d := version.Version, version.Commit, version.Date
	t.Cleanup(func() { version.Version, version.Commit, version.Date = v, c, d })

	version.Version, version.Commit, version.Date = "v1.2.3", "", ""
	if got, want := versionLine(), "v1.2.3"; got != want {
		t.Errorf("without a commit: got %q, want %q", got, want)
	}
	version.Commit, version.Date = "abc123", "2026-12-23T10:00:00Z"
	if got, want := versionLine(), "v1.2.3 (commit abc123, built 2026-12-23T10:00:00Z)"; got != want {
		t.Errorf("release build: got %q, want %q", got, want)
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args prints usage", args: nil, wantCode: 2, wantStderr: "Usage:"},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "writgate "},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "Commands:"},
		{name: "tools lists the payments spec", args: []string{"tools", "internal/tools/testdata/payments.openapi.json"}, wantCode: 0, wantStdout: "6 tools"},
		{name: "tools marks groups", args: []string{"tools", "internal/tools/testdata/payments.openapi.json"}, wantCode: 0, wantStdout: "readonly"},
		{name: "tools json", args: []string{"tools", "--json", "internal/tools/testdata/payments.openapi.json"}, wantCode: 0, wantStdout: `"name": "create_refund"`},
		{name: "tools without a spec", args: []string{"tools"}, wantCode: 2, wantStderr: "Usage: writgate tools"},
		{name: "tools with a missing spec", args: []string{"tools", "nope.yaml"}, wantCode: 1, wantStderr: "read spec"},
		{name: "serve without flags", args: []string{"serve"}, wantCode: 2, wantStderr: "Usage: WRITGATE_UPSTREAM_API_KEY"},
		{name: "serve http without a key", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--transport", "http"}, wantCode: 2, wantStderr: "at least 16 characters in WRITGATE_HTTP_KEY"},
		{name: "serve with an unknown transport", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--transport", "sse"}, wantCode: 2, wantStderr: `unknown transport "sse"`},
		{name: "serve with a missing policy", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "nope.yaml"}, wantCode: 1, wantStderr: "read policy"},
		{name: "serve with a bad policy", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "internal/policy/testdata/typo.yaml"}, wantCode: 1, wantStderr: `unknown key "alow"`},
		{name: "serve with a misspelled deny rule", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "internal/policy/testdata/no-such-tool.yaml"}, wantCode: 1, wantStderr: `deny rule "cancel_refunds": no tool has that name`},
		{name: "serve with an ask list and nobody to ask", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "internal/policy/testdata/ask.yaml"}, wantCode: 2, wantStderr: "WRITGATE_APPROVER_KEYS must hold the approvers' keys"},
		{name: "serve with a zero approval expiry", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--approval-expiry", "0s"}, wantCode: 2, wantStderr: "--approval-expiry must be positive"},
		{name: "serve with a negative call limit", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--max-calls", "-1"}, wantCode: 2, wantStderr: "must not be negative"},
		{name: "serve with a negative timeout", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--timeout", "-2m"}, wantCode: 2, wantStderr: "--timeout must be positive"},
		{name: "audit recover with a zero timeout", args: []string{"audit", "recover", "--spec", "x", "--upstream", "http://x", "--timeout", "0"}, wantCode: 2, wantStderr: "--timeout must be positive"},
		{name: "serve with a missing spec", args: []string{"serve", "--spec", "nope.json", "--upstream", "http://localhost:1"}, wantCode: 1, wantStderr: "read spec"},
		{name: "serve with the audit log on stdout", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "-"}, wantCode: 2, wantStderr: "can't be used with serve"},
		{name: "serve with an audit log that can't be opened", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "no-such-dir/audit.jsonl"}, wantCode: 1, wantStderr: "open audit log"},
		{name: "serve with a file that isn't an audit log", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "LICENSE"}, wantCode: 1, wantStderr: "not a writgate audit record"},
		{name: "audit without a subcommand", args: []string{"audit"}, wantCode: 2, wantStderr: "Usage: writgate audit verify"},
		{name: "audit verify with a missing log", args: []string{"audit", "verify", "nope.jsonl"}, wantCode: 1, wantStderr: "open audit log"},
		{name: "serve with a zero checkpoint interval", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--checkpoint-every", "0"}, wantCode: 2, wantStderr: "must be positive"},
		{name: "audit recover without flags", args: []string{"audit", "recover"}, wantCode: 2, wantStderr: "writgate audit recover --spec FILE --upstream URL"},
		{name: "audit recover with a missing log", args: []string{"audit", "recover", "--spec", "examples/payments-api/openapi.json", "--upstream", "http://localhost:1", "nope.jsonl"}, wantCode: 1, wantStderr: "open audit log"},
		{name: "serve with a log in a file and in Postgres", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--audit-postgres", "--audit-log", "a.jsonl"}, wantCode: 2, wantStderr: "there is one log"},
		{name: "serve with a log in Postgres and no URL", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--audit-postgres"}, wantCode: 2, wantStderr: "needs the database in WRITGATE_AUDIT_POSTGRES_URL"},
		{name: "audit verify with a file and Postgres", args: []string{"audit", "verify", "--audit-postgres", "a.jsonl"}, wantCode: 2, wantStderr: "there is one log"},
		{name: "audit schema", args: []string{"audit", "schema"}, wantCode: 0, wantStdout: "CREATE TABLE IF NOT EXISTS writgate_log"},
		{name: "unknown command", args: []string{"nope"}, wantCode: 2, wantStderr: `unknown command "nope"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// Programs share one key or each have a named one. Anything unclear stops
// writgate, and the message never repeats a key.
func TestProgramKeys(t *testing.T) {
	const one, two = "one-key-0123456789", "two-key-0123456789"
	for _, tt := range []struct {
		name, shared, named, wantErr string
		want                         []server.NamedKey
	}{
		{name: "one shared key", shared: one, want: []server.NamedKey{{Key: one}}},
		{name: "a shared key with = in it", shared: "c2hhcmVkLWtleQ==", want: []server.NamedKey{{Key: "c2hhcmVkLWtleQ=="}}},
		{name: "two programs", named: "daily-check=" + one + ",agent=" + two, want: []server.NamedKey{{Name: "daily-check", Key: one}, {Name: "agent", Key: two}}},
		{name: "none", wantErr: "at least 16 characters in WRITGATE_HTTP_KEY, or named keys in WRITGATE_PROGRAM_KEYS"},
		{name: "both", shared: one, named: "agent=" + two, wantErr: "not both"},
		{name: "a key without a name", named: one, wantErr: "entry 1 is not name=key"},
		{name: "one key for two programs", named: "a=" + one + ",b=" + one, wantErr: "same key"},
		{name: "one name twice", named: "a=" + one + ",A=" + two, wantErr: "entry 2 has the same name"},
		{name: "the API key", named: "agent=api-key-0123456789", wantErr: "needs its own"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(apiKeyEnv, "api-key-0123456789")
			t.Setenv(httpKeyEnv, tt.shared)
			t.Setenv(programKeysEnv, tt.named)
			got, err := programKeys()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "0123456789") {
					t.Errorf("err = %v, want %q and no key", err, tt.wantErr)
				}
			} else if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("got %v, %v", got, err)
			}
		})
	}
}

// A program that could approve its own calls would make the ask list
// worthless.
func TestAProgramsKeyCannotApprove(t *testing.T) {
	t.Setenv(httpKeyEnv, "")
	t.Setenv(programKeysEnv, "daily-check=one-key-0123456789,agent=two-key-0123456789")
	t.Setenv(approverKeysEnv, "matthew=two-key-0123456789")
	var out bytes.Buffer
	code := run([]string{"serve", "--transport", "http", "--spec", "nope.json", "--upstream", "http://localhost:1", "--policy", "internal/policy/testdata/ask.yaml"}, &out, &out)
	if code != 2 || !strings.Contains(out.String(), "the key in entry 1 is also used") {
		t.Errorf("exit %d: %s", code, out.String())
	}
}

// A log written by one run verifies; edited by hand, it doesn't, and the
// report names the place.
func TestAuditVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "writgate.audit.jsonl")
	sink, err := audit.OpenFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cps, err := audit.OpenFile(checkpointsPath(logPath))
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(sink, audit.Options{Checkpoints: cps})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"cancel_refund", "create_charge", "cancel_refund"} {
		if _, err := log.Append(&audit.Record{Type: audit.TypeDenied, CallID: "c", Tool: tool, Rule: "default deny"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := log.Append(&audit.Record{Type: audit.TypeIntent, CallID: "lost", Tool: "create_refund", Request: &audit.Request{Method: "POST", URL: "http://x", IdempotencyKey: "refund-9"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"audit", "verify", logPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d\n%s%s", code, stdout.String(), stderr.String())
	}
	for _, want := range []string{"4 records", "chain:       ok", "checkpoints: ok", "covers record 4", "result unknown, 1 call(s)", "Idempotency-Key refund-9", "\nOK\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, stdout.String())
		}
	}

	data, _ := os.ReadFile(logPath)
	edited := strings.Replace(string(data), "create_charge", "list_charges", 1)
	if err := os.WriteFile(logPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := run([]string{"audit", "verify", logPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit code = %d after an edit\n%s", code, stdout.String())
	}
	for _, want := range []string{"chain:       BROKEN", "records 2-3", "record 2 was changed"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), "\nOK\n") {
		t.Error("a tampered log was reported OK")
	}

	// Without checkpoints the report says what it couldn't check.
	stdout.Reset()
	_ = os.WriteFile(logPath, data, 0o600)
	if code := run([]string{"audit", "verify", "--checkpoints", "none", logPath}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "only the chain was checked") {
		t.Errorf("exit code = %d\n%s", code, stdout.String())
	}
}

// A refund cut off by a crash is settled by `audit recover`, and then
// `audit verify` has nothing left to report.
func TestAuditRecoverCommand(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer sk_test_recover" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		data := `[]`
		if r.URL.Path == "/charges/ch_1/refunds" && r.URL.Query().Get("idempotency_key") == "refund-9" {
			data = `[{"id":"re_77","idempotency_key":"refund-9"}]`
		}
		_, _ = io.WriteString(w, `{"data":`+data+`,"has_more":false}`)
	}))
	defer api.Close()
	t.Setenv(apiKeyEnv, "sk_test_recover")

	logPath := filepath.Join(t.TempDir(), "writgate.audit.jsonl")
	log, err := auditPlace{path: logPath, checkpoints: checkpointsPath(logPath)}.open(context.Background(), audit.Options{}, quiet(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"refund-9", "refund-10"} {
		if _, err := log.Append(&audit.Record{
			Type: audit.TypeIntent, CallID: "call-" + key, Tool: "create_refund",
			Arguments: json.RawMessage(`{"Idempotency-Key":"` + key + `","charge_id":"ch_1"}`),
			Request:   &audit.Request{Method: "POST", URL: api.URL + "/charges/ch_1/refunds", IdempotencyKey: key},
		}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	args := []string{"audit", "recover", "--spec", "examples/payments-api/openapi.json", "--upstream", api.URL, "--settle-after", "0", logPath}
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d\n%s%s", code, stdout.String(), stderr.String())
	}
	for _, want := range []string{"record 1  create_refund  applied", "re_77", "record 2  create_refund  not_applied", "2 call(s) settled"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, stdout.String())
		}
	}

	stdout.Reset()
	if code := run(args, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "nothing to recover") {
		t.Errorf("second run: exit code = %d\n%s", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"audit", "verify", logPath}, &stdout, &stderr); code != 0 || strings.Contains(stdout.String(), "result unknown") {
		t.Errorf("verify after recover: exit code = %d\n%s", code, stdout.String())
	}
}

// A call recovery can't look up is settled by a person, once.
func TestAuditSettleCommand(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "writgate.audit.jsonl")
	log, err := auditPlace{path: logPath, checkpoints: checkpointsPath(logPath)}.open(context.Background(), audit.Options{}, quiet(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := log.Append(&audit.Record{Type: audit.TypeIntent, CallID: "call-1", Tool: "send_letter", Arguments: json.RawMessage(`{"to":"ann"}`),
			Request: &audit.Request{Method: "POST", URL: "http://x/letters"}}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	settle := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"audit", "settle"}, append(args, logPath)...), &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--record", "1", "--result", "applied"}, 2, "Usage:"}, // no note
		{[]string{"--record", "1", "--result", "maybe", "--note", "x"}, 2, "Usage:"},
		{[]string{"--record", "3", "--result", "applied", "--note", "x"}, 1, "not a call with an unknown result"},
		{[]string{"--record", "1", "--result", "applied", "--note", "Ann, on the phone"}, 0, "record 1 settled: applied"},
		{[]string{"--record", "1", "--result", "not_applied", "--note", "x"}, 1, "not a call with an unknown result"},
		{[]string{"--record", "2", "--result", "not_applied", "--note", "Ann"}, 0, "record 2 settled: not_applied"},
	} {
		if code, out := settle(tt.args...); code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%v: exit code = %d\n%s", tt.args, code, out)
		}
	}
	var stdout bytes.Buffer
	if code := run([]string{"audit", "verify", logPath}, &stdout, io.Discard); code != 0 || strings.Contains(stdout.String(), "unknown") {
		t.Errorf("verify: exit code = %d\n%s", code, stdout.String())
	}
	// The agent still hears once that the first letter was sent.
	found, _, err := recovery.History(audit.File(logPath))
	if err != nil || len(found) != 1 || !strings.Contains(found[0].Detail, "Ann, on the phone") {
		t.Errorf("found = %+v, %v", found, err)
	}
}

// lockedBuffer is a bytes.Buffer two goroutines can share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestServeHTTPStopsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr lockedBuffer
	done := make(chan error, 1)
	go func() {
		srv := mcp.NewServer(&mcp.Implementation{Name: "writgate", Version: "test"}, nil)
		done <- serveHTTP(ctx, srv, "127.0.0.1:0", []server.NamedKey{{Key: "http-key-0123456789"}}, slog.New(slog.DiscardHandler), &stderr)
	}()

	addr := regexp.MustCompile(`http://[0-9.:]+`)
	var base string
	for i := 0; base == "" && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
		base = addr.FindString(stderr.String())
	}
	if base == "" {
		t.Fatalf("no address announced: %q", stderr.String())
	}
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serveHTTP = %v, want nil after a signal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP did not stop")
	}
}
