//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The database that also holds the payments. Its login may create others.
var dbURL = envOr("WRITGATE_E2E_POSTGRES", "postgres://payments:payments@localhost:5432/payments")

const logPassword = "e2e-log-password-0123"

// newLog creates an empty log, as an operator would, and returns the owner's
// connection and the URL for writgate, whose login can only add.
func newLog(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	schema, code := writgate(t, "audit", "schema")
	if code != 0 {
		t.Fatal(schema)
	}
	name := "e2e_log_" + run
	for _, sql := range []string{
		"CREATE SCHEMA " + name, "SET search_path = " + name, schema,
		"CREATE ROLE " + name + " LOGIN PASSWORD '" + logPassword + "'", "ALTER ROLE " + name + " SET search_path = " + name,
		"GRANT USAGE ON SCHEMA " + name + " TO " + name, "GRANT SELECT, INSERT ON writgate_log, writgate_checkpoints TO " + name,
	} {
		if _, err := owner.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	t.Cleanup(func() {
		for _, sql := range []string{"DROP SCHEMA " + name + " CASCADE", "DROP ROLE " + name} {
			if _, err := owner.Exec(ctx, sql); err != nil {
				t.Error(err)
			}
		}
		_ = owner.Close(ctx)
	})
	u, err := url.Parse(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(name, logPassword)
	return owner, u.String()
}

// The log in a database: one writer, which goes on after losing its
// connection, picks up where it was killed, and leaves a log that shows when
// it was changed.
func TestTheLogInPostgres(t *testing.T) {
	owner, logURL := newLog(t)
	id := charge(t, "cus_e2e_postgres_"+run, 1000, "e2e-postgres-charge-"+run)
	inDB := func(args ...string) *exec.Cmd {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "WRITGATE_UPSTREAM_API_KEY="+apiKey, "WRITGATE_HTTP_KEY="+httpKey, "WRITGATE_AUDIT_POSTGRES_URL="+logURL)
		return cmd
	}
	var output bytes.Buffer // of every writgate that served, as a log collector has it
	start := func() (*exec.Cmd, *mcp.ClientSession) {
		addr := freeAddr(t)
		cmd := inDB("serve", "--spec", spec, "--upstream", apiURL, "--policy", policy, "--audit-postgres",
			"--transport", "http", "--listen", addr, "--checkpoint-every", "2")
		cmd.Stderr = &output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		waitFor(t, "http://"+addr+"/healthz")
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0"}, nil).Connect(context.Background(),
			&mcp.StreamableClientTransport{Endpoint: "http://" + addr + "/mcp", HTTPClient: &http.Client{Transport: bearer(httpKey)}, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return cmd, cs
	}
	refund := func(cs *mcp.ClientSession, key string) {
		ok(t, cs, "create_refund", map[string]any{"charge_id": id, "amount": 100, "Idempotency-Key": key + run})
	}

	first, cs := start()
	refund(cs, "e2e-postgres-1-")
	// The database drops the connection, as one that goes to sleep does.
	var dropped int
	err := owner.QueryRow(context.Background(), "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = $1", "e2e_log_"+run).Scan(&dropped)
	if err != nil || dropped != 1 {
		t.Fatalf("dropped %d connections: %v", dropped, err)
	}
	refund(cs, "e2e-postgres-2-")

	// Nobody else can write this log while it is in use.
	if out, err := inDB("audit", "settle", "--audit-postgres", "--record", "1", "--result", "applied", "--note", "x").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "in use by another writgate") {
		t.Errorf("a second writer: %v\n%s", err, out)
	}

	_ = first.Process.Kill()
	_, _ = first.Process.Wait()
	second, cs := start()
	refund(cs, "e2e-postgres-3-")
	if err := second.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(); err != nil {
		t.Errorf("writgate after SIGTERM: %v", err)
	}
	if got := refunded(t, id); got != 300 {
		t.Errorf("amount_refunded = %v, want 300", got)
	}

	saved := filepath.Join(t.TempDir(), "output.txt")
	if err := os.WriteFile(saved, output.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(args ...string) (string, bool) {
		out, err := inDB(append([]string{"audit", "verify", "--audit-postgres"}, args...)...).CombinedOutput()
		if strings.Contains(string(out), logPassword) {
			t.Error("audit verify shows the password")
		}
		return string(out), err == nil
	}
	if out, intact := verify(); !intact || !strings.Contains(out, "6 records") {
		t.Errorf("audit verify:\n%s", out)
	}
	if out, intact := verify("--checkpoints", saved); !intact {
		t.Errorf("audit verify with the saved output:\n%s", out)
	}
	if strings.Contains(output.String(), logPassword) || strings.Contains(output.String(), "can change or delete") {
		t.Errorf("writgate's output:\n%s", output.String())
	}

	// Whoever owns the database can cut the log short, checkpoints and all.
	// The copy outside it shows that.
	for _, sql := range []string{
		"ALTER TABLE writgate_log DISABLE TRIGGER ALL", "ALTER TABLE writgate_checkpoints DISABLE TRIGGER ALL",
		"DELETE FROM writgate_log WHERE seq > 4", "DELETE FROM writgate_checkpoints WHERE seq > 4",
	} {
		if _, err := owner.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if out, intact := verify(); !intact {
		t.Errorf("the database alone should not show it:\n%s", out)
	}
	if out, intact := verify("--checkpoints", saved); intact || !strings.Contains(out, "records were removed from the end") {
		t.Errorf("audit verify with the saved output:\n%s", out)
	}
}
