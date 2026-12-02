package main

import (
	"bytes"
	"strings"
	"testing"
)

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
		{name: "serve http not yet", args: []string{"serve", "--spec", "x", "--upstream", "http://x", "--transport", "http"}, wantCode: 2, wantStderr: "not available yet"},
		{name: "serve with a missing policy", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "nope.yaml"}, wantCode: 1, wantStderr: "read policy"},
		{name: "serve with a bad policy", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--policy", "internal/policy/testdata/typo.yaml"}, wantCode: 1, wantStderr: `unknown key "alow"`},
		{name: "serve with a missing spec", args: []string{"serve", "--spec", "nope.json", "--upstream", "http://localhost:1"}, wantCode: 1, wantStderr: "read spec"},
		{name: "serve with the audit log on stdout", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "-"}, wantCode: 2, wantStderr: "can't be used with the stdio transport"},
		{name: "serve with an audit log that can't be opened", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "no-such-dir/audit.jsonl"}, wantCode: 1, wantStderr: "open audit log"},
		{name: "serve with a file that isn't an audit log", args: []string{"serve", "--spec", "internal/tools/testdata/payments.openapi.json", "--upstream", "http://localhost:1", "--audit-log", "LICENSE"}, wantCode: 1, wantStderr: "not a writgate audit record"},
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
