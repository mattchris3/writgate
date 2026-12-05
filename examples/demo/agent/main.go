// Command agent is a scripted stand-in for an AI agent, used to record the
// demo GIF (see ../record.sh). Each run starts writgate over stdio, the way
// Claude Code does, makes one tool call and prints the result.
//
//	agent tools
//	agent list_charges customer_id=cus_42
//	agent --crash create_refund charge_id=ch_1 amount=500 Idempotency-Key=k1
//
// With --crash, writgate is killed after the API has acted on the call but
// before its reply arrives, as a power cut or an OOM kill would.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	crash := len(args) > 0 && args[0] == "--crash"
	if crash {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: agent [--crash] tools | <tool> [name=value ...]")
	}
	api := os.Getenv("PAYMENTS_API_URL")
	if api == "" {
		api = "http://localhost:8000"
	}

	upstream := api
	acted := make(chan struct{}, 1)
	if crash {
		// A relay that lets the request reach the API and holds the reply.
		target, err := url.Parse(api)
		if err != nil {
			return err
		}
		relay := httputil.NewSingleHostReverseProxy(target)
		relay.ModifyResponse = func(*http.Response) error {
			acted <- struct{}{}
			select {} // the reply never goes back
		}
		srv := httptest.NewServer(relay)
		upstream = srv.URL
	}

	// writgate's own stderr (checkpoints, warnings) is left off the screen.
	cmd := exec.Command("writgate", "serve", "--spec", "openapi.json", "--policy", "writgate.yaml", "--upstream", upstream)
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "demo-agent", Version: "1.0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		return fmt.Errorf("start writgate: %w", err)
	}

	if args[0] == "tools" {
		defer func() { _ = cs.Close() }()
		res, err := cs.ListTools(ctx, nil)
		if err != nil {
			return err
		}
		for _, t := range res.Tools {
			fmt.Println(" ", t.Name)
		}
		return nil
	}

	params := &mcp.CallToolParams{Name: args[0], Arguments: arguments(args[1:])}
	if crash {
		go func() { _, _ = cs.CallTool(ctx, params) }()
		select {
		case <-acted:
		case <-time.After(20 * time.Second):
			return fmt.Errorf("the call never reached the API")
		}
		if err := cmd.Process.Kill(); err != nil {
			return err
		}
		fmt.Println("  writgate was killed (kill -9) after the API acted, before the reply arrived")
		return nil
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(ctx, params)
	if err != nil {
		return err
	}
	text := ""
	if len(res.Content) > 0 {
		if t, ok := res.Content[0].(*mcp.TextContent); ok {
			text = t.Text
		}
	}
	if res.IsError {
		fmt.Println("  refused:", text)
		return nil
	}
	show(text)
	return nil
}

// arguments turns name=value pairs into tool arguments. A value that reads
// as a whole number is sent as one.
func arguments(pairs []string) map[string]any {
	out := map[string]any{}
	for _, p := range pairs {
		name, value, _ := strings.Cut(p, "=")
		if n, err := strconv.Atoi(value); err == nil {
			out[name] = n
		} else {
			out[name] = value
		}
	}
	return out
}

// fields are the parts of a charge or refund worth a line on screen.
var fields = []string{"id", "amount", "description", "amount_refunded", "status"}

// show prints a result: one short line per object.
func show(text string) {
	var v map[string]any
	if json.Unmarshal([]byte(text), &v) != nil {
		fmt.Println(" ", text)
		return
	}
	items, isList := v["data"].([]any)
	if !isList {
		items = []any{v}
	}
	for _, item := range items {
		obj, _ := item.(map[string]any)
		var parts []string
		for _, f := range fields {
			if val, ok := obj[f]; ok && val != nil {
				b, _ := json.Marshal(val)
				parts = append(parts, f+"="+string(b))
			}
		}
		fmt.Println(" ", strings.Join(parts, "  "))
	}
}
