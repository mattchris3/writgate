// Command writgate serves an OpenAPI-described API as safe MCP tools,
// enforcing a permission policy and writing a tamper-evident audit log.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/mattchris3/writgate/internal/version"
)

const usage = `writgate: no agent action without a writ.

Usage:
  writgate <command> [flags]

Commands:
  serve          Serve an OpenAPI spec as MCP tools, over stdio or HTTP
  tools <spec>   List the MCP tools an OpenAPI spec turns into
  audit verify   Check the audit log's hash chain and checkpoints
  audit recover  Settle calls whose result is unknown
  audit settle   Record what happened to a call recovery can't look up
  version        Print the writgate version
  help           Show this help
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "writgate", versionLine())
		return 0
	case "serve":
		return runServe(args[1:], stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "tools":
		return runTools(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "writgate: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// versionLine is the version, with the commit and build date when the build
// recorded them.
func versionLine() string {
	line := resolveVersion()
	if version.Commit != "" && version.Date != "" {
		line += fmt.Sprintf(" (commit %s, built %s)", version.Commit, version.Date)
	}
	return line
}

// resolveVersion prefers a version set with -ldflags, then the module
// version recorded by `go install module@version`.
func resolveVersion() string {
	if version.Version != "dev" {
		return version.Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version.Version
}
