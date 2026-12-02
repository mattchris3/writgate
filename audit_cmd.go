package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mattchris3/writgate/internal/audit"
)

// checkpointsPath is where a log's checkpoints go unless a flag says
// otherwise: next to it, as "<name>.checkpoints.jsonl".
func checkpointsPath(log string) string {
	return strings.TrimSuffix(log, ".jsonl") + ".checkpoints.jsonl"
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return runAuditVerify(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, "Usage: writgate audit verify [--checkpoints FILE] [LOG]\n")
	return 2
}

// runAuditVerify implements `writgate audit verify`. It only reads, so it
// is safe to run while writgate is serving. Exit code 0 means the log is
// intact, 1 that it is not.
func runAuditVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cpFlag := fs.String("checkpoints", "", `checkpoints file (default: next to the log), or "none" to check the chain only`)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: writgate audit verify [--checkpoints FILE] [LOG]\n\nLOG defaults to %s.\n\n", defaultAuditLog)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	logPath := defaultAuditLog
	if fs.NArg() == 1 {
		logPath = fs.Arg(0)
	}
	log, err := os.Open(logPath)
	if err != nil {
		fmt.Fprintf(stderr, "writgate: open audit log: %v\n", err)
		return 1
	}
	defer func() { _ = log.Close() }()

	// Checkpoints given by flag must exist. The default file may be
	// missing, and then only the chain is checked, which the report says.
	var checkpoints io.Reader
	cpPath := *cpFlag
	if cpPath == "" {
		cpPath = checkpointsPath(logPath)
	}
	if cpPath != "none" {
		f, err := os.Open(cpPath)
		switch {
		case err == nil:
			defer func() { _ = f.Close() }()
			checkpoints = f
		case *cpFlag != "" || !os.IsNotExist(err):
			fmt.Fprintf(stderr, "writgate: open checkpoints: %v\n", err)
			return 1
		}
	}

	rep, err := audit.Verify(log, checkpoints)
	if err != nil {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	printReport(stdout, logPath, cpPath, checkpoints != nil, rep)
	if !rep.OK() {
		return 1
	}
	return 0
}

func printReport(w io.Writer, logPath, cpPath string, hasCheckpoints bool, rep *audit.Report) {
	fmt.Fprintf(w, "%s: %d records\n", logPath, rep.Records)
	chainOK, checkpointsOK := true, true
	for _, p := range rep.Problems {
		if p.Checkpoint {
			checkpointsOK = false
		} else {
			chainOK = false
		}
	}
	if chainOK {
		fmt.Fprintln(w, "chain:       ok, every record follows the one before it")
	} else {
		fmt.Fprintln(w, "chain:       BROKEN")
	}
	switch {
	case !hasCheckpoints:
		fmt.Fprintln(w, "checkpoints: none found, so only the chain was checked. A log rewritten from some point on with its hashes recomputed, or cut short, would not be noticed.")
	case rep.Checkpoints == 0:
		fmt.Fprintf(w, "checkpoints: %s is empty\n", cpPath)
	default:
		state := "ok"
		if !checkpointsOK {
			state = "MISMATCH"
		}
		fmt.Fprintf(w, "checkpoints: %s, %d read from %s, the newest matching one covers record %d\n", state, rep.Checkpoints, cpPath, rep.Checkpointed)
		if after := uint64(rep.Records) - min(rep.Checkpointed, uint64(rep.Records)); after > 0 && rep.OK() {
			fmt.Fprintf(w, "             the last %d records have no checkpoint yet; removing them from the end would not be noticed\n", after)
		}
	}
	if rep.CutOff {
		fmt.Fprintln(w, "note:        the last line is cut off (a write was interrupted); writgate removes it at its next start")
	}
	if !rep.OK() {
		fmt.Fprintf(w, "\nTAMPERED OR DAMAGED, %d problem(s):\n", len(rep.Problems))
		for _, p := range rep.Problems {
			fmt.Fprintf(w, "  %s\n", p)
		}
	}
	if len(rep.Unknown) > 0 {
		fmt.Fprintf(w, "\nresult unknown, %d call(s):\n", len(rep.Unknown))
		for _, r := range rep.Unknown {
			key := "no Idempotency-Key"
			if r.Request != nil && r.Request.IdempotencyKey != "" {
				key = "Idempotency-Key " + r.Request.IdempotencyKey
			}
			fmt.Fprintf(w, "  record %d  %s  %s  %s  call %s\n", r.Seq, r.Time, r.Tool, key, r.CallID)
		}
	}
	if rep.OK() {
		fmt.Fprintln(w, "\nOK")
	}
}
