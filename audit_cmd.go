package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/openapi"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// checkpointsPath is where a log's checkpoints go unless a flag says
// otherwise: next to it, as "<name>.checkpoints.jsonl".
func checkpointsPath(log string) string {
	return strings.TrimSuffix(log, ".jsonl") + ".checkpoints.jsonl"
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "verify":
			return runAuditVerify(args[1:], stdout, stderr)
		case "recover":
			return runAuditRecover(args[1:], stdout, stderr)
		case "settle":
			return runAuditSettle(args[1:], stdout, stderr)
		case "schema":
			fmt.Fprint(stdout, audit.PostgresSchema)
			return 0
		}
	}
	fmt.Fprint(stderr, "Usage: writgate audit verify [--checkpoints FILE] [LOG]\n"+
		"       writgate audit recover --spec FILE --upstream URL [LOG]\n"+
		"       writgate audit settle --record N --result applied|not_applied --note TEXT [LOG]\n"+
		"       writgate audit schema\n\n"+
		"With --audit-postgres instead of LOG, the log is in the database at "+auditURLEnv+".\n"+
		"schema prints the SQL that creates its tables.\n")
	return 2
}

// runAuditSettle implements `writgate audit settle`: a person records what
// happened to a call recovery can't look up. It only adds a record, and
// only for a call whose result is unknown. Like recover, it can't run while
// writgate is serving on the same log.
func runAuditSettle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit settle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seq := fs.Uint64("record", 0, "number of the call's record, as audit verify lists it (required)")
	result := fs.String("result", "", "what happened: applied or not_applied (required)")
	note := fs.String("note", "", "who checked it, and how; it is written to the log as it is, so leave out customer data (required)")
	cpFlag := fs.String("audit-checkpoints", "", "checkpoints file (default: next to the audit log)")
	inPostgres := postgresFlag(fs)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: writgate audit settle --record N --result applied|not_applied --note TEXT [LOG]\n\nLOG defaults to %s.\n\n", defaultAuditLog)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	*note = strings.TrimSpace(*note)
	if *seq == 0 || *note == "" || *result != audit.ResultApplied && *result != audit.ResultNotApplied || fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	place, err := placeAudit(*inPostgres, fs.Arg(0), *cpFlag)
	if err == nil {
		err = place.exists()
	}
	if err != nil {
		return fail(err)
	}
	log, err := place.open(context.Background(), audit.Options{}, quiet(stderr))
	if err != nil {
		return fail(err)
	}
	pending, err := recovery.Pending(place.source())
	if err == nil {
		i := slices.IndexFunc(pending, func(r audit.Record) bool { return r.Seq == *seq })
		if i < 0 {
			err = fmt.Errorf("record %d is not a call with an unknown result; audit verify lists those", *seq)
		} else {
			_, err = log.Append(&audit.Record{Type: audit.TypeRecovered, CallID: pending[i].CallID, IntentSeq: *seq, Tool: pending[i].Tool,
				Rule: audit.RulePerson, Result: *result, Error: "settled by a person: " + *note}, true)
		}
	}
	if closeErr := log.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "record %d settled: %s\n", *seq, *result)
	return 0
}

// runAuditRecover implements `writgate audit recover`: settle the calls
// whose result is unknown by looking them up in the API, without serving.
// It writes to the log, so it can't run while writgate is serving on the
// same log; serve does the same thing when it starts. Exit code 0 means
// nothing is left unknown.
func runAuditRecover(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit recover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	spec := fs.String("spec", "", "OpenAPI 3.0/3.1 spec file (required)")
	up := fs.String("upstream", "", "base URL of the API (required)")
	cpFlag := fs.String("audit-checkpoints", "", "checkpoints file (default: next to the audit log)")
	inPostgres := postgresFlag(fs)
	remote := fs.Bool("allow-remote-refs", false, "fetch $refs over HTTP(S)")
	timeout := fs.Duration("timeout", 30*time.Second, "timeout for each lookup")
	settleAfter := fs.Duration("settle-after", recovery.DefaultSettleAfter, "how old a call must be before \"the API has nothing for it\" settles it")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s=... writgate audit recover --spec FILE --upstream URL [LOG]\n\nLOG defaults to %s.\n\n", apiKeyEnv, defaultAuditLog)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *spec == "" || *up == "" || fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "writgate: --timeout must be positive")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 1
	}
	place, err := placeAudit(*inPostgres, fs.Arg(0), *cpFlag)
	if err == nil {
		err = place.exists()
	}
	if err != nil {
		return fail(err)
	}
	doc, err := openapi.LoadFile(*spec, openapi.Options{AllowRemoteRefs: *remote})
	if err != nil {
		return fail(err)
	}
	ts, _, err := tools.Build(doc)
	if err != nil {
		return fail(err)
	}
	key := os.Getenv(apiKeyEnv)
	client, err := upstream.New(*up, upstream.Options{APIKey: key, Timeout: *timeout, UserAgent: "writgate/" + resolveVersion()})
	if err != nil {
		return fail(err)
	}
	log, err := place.open(context.Background(), audit.Options{}, quiet(stderr))
	if err != nil {
		return fail(err)
	}

	wait := *settleAfter
	if wait <= 0 {
		wait = -1 // at once; zero would mean the default
	}
	count := 0
	unresolved, err := recoverPending(context.Background(), place.source(), &recovery.Recoverer{Client: client, Tools: ts, Log: log, Secrets: append(place.secrets(), key), SettleAfter: wait},
		func(s recovery.Settled) {
			count++
			fmt.Fprintf(stdout, "record %d  %s  %-11s  %s\n", s.Intent.Seq, s.Intent.Tool, s.Result, s.Detail)
		})
	if closeErr := log.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fail(err)
	}
	switch {
	case count == 0:
		fmt.Fprintln(stdout, "nothing to recover: no call has an unknown result")
	case len(unresolved) > 0:
		fmt.Fprintf(stdout, "\n%d of %d call(s) still unknown\n", len(unresolved), count)
		return 1
	default:
		fmt.Fprintf(stdout, "\n%d call(s) settled\n", count)
	}
	return 0
}

// runAuditVerify implements `writgate audit verify`. It only reads, so it
// is safe to run while writgate is serving. Exit code 0 means the log is
// intact, 1 that it is not.
func runAuditVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cpFlag := fs.String("checkpoints", "", `checkpoints file (default: next to the log), or "none" to check the chain only; a saved copy of writgate's output works too`)
	inPostgres := postgresFlag(fs)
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
	// The checkpoints to compare a database with can be in a file: the copy
	// that whoever runs the database can't reach.
	name := fs.Arg(0)
	given := *cpFlag
	if *inPostgres {
		given = ""
	}
	place, err := placeAudit(*inPostgres, name, given)
	if err != nil {
		fmt.Fprintf(stderr, "writgate: %v\n", err)
		return 2
	}
	var log, checkpoints io.Reader
	cpPath := *cpFlag
	if place.db != nil {
		r, err := audit.ReadPostgres(context.Background(), place.db)
		if err != nil {
			fmt.Fprintf(stderr, "writgate: %v\n", err)
			return 1
		}
		defer func() { _ = r.Close() }()
		log = r.Log()
		if cpPath == "" {
			cpPath, checkpoints = "the same database", r.Checkpoints()
		}
	} else {
		f, err := os.Open(place.path)
		if err != nil {
			fmt.Fprintf(stderr, "writgate: open audit log: %v\n", err)
			return 1
		}
		defer func() { _ = f.Close() }()
		log, cpPath = f, place.checkpoints
	}

	// Checkpoints given by flag must exist. The default file may be
	// missing, and then only the chain is checked, which the report says.
	if cpPath != "none" && checkpoints == nil {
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
	printReport(stdout, place.String(), cpPath, checkpoints != nil, rep)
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
			if after == 1 {
				fmt.Fprintln(w, "             the last record has no checkpoint yet; removing it from the end would not be noticed")
			} else {
				fmt.Fprintf(w, "             the last %d records have no checkpoint yet; removing them from the end would not be noticed\n", after)
			}
		}
	}
	if len(rep.Approvals) > 0 {
		sent := 0
		for _, a := range rep.Approvals {
			if a.Sent {
				sent++
			}
		}
		fmt.Fprintf(w, "approvals:   %d calls were held for a person, %d approved and sent\n", len(rep.Approvals), sent)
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
	waiting := slices.DeleteFunc(slices.Clone(rep.Approvals), func(a audit.Approval) bool { return !a.Open() })
	if len(waiting) > 0 {
		fmt.Fprintf(w, "\nwaiting for a person, %d call(s):\n", len(waiting))
		for _, a := range waiting {
			fmt.Fprintf(w, "  record %d  %s  %s  expires %s  approval %s\n", a.Held.Seq, a.Held.Time, a.Held.Tool, a.Held.Expires, a.Held.CallID)
		}
	}
	if rep.OK() {
		fmt.Fprintln(w, "\nOK")
	}
}
