package server

import (
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/mattchris3/writgate/internal/audit"
)

// awaySink is a log that can't be reached from a given write on, until it is
// back. The line of that write can still have arrived.
type awaySink struct {
	audit.Sink
	mu      sync.Mutex
	from    int // 0 is never
	arrives bool
	writes  int
	last    string
}

func (s *awaySink) Write(line []byte, durable bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	away := s.from > 0 && s.writes >= s.from
	if s.last != string(line) && (!away || s.arrives) {
		if err := s.Sink.Write(line, durable); err != nil {
			return err
		}
		s.last = string(line)
	}
	if away {
		return fmt.Errorf("%w: gone", audit.ErrUnavailable)
	}
	return nil
}

func (s *awaySink) back() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.from = 0
}

func (s *awaySink) leave(next int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.from = s.writes + next
}

// away starts a sink that is out of reach from the given write on.
func away(from int, arrives bool) (*awaySink, func(audit.Sink) audit.Sink) {
	s := &awaySink{from: from, arrives: arrives}
	return s, func(file audit.Sink) audit.Sink { s.Sink = file; return s }
}

// intact checks the log, and that it leaves no call unknown or waiting.
func intact(t *testing.T, path string) *audit.Report {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rep, err := audit.Verify(f, nil)
	if err != nil || !rep.OK() || len(rep.Unknown) != 0 || slices.ContainsFunc(rep.Approvals, audit.Approval.Open) {
		t.Errorf("report = %+v, %v", rep, err)
	}
	return rep
}

func TestNothingIsSentWhileTheLogIsAway(t *testing.T) {
	for _, arrives := range []bool{false, true} {
		sink, wrap := away(1, arrives)
		a := startAudited(t, demo, auditOpts{sink: wrap})
		args := map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"}
		if res := a.call(t, "create_refund", args); text(res) != AwayMessage {
			t.Fatalf("result = %s", text(res))
		}
		if res := a.call(t, "list_charges", nil); text(res) != AwayMessage || a.hits() != 0 {
			t.Errorf("a read: %s (upstream hits %d)", text(res), a.hits())
		}
		sink.back()
		if res := a.call(t, "create_refund", args); res.IsError || a.writes() != 1 {
			t.Errorf("once it is back: %s (writes %d)", text(res), a.writes())
		}
		intact(t, a.path)
	}
}

// The refund happened, so the agent has to hear about it, and nothing it
// tries during the outage may pay again.
func TestAnOutcomeIsWrittenOnceTheLogIsBack(t *testing.T) {
	for _, arrives := range []bool{false, true} {
		sink, wrap := away(2, arrives)
		a := startAudited(t, demo, auditOpts{sink: wrap})
		if res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-1"}); res.IsError {
			t.Fatalf("result = %s", text(res))
		}
		if res := a.call(t, "create_refund", map[string]any{"charge_id": "ch_1", "Idempotency-Key": "refund-2"}); text(res) != AwayMessage || a.writes() != 1 {
			t.Errorf("during the outage: %s (writes %d)", text(res), a.writes())
		}
		sink.back()
		_ = a.call(t, "list_charges", nil)
		if rep := intact(t, a.path); rep.Records != 4 {
			t.Errorf("records = %+v", a.records(t))
		}
	}
}

// A refund with an unknown result is looked up during the outage. What was
// found must be written once, or the log would look tampered with.
func TestALookupDuringAnOutageIsWrittenOnce(t *testing.T) {
	sink, wrap := away(0, true)
	a := startAudited(t, demo, auditOpts{sink: wrap, settle: -1})
	a.setAPI(api(noResponse))
	args := func(key string) map[string]any { return map[string]any{"charge_id": "ch_1", "Idempotency-Key": key} }
	_ = a.call(t, "create_refund", args("refund-1"))
	a.setAPI(api(created))
	sink.leave(1)
	for range 3 {
		if res := a.call(t, "create_refund", args("refund-2")); !res.IsError || a.writes() != 1 {
			t.Errorf("during the outage: %s (writes %d)", text(res), a.writes())
		}
	}
	sink.back()
	if res := a.call(t, "create_refund", args("refund-2")); res.IsError || a.writes() != 2 {
		t.Errorf("once it is back: %s (writes %d)", text(res), a.writes())
	}
	intact(t, a.path)
}

func TestApprovalsDuringAnOutage(t *testing.T) {
	// Held, approved, intent, outcome.
	for from := 1; from <= 4; from++ {
		for _, arrives := range []bool{false, true} {
			t.Run(fmt.Sprintf("write %d, arrives=%v", from, arrives), func(t *testing.T) {
				sink, wrap := away(from, arrives)
				o := startOffice(t, auditOpts{sink: wrap}, 0)
				res := o.call(t, "create_refund", refund("k1", 500))
				if from > 1 {
					id := res.StructuredContent.(map[string]any)["approval_id"].(string)
					code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", "")
					if from == 4 {
						if code != 200 || o.writes() != 1 {
							t.Errorf("approve = %d, %v (writes %d)", code, v, o.writes())
						}
					} else if code != 503 || v["error"] != ErrAway.Error() || o.writes() != 0 {
						t.Errorf("approve = %d, %v (writes %d)", code, v, o.writes())
					} else if res := o.status(t, id); text(res) != AwayMessage {
						t.Errorf("the agent is told: %s", text(res))
					}
				} else if text(res) != AwayMessage {
					t.Errorf("result = %s", text(res))
				}
				sink.back()
				if from < 4 { // it can be asked for again, and approved
					id := o.ask(t, refund("k1", 500))
					if code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 200 || o.writes() != 1 {
						t.Errorf("once it is back: approve = %d, %v (writes %d)", code, v, o.writes())
					}
				}
				_ = o.call(t, "list_charges", nil)
				intact(t, o.path)
			})
		}
	}
}

func TestARejectionCountsDuringAnOutage(t *testing.T) {
	for _, arrives := range []bool{false, true} {
		sink, wrap := away(2, arrives)
		o := startOffice(t, auditOpts{sink: wrap}, 0)
		id := o.ask(t, refund("k1", 500))
		if code, v := o.http(t, matthewKey, "POST", "/"+id+"/reject", `{"reason": "no"}`); code != 200 {
			t.Errorf("reject = %d, %v", code, v)
		}
		sink.back()
		_ = o.call(t, "list_charges", nil)
		rep := intact(t, o.path)
		if o.writes() != 0 || len(rep.Approvals) != 1 || rep.Approvals[0].Decision != audit.ResultRejected {
			t.Errorf("approvals = %+v", rep.Approvals)
		}
	}
}

// The approval is stored, and then the log goes away before the request is
// written down. The approval must not stay open.
func TestAnOutageRightAfterAnApproval(t *testing.T) {
	checks, wrap := away(1, false)
	wrap(audit.WriterSink{W: io.Discard})
	o := startOffice(t, auditOpts{opts: audit.Options{Checkpoints: checks, Every: 2}}, 0)
	id := o.ask(t, refund("k1", 500))
	if code, v := o.http(t, matthewKey, "POST", "/"+id+"/approve", ""); code != 503 || v["error"] != ErrAway.Error() || o.writes() != 0 {
		t.Errorf("approve = %d, %v (writes %d)", code, v, o.writes())
	}
	checks.back()
	_ = o.call(t, "list_charges", nil)
	if rep := intact(t, o.path); len(rep.Approvals) != 1 || rep.Approvals[0].Decision != audit.ResultCancelled {
		t.Errorf("approvals = %+v", rep.Approvals)
	}
}
