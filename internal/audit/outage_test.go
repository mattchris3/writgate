package audit

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// awaySink is a store that can't be reached now and then. Like a lost
// connection, it can have stored a line it gave no answer for.
type awaySink struct {
	mu     sync.Mutex
	lines  []string
	away   bool
	stores bool // while away, the line arrives and the answer is lost
	tries  int
}

func (*awaySink) Last() []byte { return nil }
func (*awaySink) Close() error { return nil }
func (s *awaySink) Write(line []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tries++
	if there := len(s.lines) > 0 && s.lines[len(s.lines)-1] == string(line); !there && (!s.away || s.stores) {
		s.lines = append(s.lines, string(line))
	}
	if s.away {
		return fmt.Errorf("%w: gone", ErrUnavailable)
	}
	return nil
}

func (s *awaySink) set(away, stores bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.away, s.stores = away, stores
}

func (s *awaySink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(append(s.lines, ""), "\n")
}

func TestTheLogGoesOnAfterAnOutage(t *testing.T) {
	for _, arrives := range []bool{false, true} {
		t.Run(fmt.Sprintf("arrives=%v", arrives), func(t *testing.T) {
			sink := &awaySink{}
			l, _ := New(sink, Options{})
			add := func(kind, call string, durable bool) error {
				r := &Record{Type: kind, CallID: call, Tool: "t"}
				if kind == TypeOutcome {
					r.IntentSeq, r.Result = 1, ResultCompleted
				}
				_, err := l.Append(r, durable)
				return err
			}
			if err := add(TypeIntent, "a", true); err != nil {
				t.Fatal(err)
			}
			sink.set(true, arrives)
			// The outcome only has to be written in its turn.
			if err := add(TypeOutcome, "a", false); err != nil {
				t.Fatalf("a record that can wait: %v", err)
			}
			// A new call is refused before it gets a place in the log.
			if err := add(TypeDenied, "b", true); err == nil || Kept(err) || l.Err() != nil {
				t.Fatalf("a record that can't wait: %v, stopped: %v", err, l.Err())
			}
			sink.set(false, false)
			if err := add(TypeDenied, "c", true); err != nil {
				t.Fatal(err)
			}
			rep, err := Verify(strings.NewReader(sink.text()), nil)
			if err != nil || !rep.OK() || rep.Records != 3 || len(rep.Unknown) != 0 {
				t.Errorf("report = %+v, %v\n%s", rep, err, sink.text())
			}
		})
	}
}

func TestARecordInDoubtKeepsItsPlace(t *testing.T) {
	for _, arrives := range []bool{false, true} {
		sink := &awaySink{}
		l, _ := New(sink, Options{})
		sink.set(true, arrives)
		seq, err := l.Append(&Record{Type: TypeIntent, CallID: "a", Tool: "t"}, true)
		if !Kept(err) || seq != 1 {
			t.Fatalf("Append = %d, %v", seq, err)
		}
		if _, err := l.Append(&Record{Type: TypeOutcome, CallID: "a", IntentSeq: seq, Tool: "t", Result: ResultNotSent}, false); err != nil {
			t.Fatal(err)
		}
		sink.set(false, false)
		l.again() // the timer
		if rep, err := Verify(strings.NewReader(sink.text()), nil); err != nil || !rep.OK() || rep.Records != 2 {
			t.Errorf("report = %+v, %v\n%s", rep, err, sink.text())
		}
	}
}

func TestCheckpointsWaitTheirTurn(t *testing.T) {
	sink, checks := &awaySink{}, &awaySink{}
	var printed []string
	l, _ := New(sink, Options{Checkpoints: checks, Every: 2, OnCheckpoint: func(line []byte) { printed = append(printed, string(line)) }})
	_, _ = l.Append(&Record{Type: TypeIntent, CallID: "a", Tool: "t"}, true)
	sink.set(true, false)
	checks.set(true, true)
	_, _ = l.Append(&Record{Type: TypeOutcome, CallID: "a", IntentSeq: 1, Tool: "t", Result: ResultCompleted}, false)
	if len(printed) != 0 || checks.tries != 0 {
		t.Error("a checkpoint went out before the record it covers was stored")
	}
	sink.set(false, false)
	l.again()
	checks.set(false, false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(strings.NewReader(sink.text()), strings.NewReader(checks.text()))
	if err != nil || !rep.OK() || rep.Checkpointed != 2 || len(printed) != 1 {
		t.Errorf("report = %+v, %v, printed %q", rep, err, printed)
	}
}

func TestClosingSaysWhatWasNotWritten(t *testing.T) {
	sink := &awaySink{}
	l, _ := New(sink, Options{})
	sink.set(true, false)
	_, _ = l.Append(&Record{Type: TypeIntent, CallID: "a", Tool: "t"}, true)
	if err := l.Close(); err == nil || !strings.Contains(err.Error(), "1 line(s) were not written") {
		t.Errorf("Close = %v", err)
	}
}

func TestCallsThatWaitedOutAFailureAreNotTriedAgain(t *testing.T) {
	sink := &slowAway{}
	l, _ := New(sink, Options{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { _, _ = l.Append(&Record{Type: TypeDenied, Tool: "t"}, true) })
	}
	wg.Wait()
	if sink.tries > 3 {
		t.Errorf("%d calls at once took %d tries", 20, sink.tries)
	}
}

type slowAway struct{ awaySink }

func (s *slowAway) Write([]byte, bool) error {
	s.tries++
	time.Sleep(200 * time.Millisecond)
	return ErrUnavailable
}

// The copy of the checkpoints outside the database is writgate's output, as
// a log collector kept it.
func TestCheckpointsAreFoundInSavedOutput(t *testing.T) {
	sink := &awaySink{}
	var out strings.Builder
	out.WriteString("writgate: serving MCP on http://127.0.0.1:8080/mcp\n")
	l, _ := New(sink, Options{Checkpoints: &awaySink{}, Every: 1, OnCheckpoint: func(line []byte) {
		fmt.Fprintf(&out, "gate-1  | writgate: checkpoint %s\ntime=x level=WARN msg=y\n", line)
	}})
	for range 3 {
		_, _ = l.Append(&Record{Type: TypeDenied, Tool: "t"}, true)
	}
	rep, err := Verify(strings.NewReader(sink.text()), strings.NewReader(out.String()))
	if err != nil || !rep.OK() || rep.Checkpoints != 3 {
		t.Errorf("report = %+v, %v", rep, err)
	}
	cut := strings.Join(strings.SplitAfter(sink.text(), "\n")[:2], "")
	if rep, err := Verify(strings.NewReader(cut), strings.NewReader(out.String())); err != nil || rep.OK() {
		t.Errorf("a log cut short passes: %+v, %v", rep, err)
	}
	if _, err := Verify(strings.NewReader(sink.text()), strings.NewReader("nothing here\n")); err == nil {
		t.Error("a file without checkpoints passes")
	}
}
