package audit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// written is a log of n calls (intent + outcome, so 2n records) with a
// checkpoint every 4 records.
type written struct {
	log, cps string // file paths
}

func write(t *testing.T, calls int) written {
	t.Helper()
	dir := t.TempDir()
	w := written{log: filepath.Join(dir, "a.jsonl"), cps: filepath.Join(dir, "a.checkpoints.jsonl")}
	l := w.open(t)
	for i := range calls {
		id := fmt.Sprintf("call-%d", i+1)
		seq, err := l.Append(&Record{Type: TypeIntent, CallID: id, Tool: "create_refund", Request: &Request{Method: "POST", URL: "http://x", IdempotencyKey: "key-" + id}}, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(&Record{Type: TypeOutcome, CallID: id, IntentSeq: seq, Tool: "create_refund", Result: ResultCompleted, Response: &Response{Status: 201}}, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w written) open(t *testing.T) *Log {
	t.Helper()
	sink, err := OpenFile(w.log)
	if err != nil {
		t.Fatal(err)
	}
	cps, err := OpenFile(w.cps)
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(sink, Options{Checkpoints: cps, Every: 4, Interval: -1})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (w written) lines(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(w.log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(data), "\n"), "\n")
}

func (w written) rewrite(t *testing.T, lines []string) {
	t.Helper()
	text := strings.Join(lines, "")
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if err := os.WriteFile(w.log, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w written) verify(t *testing.T, withCheckpoints bool) *Report {
	t.Helper()
	log, err := os.ReadFile(w.log)
	if err != nil {
		t.Fatal(err)
	}
	var rep *Report
	if withCheckpoints {
		cps, err := os.ReadFile(w.cps)
		if err != nil {
			t.Fatal(err)
		}
		rep, err = Verify(bytes.NewReader(log), bytes.NewReader(cps))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	rep, err = Verify(bytes.NewReader(log), nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func ranges(rep *Report) string {
	var out []string
	for _, p := range rep.Problems {
		out = append(out, fmt.Sprintf("%d-%d", p.From, p.To))
	}
	return strings.Join(out, " ")
}

// rechain rewrites lines[from:] so every prev and seq is consistent again,
// as someone covering their tracks would.
func rechain(t *testing.T, lines []string, from int) {
	t.Helper()
	for i := from; i < len(lines); i++ {
		prev := ""
		if i > 0 {
			prev = hashLine([]byte(strings.TrimSuffix(lines[i-1], "\n")))
		}
		line := strings.TrimSuffix(lines[i], "\n")
		at := strings.LastIndex(line, `"prev":"`)
		line = line[:at] + `"prev":"` + prev + `"}`
		seqAt := strings.Index(line, `"seq":`) + len(`"seq":`)
		line = line[:seqAt] + fmt.Sprint(i+1) + line[seqAt+strings.Index(line[seqAt:], ","):]
		lines[i] = line + "\n"
	}
}

func TestAnUntouchedLogVerifies(t *testing.T) {
	w := write(t, 5) // 10 records, checkpoints at 4, 8 and (at close) 10
	rep := w.verify(t, true)
	if !rep.OK() || rep.Records != 10 || rep.Checkpoints != 3 || rep.Checkpointed != 10 || len(rep.Unknown) != 0 || rep.CutOff {
		t.Errorf("report = %+v", rep)
	}

	// Still intact after a restart adds to it.
	l := w.open(t)
	if _, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, true); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if rep := w.verify(t, true); !rep.OK() || rep.Records != 11 || rep.Checkpointed != 11 {
		t.Errorf("after restart: %+v", rep)
	}
}

func TestTampering(t *testing.T) {
	tests := []struct {
		name   string
		tamper func(t *testing.T, lines []string) []string
		chain  string // problem ranges from the chain alone
		all    string // problem ranges with checkpoints
	}{
		{
			name: "a record is edited",
			tamper: func(_ *testing.T, l []string) []string {
				l[4] = strings.Replace(l[4], `"key-call-3"`, `"key-call-X"`, 1)
				return l
			},
			chain: "5-6", all: "5-6",
		},
		{
			name:   "a record is removed from the middle",
			tamper: func(_ *testing.T, l []string) []string { return append(l[:6], l[7:]...) },
			// Record 7 is gone; its outcome (8) now answers nothing.
			chain: "7-7 8-8", all: "7-7 8-8",
		},
		{
			name:   "two records are swapped",
			tamper: func(_ *testing.T, l []string) []string { l[2], l[3] = l[3], l[2]; return l },
			chain:  "3-3 4-4 3-4 4-4", all: "3-3 4-4 3-4 4-4",
		},
		{
			name: "a line is replaced by junk",
			tamper: func(_ *testing.T, l []string) []string {
				l[8] = "not json\n"
				return l
			},
			chain: "9-9 9-10 10-10", all: "9-9 9-10 10-10",
		},
		{
			name: "the first record is edited",
			tamper: func(_ *testing.T, l []string) []string {
				l[0] = strings.Replace(l[0], "create_refund", "create_charge", 1)
				return l
			},
			chain: "1-2", all: "1-2",
		},
		{
			// Only checkpoints catch these two.
			name: "a record is edited and every later hash recomputed",
			tamper: func(t *testing.T, l []string) []string {
				l[4] = strings.Replace(l[4], `"key-call-3"`, `"key-call-X"`, 1)
				rechain(t, l, 5)
				return l
			},
			chain: "", all: "5-8 5-10",
		},
		{
			name:   "records are removed from the end",
			tamper: func(_ *testing.T, l []string) []string { return l[:6] },
			chain:  "", all: "7-8 7-10",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := write(t, 5)
			w.rewrite(t, tt.tamper(t, w.lines(t)))
			if got := ranges(w.verify(t, false)); got != tt.chain {
				t.Errorf("chain only: problems at %q, want %q", got, tt.chain)
			}
			rep := w.verify(t, true)
			if got := ranges(rep); got != tt.all {
				t.Errorf("with checkpoints: problems at %q, want %q\n%v", got, tt.all, rep.Problems)
			}
		})
	}
}

func TestUnknownResultsAreListed(t *testing.T) {
	w := write(t, 1)
	l := w.open(t)
	// A call cut off by a crash: an intent and nothing after.
	_, _ = l.Append(&Record{Type: TypeIntent, CallID: "crashed", Tool: "create_refund"}, true)
	// A call that was sent and got no response.
	seq, _ := l.Append(&Record{Type: TypeIntent, CallID: "timeout", Tool: "create_refund"}, true)
	_, _ = l.Append(&Record{Type: TypeOutcome, CallID: "timeout", IntentSeq: seq, Tool: "create_refund", Result: ResultUnknown}, false)
	// A call that was never sent is not unknown.
	seq, _ = l.Append(&Record{Type: TypeIntent, CallID: "invalid", Tool: "create_refund"}, true)
	_, _ = l.Append(&Record{Type: TypeOutcome, CallID: "invalid", IntentSeq: seq, Tool: "create_refund", Result: ResultNotSent}, false)
	_ = l.Close()

	rep := w.verify(t, true)
	if !rep.OK() || len(rep.Unknown) != 2 {
		t.Fatalf("report = %+v", rep)
	}
	got := rep.Unknown[0].CallID + " " + rep.Unknown[1].CallID
	if got != "timeout crashed" && got != "crashed timeout" {
		t.Errorf("unknown = %s", got)
	}
}

func TestAnOutcomeMustAnswerARealIntent(t *testing.T) {
	w := write(t, 1)
	l := w.open(t)
	_, _ = l.Append(&Record{Type: TypeOutcome, CallID: "call-1", IntentSeq: 1, Tool: "create_refund", Result: ResultCompleted}, false)
	_, _ = l.Append(&Record{Type: TypeOutcome, CallID: "nobody", IntentSeq: 99, Tool: "create_refund", Result: ResultCompleted}, false)
	_ = l.Close()
	if got := ranges(w.verify(t, true)); got != "3-3 4-4" {
		t.Errorf("problems at %q, want a second outcome for intent 1 and an outcome for no intent", got)
	}
}

func TestACutOffLastLineIsNotTampering(t *testing.T) {
	w := write(t, 2)
	f, _ := os.OpenFile(w.log, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"v":1,"seq":5,"ti`)
	_ = f.Close()
	rep := w.verify(t, true)
	if !rep.OK() || !rep.CutOff || rep.Records != 4 {
		t.Errorf("report = %+v", rep)
	}
}

func TestCheckpointSchedule(t *testing.T) {
	dir := t.TempDir()
	sink, _ := OpenFile(filepath.Join(dir, "a.jsonl"))
	cps, _ := OpenFile(filepath.Join(dir, "a.checkpoints.jsonl"))
	var seen []string
	l, err := New(sink, Options{Checkpoints: cps, Every: 3, Interval: 30 * time.Millisecond, OnCheckpoint: func(line []byte) { seen = append(seen, string(line)) }})
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(seen)
	}
	add := func(n int) {
		for range n {
			if _, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(3) // by count
	if count() != 1 || !strings.Contains(seen[0], `"seq":3`) {
		t.Fatalf("after 3 records: %v", seen)
	}
	add(1) // by time
	deadline := time.Now().Add(5 * time.Second)
	for count() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if count() != 2 || !strings.Contains(seen[1], `"seq":4`) {
		t.Fatalf("after the interval: %v", seen)
	}
	time.Sleep(60 * time.Millisecond) // nothing new: no checkpoint
	if count() != 2 {
		t.Fatalf("a checkpoint was written with no new record: %v", seen)
	}
	add(1) // at close
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 || !strings.Contains(seen[2], `"seq":5`) {
		t.Errorf("after close: %v", seen)
	}
}

func TestAFailedCheckpointStopsTheLog(t *testing.T) {
	cps := &failingSink{fail: true}
	l, _ := New(&failingSink{}, Options{Checkpoints: cps, Every: 1, Interval: -1})
	if _, err := l.Append(&Record{Type: TypeDenied}, true); err != nil {
		t.Fatalf("the record itself was written, so Append should succeed: %v", err)
	}
	if _, err := l.Append(&Record{Type: TypeDenied}, true); err == nil {
		t.Error("the log accepted a record after a checkpoint failed")
	}
}

func TestOneLogHasOneWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	first, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := OpenFile(path); err == nil {
		_ = second.Close()
		t.Error("the same log was opened twice")
	} else if !strings.Contains(err.Error(), "in use by another writgate") {
		t.Errorf("err = %v", err)
	}
	_ = first.Close()
	again, err := OpenFile(path)
	if err != nil {
		t.Fatalf("the lock wasn't released on close: %v", err)
	}
	_ = again.Close()
}
