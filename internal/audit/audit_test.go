package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func openLog(t *testing.T, path string) *Log {
	t.Helper()
	sink, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(sink)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return time.Date(2026, 12, 2, 18, 0, 0, 5e6, time.FixedZone("x", 3600)) }
	return l
}

func lines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		return nil
	}
	if data[len(data)-1] != '\n' {
		t.Fatalf("log doesn't end with a newline: %q", data)
	}
	return bytes.Split(data[:len(data)-1], []byte("\n"))
}

func TestRecordsAreNumberedAndChained(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l := openLog(t, path)
	for i := range 3 {
		seq, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, i == 0)
		if err != nil || seq != uint64(i+1) {
			t.Fatalf("Append %d = %d, %v", i, seq, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening continues the numbering and the chain.
	l = openLog(t, path)
	if seq, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, true); err != nil || seq != 4 {
		t.Fatalf("Append after reopen = %d, %v", seq, err)
	}
	_ = l.Close()

	got := lines(t, path)
	if len(got) != 4 {
		t.Fatalf("got %d lines, want 4", len(got))
	}
	prev := ""
	for i, line := range got {
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if r.Seq != uint64(i+1) || r.V != Version {
			t.Errorf("line %d: seq = %d, v = %d", i+1, r.Seq, r.V)
		}
		if r.Prev != prev {
			t.Errorf("line %d: prev = %q, want %q", i+1, r.Prev, prev)
		}
		prev = hashLine(line)
	}
}

// The exact bytes of a line are what the chain hashes, so the field order
// and formatting are part of the format.
func TestIntentLineIsExact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l := openLog(t, path)
	_, err := l.Append(&Record{
		Type:      TypeIntent,
		CallID:    "id-1",
		Client:    "claude-code/2.1.0",
		Tool:      "create_refund",
		Arguments: json.RawMessage(`{"amount":500}`),
		Rule:      "allow create_refund",
		Policy:    "sha256:ab",
		Request:   &Request{Method: "POST", URL: "http://x/charges/ch_1/refunds?a=1&b=<2>", IdempotencyKey: "refund-1"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"seq":1,"time":"2026-12-02T17:00:00.005Z","type":"intent","call_id":"id-1","client":"claude-code/2.1.0","tool":"create_refund","arguments":{"amount":500},"rule":"allow create_refund","policy":"sha256:ab","request":{"method":"POST","url":"http://x/charges/ch_1/refunds?a=1&b=<2>","idempotency_key":"refund-1"},"prev":""}`
	if got := string(lines(t, path)[0]); got != want {
		t.Errorf("line =\n%s\nwant\n%s", got, want)
	}
}

func TestOutcomeKeepsZeroDurationAndFalseTruncated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l := openLog(t, path)
	zero := int64(0)
	if _, err := l.Append(&Record{Type: TypeOutcome, CallID: "c", IntentSeq: 1, Tool: "t", Result: ResultCompleted, Duration: &zero, Response: &Response{Status: 204}}, false); err != nil {
		t.Fatal(err)
	}
	got := string(lines(t, path)[0])
	for _, want := range []string{`"duration_ms":0`, `"response":{"status":204,"bytes":0,"truncated":false}`, `"intent_seq":1`} {
		if !strings.Contains(got, want) {
			t.Errorf("line %s is missing %s", got, want)
		}
	}
}

func TestCutOffLastLineIsRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l := openLog(t, path)
	if _, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, true); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	whole := lines(t, path)[0]
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"v":1,"seq":2,"ti`)
	_ = f.Close()

	l = openLog(t, path)
	if seq, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, true); err != nil || seq != 2 {
		t.Fatalf("Append = %d, %v", seq, err)
	}
	_ = l.Close()
	got := lines(t, path)
	if len(got) != 2 || !bytes.Equal(got[0], whole) {
		t.Fatalf("log = %q", got)
	}
	var r Record
	if err := json.Unmarshal(got[1], &r); err != nil || r.Prev != hashLine(whole) {
		t.Errorf("second line %s doesn't chain to the first (%v)", got[1], err)
	}
}

func TestLastLineIsFoundInALargeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l := openLog(t, path)
	big := json.RawMessage(`"` + strings.Repeat("x", 100<<10) + `"`)
	for range 3 {
		if _, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t", Arguments: big}, false); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	l = openLog(t, path)
	if seq, _ := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t"}, false); seq != 4 {
		t.Errorf("seq = %d, want 4", seq)
	}
	_ = l.Close()
}

func TestAFileThatIsNotAnAuditLogIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("shopping list\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	if _, err := New(sink); err == nil {
		t.Error("New accepted a file that isn't an audit log")
	}
	if data, _ := os.ReadFile(path); string(data) != "shopping list\n" {
		t.Errorf("the file was changed: %q", data)
	}
}

func TestAFileWithNoFinalNewlineIsOnlyCutIfItIsAnAuditLog(t *testing.T) {
	for _, content := range []string{"shopping list", "eggs\nmilk", `{"name":"package"}` + "\n{"} {
		path := filepath.Join(t.TempDir(), "notes.txt")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if sink, err := OpenFile(path); err == nil {
			_ = sink.Close()
			t.Errorf("OpenFile accepted %q", content)
		}
		if data, _ := os.ReadFile(path); string(data) != content {
			t.Errorf("the file was changed from %q to %q", content, data)
		}
	}
	// A log whose very first record was cut off is still a log.
	path := filepath.Join(t.TempDir(), "a.jsonl")
	_ = os.WriteFile(path, []byte(`{"v":1,"seq":1,"ti`), 0o600)
	l := openLog(t, path)
	if seq, err := l.Append(&Record{Type: TypeDenied}, true); err != nil || seq != 1 {
		t.Errorf("Append = %d, %v", seq, err)
	}
	_ = l.Close()
}

func TestLogFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	_ = openLog(t, path).Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
}

type failingSink struct{ fail bool }

func (*failingSink) Last() []byte { return nil }
func (s *failingSink) Write([]byte, bool) error {
	if s.fail {
		return errors.New("disk full")
	}
	return nil
}
func (*failingSink) Close() error { return nil }

func TestAFailedWriteStopsTheLog(t *testing.T) {
	sink := &failingSink{}
	l, _ := New(sink)
	if _, err := l.Append(&Record{Type: TypeDenied}, true); err != nil {
		t.Fatal(err)
	}
	sink.fail = true
	if _, err := l.Append(&Record{Type: TypeDenied}, true); err == nil {
		t.Fatal("Append succeeded on a failing sink")
	}
	sink.fail = false // the disk "recovers", but the file's state is unknown
	if _, err := l.Append(&Record{Type: TypeDenied}, true); err == nil || l.Err() == nil {
		t.Error("the log accepted a record after a failed write")
	}
}

func TestWriterSinkStartsANewChain(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(WriterSink{W: &buf})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = l.Append(&Record{Type: TypeDenied, Tool: "t"}, true)
	_, _ = l.Append(&Record{Type: TypeDenied, Tool: "t"}, true)
	got := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(got) != 2 || !strings.Contains(got[0], `"seq":1`) || !strings.Contains(got[1], `"prev":"`+hashLine([]byte(got[0]))+`"`) {
		t.Errorf("output = %q", got)
	}
}

func TestCallIDs(t *testing.T) {
	v7 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 1000 {
		id := NewCallID()
		if !v7.MatchString(id) || seen[id] {
			t.Fatalf("bad or repeated id %q", id)
		}
		seen[id] = true
	}
}
