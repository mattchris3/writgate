// Package audit writes writgate's audit log (docs/SPEC.md section 6): one
// JSON object per line, each carrying the hash of the line before it.
//
// An allowed call writes two records: an "intent" before the upstream
// request is sent and an "outcome" after. A refused call writes one
// "denied" record. An intent with no outcome means writgate stopped
// between the two, so the call's result is unknown.
package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Version is the record format version, written as "v" in every record.
// Readers must ignore fields they don't know, so adding a field does not
// change it; renaming one or changing what a value means does.
const Version = 1

// Record types.
const (
	TypeIntent  = "intent"
	TypeOutcome = "outcome"
	TypeDenied  = "denied"
)

// Results of an outcome record. Whether the API accepted the call is told
// by the HTTP status, not by the result.
const (
	ResultCompleted = "completed" // a response came back
	ResultNotSent   = "not_sent"  // the request never left writgate
	ResultUnknown   = "unknown"   // the request was sent and no response came back
)

// timeLayout is fixed-width UTC with milliseconds, so times line up and
// sort as text.
const timeLayout = "2006-01-02T15:04:05.000Z"

// Record is one line of the log. Fields are written in this order, and a
// field that doesn't apply to a record's type is left out.
type Record struct {
	V         int             `json:"v"`
	Seq       uint64          `json:"seq"`                  // 1, 2, 3, ... with no gaps
	Time      string          `json:"time"`                 //
	Type      string          `json:"type"`                 //
	CallID    string          `json:"call_id"`              // shared by a call's intent and outcome
	IntentSeq uint64          `json:"intent_seq,omitempty"` // outcome: the seq of its intent
	Client    string          `json:"client,omitempty"`     // the MCP client, as "name/version"
	Tool      string          `json:"tool"`                 //
	Arguments json.RawMessage `json:"arguments,omitempty"`  // as the agent sent them, redacted
	Rule      string          `json:"rule,omitempty"`       // the policy rule that decided
	Policy    string          `json:"policy,omitempty"`     // digest of the policy in force
	Request   *Request        `json:"request,omitempty"`    // intent: what will be sent
	Result    string          `json:"result,omitempty"`     // outcome: one of the Result constants
	Error     string          `json:"error,omitempty"`      // outcome: why there is no response
	Duration  *int64          `json:"duration_ms,omitempty"`
	Response  *Response       `json:"response,omitempty"` // outcome: what came back
	Redacted  []string        `json:"redacted,omitempty"` // paths of the values replaced in this record
	Prev      string          `json:"prev"`               // "sha256:<hex>" of the previous line, "" on the first
}

// Request is the upstream request an intent record announces.
type Request struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// Response is the upstream response an outcome record reports. The body is
// in Body when it is JSON that fits, and otherwise in BodyText.
type Response struct {
	Status    int             `json:"status"`
	Bytes     int             `json:"bytes"`     // size of the body as received
	Truncated bool            `json:"truncated"` // the body written here is cut short
	Body      json.RawMessage `json:"body,omitempty"`
	BodyText  string          `json:"body_text,omitempty"`
}

// Log appends records to a sink in order, numbering and chaining them.
// It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	sink Sink
	now  func() time.Time
	seq  uint64
	prev string
	err  error
}

// New returns a Log that continues from the sink's last record, if any.
func New(sink Sink) (*Log, error) {
	l := &Log{sink: sink, now: time.Now}
	if last := sink.Last(); len(last) > 0 {
		seq, ok := recordSeq(last)
		if !ok {
			return nil, fmt.Errorf("audit log: %w", errNotAuditLog)
		}
		l.seq, l.prev = seq, hashLine(last)
	}
	return l, nil
}

// Append numbers, timestamps and chains r, and writes it. With durable set
// it returns only once the record is safely stored.
//
// Any failure is permanent: after a failed write the state of the file is
// unknown, so the Log refuses every later Append with the same error.
func (l *Log) Append(r *Record, durable bool) (seq uint64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return 0, l.err
	}
	r.V, r.Seq, r.Prev = Version, l.seq+1, l.prev
	r.Time = l.now().UTC().Format(timeLayout)
	line, err := encode(r)
	if err == nil {
		err = l.sink.Write(line, durable)
	}
	if err != nil {
		l.err = fmt.Errorf("audit log: %w", err)
		return 0, l.err
	}
	l.seq, l.prev = r.Seq, hashLine(line)
	return r.Seq, nil
}

// Err reports the failure that stopped the Log, or nil.
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close flushes and closes the sink.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sink.Close()
}

// encode renders a record as one line, without the newline. HTML escaping
// is off so "&", "<" and ">" in URLs and bodies stay readable.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// hashLine is the chain rule: the SHA-256 of a line's exact bytes, without
// its newline.
func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewCallID returns a UUIDv7: unique, and sortable by creation time.
func NewCallID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand, Go 1.24+)
	ms := uint64(time.Now().UnixMilli())
	b[0], b[1], b[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
	b[3], b[4], b[5] = byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = b[6]&0x0f | 0x70 // version 7
	b[8] = b[8]&0x3f | 0x80 // variant
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
