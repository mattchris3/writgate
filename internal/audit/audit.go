// Package audit writes writgate's audit log (docs/SPEC.md section 6): one
// JSON object per line, each carrying the hash of the line before it.
//
// An allowed call writes two records: an "intent" before the upstream
// request is sent and an "outcome" after. A refused call writes one
// "denied" record. An intent with no outcome means writgate stopped
// between the two, so the call's result is unknown.
//
// A call that needs a person first writes "held", and then "decided" with the
// person's answer. Only after an approval do the intent and outcome follow.
package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	TypeIntent    = "intent"
	TypeOutcome   = "outcome"
	TypeDenied    = "denied"
	TypeRecovered = "recovered"
	TypeHeld      = "held"    // a call waiting for a person
	TypeDecided   = "decided" // what became of the wait
)

// Results of an outcome record. Whether the API accepted the call is told
// by the HTTP status, not by the result.
const (
	ResultCompleted = "completed" // a response came back
	ResultNotSent   = "not_sent"  // the request never left writgate
	ResultUnknown   = "unknown"   // the request was sent and no response came back
)

// Results of a recovered record, which settles a call whose result was
// unknown. ResultUnknown is used again when it still can't be settled.
const (
	ResultApplied    = "applied"     // the API has the call's result
	ResultNotApplied = "not_applied" // the API has no trace of the call
)

// Results of a decided record. Only an approved call is sent.
const (
	ResultApproved  = "approved"
	ResultRejected  = "rejected"
	ResultExpired   = "expired"   // nobody answered in time
	ResultCancelled = "cancelled" // writgate stopped before it was sent
)

// FormatTime writes a time the way records do.
func FormatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// timeLayout is fixed-width UTC with milliseconds, so times line up and
// sort as text.
const timeLayout = "2006-01-02T15:04:05.000Z"

// RulePerson is the rule of a recovered record a person wrote, with
// `writgate audit settle`.
const RulePerson = "settled by a person"

// Record is one line of the log. Fields are written in this order, and a
// field that doesn't apply to a record's type is left out.
type Record struct {
	V         int             `json:"v"`
	Seq       uint64          `json:"seq"`                  // 1, 2, 3, ... with no gaps
	Time      string          `json:"time"`                 //
	Type      string          `json:"type"`                 //
	CallID    string          `json:"call_id"`              // shared by all records of a call; the approval number
	IntentSeq uint64          `json:"intent_seq,omitempty"` // outcome, recovered: the seq of the intent; denied: of the earlier call in the way
	HeldSeq   uint64          `json:"held_seq,omitempty"`   // decided, and the intent or denied after it: the seq of the held record
	Program   string          `json:"program,omitempty"`    // whose key the call came with, when it has a name
	Client    string          `json:"client,omitempty"`     // the MCP client, as "name/version"
	Tool      string          `json:"tool"`                 //
	Arguments json.RawMessage `json:"arguments,omitempty"`  // as the agent sent them, redacted
	Rule      string          `json:"rule,omitempty"`       // the policy rule that decided
	Policy    string          `json:"policy,omitempty"`     // digest of the policy in force
	Action    string          `json:"action,omitempty"`     // intent of a write: a keyed hash of what it acts on
	Request   *Request        `json:"request,omitempty"`    // intent: what will be sent; recovered: the lookup
	Result    string          `json:"result,omitempty"`     // outcome, recovered, decided: one of the Result constants
	Error     string          `json:"error,omitempty"`      // why there is no response, or how the result was settled
	By        string          `json:"by,omitempty"`         // decided: whose key approved or rejected it
	Expires   string          `json:"expires,omitempty"`    // held: when it is dropped if nobody answers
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

// A Checkpoint says what the log's newest record was at one moment: "record
// Seq had this hash at this time". Kept somewhere the log's writer can't
// rewrite, it catches what the chain alone can't: a log rewritten from some
// point on with every hash recomputed, or cut short.
type Checkpoint struct {
	V    int    `json:"v"`
	Time string `json:"time"`
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"` // hashLine of record Seq
}

// Options configures a Log. The zero value writes no checkpoints.
type Options struct {
	// Checkpoints is where checkpoints are appended. A failed write stops
	// the Log, like a failed record write.
	Checkpoints Sink
	// OnCheckpoint is also given each checkpoint line, e.g. to print it to
	// stderr for a log collector.
	OnCheckpoint func(line []byte)
	// Every writes a checkpoint after this many records. Zero means 100.
	Every int
	// Interval writes a checkpoint this long after a record that hasn't
	// had one yet. Zero means 60 seconds; negative turns the timer off.
	Interval time.Duration
}

// ErrUnavailable is why a record isn't stored when the log can't be reached
// for now, such as a database that is down. It is not a failure of the log:
// a later Append can work again.
var ErrUnavailable = errors.New("the audit log can't be reached")

// keptError is ErrUnavailable for a record that may have been stored.
type keptError struct{ error }

func (e keptError) Unwrap() error { return e.error }

// Kept reports whether the record of a failed Append can still end up in the
// log. Nobody knows whether it was stored, so the Log holds on to it and
// writes it, unless it is there, once the log can be reached. A record that
// takes it back must be appended as well.
func Kept(err error) bool {
	var k keptError
	return errors.As(err, &k)
}

// retryEvery is how often records that wait for the log are tried again.
const retryEvery = 5 * time.Second

// owed is a line that has its place in the log but isn't known to be stored.
type owed struct {
	sink    Sink
	line    []byte
	durable bool
	stored  func() // or nil
}

// Log appends records to a sink in order, numbering and chaining them.
// It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	sink Sink
	opts Options
	now  func() time.Time
	seq  uint64
	prev string // hash of record seq
	err  error

	// owed are the newest lines, oldest first, while the log can't be
	// reached. No call is let through then, so they stay few.
	owed   []owed
	failed time.Time   // when a write last found the log out of reach
	retry  *time.Timer // the next try to write what is owed, or nil

	checkpointed uint64      // seq of the newest checkpoint
	timer        *time.Timer // pending interval checkpoint, or nil
	closed       bool
}

// New returns a Log that continues from the sink's last record, if any.
func New(sink Sink, opts Options) (*Log, error) {
	if opts.Every <= 0 {
		opts.Every = 100
	}
	if opts.Interval == 0 {
		opts.Interval = 60 * time.Second
	}
	l := &Log{sink: sink, opts: opts, now: time.Now}
	if last := sink.Last(); len(last) > 0 {
		seq, ok := recordSeq(last)
		if !ok {
			return nil, fmt.Errorf("audit log: %w", errNotAuditLog)
		}
		l.seq, l.prev = seq, hashLine(last)
	}
	if opts.Checkpoints != nil {
		if last := opts.Checkpoints.Last(); len(last) > 0 {
			seq, ok := recordSeq(last)
			if !ok {
				return nil, errors.New("audit checkpoints: the last line is not a writgate checkpoint")
			}
			l.checkpointed = seq
		}
	}
	return l, nil
}

// Append numbers, timestamps and chains r, and writes it. With durable set
// it returns only once the record is safely stored. Without, it is enough
// that the record will be written in its turn, however long the log can't be
// reached, if writgate keeps running.
//
// ErrUnavailable means that the record isn't stored but later ones can be;
// see Kept. Any other failure is permanent: the state of the log is then
// unknown, so the Log refuses every later Append with the same error.
func (l *Log) Append(r *Record, durable bool) (seq uint64, err error) {
	asked := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return 0, l.err
	}
	if durable && l.failed.After(asked) {
		// The log was found out of reach while this one waited its turn.
		// Trying again for each would make the last wait very long.
		return 0, fmt.Errorf("audit log: %w", ErrUnavailable)
	}
	if durable && len(l.owed) > 0 {
		if err := l.flush(); err != nil {
			return 0, err
		}
	}
	r.V, r.Seq, r.Prev = Version, l.seq+1, l.prev
	r.Error = Shorten(r.Error, MaxText)
	r.Time = FormatTime(l.now())
	line, err := encode(r)
	if err != nil {
		l.err = fmt.Errorf("audit log: %w", err)
		return 0, l.err
	}
	waiting := len(l.owed) > 0
	l.owed = append(l.owed, owed{sink: l.sink, line: line, durable: durable})
	l.seq, l.prev = r.Seq, hashLine(line)
	if !waiting {
		if err := l.flush(); errors.Is(err, ErrUnavailable) {
			if durable {
				return r.Seq, keptError{err}
			}
		} else if err != nil {
			return 0, err
		}
	}
	if l.opts.Checkpoints != nil {
		if l.seq-l.checkpointed >= uint64(l.opts.Every) {
			// A failed checkpoint stops the log, but this record is written.
			_ = l.checkpoint()
		} else if l.timer == nil && l.opts.Interval > 0 {
			l.timer = time.AfterFunc(l.opts.Interval, l.tick)
		}
	}
	return r.Seq, nil
}

// flush writes what is owed, oldest first. If the log can't be reached the
// rest stays owed, and is tried again soon. l.mu is held.
func (l *Log) flush() error {
	for len(l.owed) > 0 {
		o := l.owed[0]
		if err := o.sink.Write(o.line, o.durable); errors.Is(err, ErrUnavailable) {
			l.failed = time.Now()
			if l.retry == nil && !l.closed {
				l.retry = time.AfterFunc(retryEvery, l.again)
			}
			return fmt.Errorf("audit log: %w", err)
		} else if err != nil {
			l.err = fmt.Errorf("audit log: %w", err)
			return l.err
		}
		l.owed = l.owed[1:]
		if o.stored != nil {
			o.stored()
		}
	}
	l.owed = nil
	return nil
}

// again is the retry timer firing.
func (l *Log) again() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.retry = nil
	if !l.closed && l.err == nil {
		_ = l.flush()
	}
}

// tick is the interval timer firing.
func (l *Log) tick() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer = nil
	if !l.closed && l.err == nil {
		_ = l.checkpoint()
	}
}

// checkpoint records the newest record's hash, if it hasn't been yet.
// l.mu is held.
func (l *Log) checkpoint() error {
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.seq == 0 || l.seq <= l.checkpointed {
		return nil
	}
	line, err := encode(Checkpoint{V: Version, Time: FormatTime(l.now()), Seq: l.seq, Hash: l.prev})
	if err != nil {
		l.err = fmt.Errorf("audit checkpoints: %w", err)
		return l.err
	}
	waiting := len(l.owed) > 0
	l.checkpointed = l.seq
	l.owed = append(l.owed, owed{sink: l.opts.Checkpoints, line: line, durable: true, stored: func() {
		if l.opts.OnCheckpoint != nil {
			l.opts.OnCheckpoint(line)
		}
	}})
	if waiting {
		return nil
	}
	return l.flush()
}

// Err reports the failure that stopped the Log, or nil.
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close writes a final checkpoint, then flushes and closes the sinks.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	var err error
	if l.opts.Checkpoints != nil {
		if l.err == nil {
			err = l.checkpoint()
		}
		if l.timer != nil {
			l.timer.Stop()
		}
	}
	if l.retry != nil {
		l.retry.Stop()
	}
	if l.err == nil && len(l.owed) > 0 {
		if flushErr := l.flush(); flushErr != nil {
			err = fmt.Errorf("%d line(s) were not written: %w", len(l.owed), flushErr)
		}
	}
	if l.opts.Checkpoints != nil {
		err = errors.Join(err, l.opts.Checkpoints.Close())
	}
	return errors.Join(err, l.sink.Close())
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
