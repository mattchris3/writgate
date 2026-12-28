package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Sink is where audit lines go.
type Sink interface {
	// Last returns the last line already in the sink, without its newline,
	// or nil when the sink is empty or can't be read back.
	Last() []byte
	// Write appends one line. With durable set it returns only once the
	// line would survive a crash or power loss. ErrUnavailable means that
	// it may or may not have been appended. The Log then gives the same line
	// again until it gets another answer, and the sink must not append it
	// twice.
	Write(line []byte, durable bool) error
	Close() error
}

// FileSink appends to a file.
type FileSink struct {
	f    *os.File
	last []byte
}

// OpenFile opens or creates an audit log file and locks it, so two writgate
// processes can't interleave records in one log. A final line with no
// newline is a write that was cut off by a crash; it is removed, so the
// file always ends on a whole record.
func OpenFile(path string) (*FileSink, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if err := lock(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s is in use by another writgate: one log has one writer", path)
	}
	s := &FileSink{f: f}
	if err := s.readTail(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("read audit log %s: %w", path, err)
	}
	return s, nil
}

// readTail finds the last whole line, reading backwards in blocks.
func (s *FileSink) readTail() error {
	info, err := s.f.Stat()
	if err != nil {
		return err
	}
	const block = 64 << 10
	var tail []byte
	end := info.Size() // everything from end on is in tail
	whole := int64(-1) // offset just past the last newline
	for end > 0 {
		n := min(int64(block), end)
		buf := make([]byte, n)
		if _, err := s.f.ReadAt(buf, end-n); err != nil && err != io.EOF {
			return err
		}
		tail = append(buf, tail...)
		end -= n
		if whole < 0 {
			if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
				whole = end + int64(i) + 1
			}
		}
		if whole >= 0 {
			// The last whole line starts after the newline before it.
			line := tail[:whole-end-1]
			if i := bytes.LastIndexByte(line, '\n'); i >= 0 || end == 0 {
				s.last = bytes.Clone(line[i+1:])
				break
			}
		}
	}
	if whole < 0 {
		whole = 0
	}
	// Opening some other file by mistake must fail, and must not change it.
	if s.last != nil && !isRecord(s.last) {
		return errNotAuditLog
	}
	if whole < info.Size() {
		if s.last == nil && !bytes.HasPrefix(tail, []byte(`{"v":`)) {
			return errNotAuditLog
		}
		if err := s.f.Truncate(whole); err != nil {
			return fmt.Errorf("remove the cut-off last line: %w", err)
		}
		return s.f.Sync()
	}
	return nil
}

var errNotAuditLog = errors.New("the last line is not a writgate audit record")

// isRecord reports whether a line is an audit record, and returns its seq.
func isRecord(line []byte) bool {
	_, ok := recordSeq(line)
	return ok
}

func recordSeq(line []byte) (uint64, bool) {
	var r struct {
		V   int    `json:"v"`
		Seq uint64 `json:"seq"`
	}
	if json.Unmarshal(line, &r) != nil || r.V == 0 || r.Seq == 0 {
		return 0, false
	}
	return r.Seq, true
}

// A Source is a log that can be read from the start.
type Source interface {
	Open() (io.ReadCloser, error)
}

// File is the path of a log.
type File string

// Open implements Source.
func (f File) Open() (io.ReadCloser, error) { return os.Open(string(f)) }

// Last implements Sink.
func (s *FileSink) Last() []byte { return s.last }

// Write implements Sink. The line and its newline go in one write call.
func (s *FileSink) Write(line []byte, durable bool) error {
	buf := make([]byte, 0, len(line)+1)
	buf = append(append(buf, line...), '\n')
	if _, err := s.f.Write(buf); err != nil {
		return err
	}
	if durable {
		return s.f.Sync()
	}
	return nil
}

// Close flushes the file to disk and closes it.
func (s *FileSink) Close() error {
	syncErr := s.f.Sync()
	if err := s.f.Close(); err != nil {
		return err
	}
	return syncErr
}

// WriterSink writes lines to a stream such as stdout, for platforms that
// collect a process's output (e.g. Cloud Logging). It can't read back what
// it wrote, so each run starts a new chain.
type WriterSink struct{ W io.Writer }

// Last implements Sink.
func (WriterSink) Last() []byte { return nil }

// Write implements Sink.
func (s WriterSink) Write(line []byte, _ bool) error {
	_, err := s.W.Write(append(bytes.Clone(line), '\n'))
	return err
}

// Close implements Sink.
func (WriterSink) Close() error { return nil }
