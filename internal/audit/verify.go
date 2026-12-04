package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Report is the result of verifying a log.
type Report struct {
	Records     int
	Checkpoints int
	// Checkpointed is the seq of the newest checkpoint that matches the
	// log. Records after it are protected by the chain only: removing them
	// from the end leaves no trace.
	Checkpointed uint64
	// Problems are the places where the log is not what was written. An
	// empty list means it is intact.
	Problems []Problem
	// Unknown are the calls whose result isn't recorded: an intent with no
	// outcome, or an outcome saying no response came back, that no
	// recovered record has settled since.
	Unknown []Record
	// CutOff says the last line has no newline: a write was interrupted. It
	// is removed the next time writgate opens the log.
	CutOff bool
}

// OK reports whether the log is intact.
func (rep *Report) OK() bool { return len(rep.Problems) == 0 }

// Problem is one sign of tampering or damage, and the records it covers.
type Problem struct {
	From, To uint64 // record numbers, inclusive
	What     string
	// Checkpoint says the problem was found by a checkpoint, not the chain.
	Checkpoint bool
}

func (p Problem) String() string {
	if p.From == p.To {
		return fmt.Sprintf("record %d: %s", p.From, p.What)
	}
	return fmt.Sprintf("records %d-%d: %s", p.From, p.To, p.What)
}

// Verify reads a log and, when checkpoints is not nil, its checkpoints. It
// checks that every record is numbered in order and carries the hash of
// the line before it, that every checkpoint still matches the record it
// names, and that every outcome answers a real intent.
//
// The error is for input that can't be read; tampering is reported in the
// Report.
func Verify(log, checkpoints io.Reader) (*Report, error) {
	rep := &Report{}
	hashes := map[uint64]string{}  // by record number
	open := map[uint64]Record{}    // intents with no outcome yet
	unknown := map[uint64]Record{} // intents whose result isn't settled
	var order []uint64

	in := bufio.NewReader(log)
	prev, last := "", uint64(0) // the previous line's hash and record number
	for {
		line, err := in.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("read audit log: %w", err)
		}
		if err == io.EOF {
			rep.CutOff = len(line) > 0
			break
		}
		line = bytes.TrimSuffix(line, []byte("\n"))
		rep.Records++
		n := last + 1 // the number this record should have

		var r Record
		switch jsonErr := json.Unmarshal(line, &r); {
		case jsonErr != nil || r.Seq == 0:
			rep.problem(n, n, "is not a readable record")
			r = Record{}
		case r.Seq > n:
			rep.problem(n, r.Seq-1, fmt.Sprintf("missing: record %d is followed by record %d", last, r.Seq))
			n = r.Seq
		case r.Seq < n:
			rep.problem(r.Seq, last, fmt.Sprintf("record %d is followed by record %d: records were added or reordered", last, r.Seq))
			n = r.Seq
		case r.Prev != prev:
			from := max(n, 2) - 1
			rep.problem(from, n, fmt.Sprintf("record %d does not carry the hash of the line before it: record %d was changed, or records were swapped here", n, from))
		}
		prev, last = hashLine(line), n
		hashes[n] = prev

		switch r.Type {
		case TypeIntent:
			open[n], unknown[n] = r, r
			order = append(order, n)
		case TypeOutcome:
			intent, ok := open[r.IntentSeq]
			if !ok || intent.CallID != r.CallID {
				rep.problem(n, n, fmt.Sprintf("is an outcome for intent %d, which isn't an open intent of the same call", r.IntentSeq))
				break
			}
			delete(open, r.IntentSeq)
			if r.Result != ResultUnknown {
				delete(unknown, r.IntentSeq)
			}
		case TypeRecovered:
			intent, ok := unknown[r.IntentSeq]
			if !ok || intent.CallID != r.CallID {
				rep.problem(n, n, fmt.Sprintf("recovers intent %d, which isn't a call with an unknown result", r.IntentSeq))
				break
			}
			if r.Result != ResultUnknown {
				delete(unknown, r.IntentSeq)
			}
		}
	}
	for _, n := range order {
		if intent, ok := unknown[n]; ok {
			rep.Unknown = append(rep.Unknown, intent)
		}
	}

	if checkpoints != nil {
		if err := rep.checkpoints(checkpoints, hashes, last); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// checkpoints compares each checkpoint with the log as it is now.
func (rep *Report) checkpoints(r io.Reader, hashes map[uint64]string, last uint64) error {
	sc := bufio.NewScanner(r)
	var prev uint64
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		rep.Checkpoints++
		var c Checkpoint
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil || c.Seq == 0 || c.Hash == "" {
			return fmt.Errorf("checkpoint %d is not a readable checkpoint", rep.Checkpoints)
		}
		switch {
		case c.Seq > last:
			rep.checkpointProblem(last+1, c.Seq, fmt.Sprintf("a checkpoint from %s covers record %d but the log ends at record %d: records were removed from the end", c.Time, c.Seq, last))
		case hashes[c.Seq] != c.Hash:
			rep.checkpointProblem(rep.Checkpointed+1, c.Seq, fmt.Sprintf("record %d is not the one checkpointed at %s: the log was rewritten somewhere in this range", c.Seq, c.Time))
		default:
			rep.Checkpointed = max(rep.Checkpointed, c.Seq)
		}
		if c.Seq < prev {
			return fmt.Errorf("checkpoint %d is out of order", rep.Checkpoints)
		}
		prev = c.Seq
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read checkpoints: %w", err)
	}
	return nil
}

func (rep *Report) problem(from, to uint64, what string) {
	rep.Problems = append(rep.Problems, Problem{From: from, To: to, What: what})
}

func (rep *Report) checkpointProblem(from, to uint64, what string) {
	rep.Problems = append(rep.Problems, Problem{From: from, To: to, What: what, Checkpoint: true})
}
