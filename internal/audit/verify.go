package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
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
	// Found are the calls whose result was unknown until recovery found
	// them applied.
	Found []Found
	// Spent are the intents that used up an Idempotency-Key: the API
	// accepted the call. Those that recovery found applied are in Found.
	// Each has only its request, tool and action, and a key comes
	// once for each tool.
	Spent []Record
	// Approvals are the calls that were held for a person, oldest first.
	Approvals []Approval
	// CutOff says the last line has no newline: a write was interrupted. It
	// is removed the next time writgate opens the log.
	CutOff bool
}

// Found is a call that recovery found applied.
type Found struct {
	Intent Record
	Detail string // what the API has for it
	Told   string // when an agent was first told, or ""
}

// Approval is a call that was held for a person, and what became of it.
type Approval struct {
	Held     Record
	Decision string // a decided record's result, or "" while it waits
	By       string // whose key decided
	Reason   string // why, if a reason was given
	Time     string // of the newest record about it
	// Refused is the rule that stopped an approved call from being sent
	// after all, or "".
	Refused string
	Sent    bool   // the approved call has an intent
	Result  string // what is known of the sent call: "" is nothing yet
	Status  int    // the API's HTTP status, if it answered
}

// Open reports whether the call could still be sent.
func (a Approval) Open() bool {
	return a.Decision == "" || a.Decision == ResultApproved && !a.Sent && a.Refused == ""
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
// names, that every outcome answers a real intent, and that every
// call that needed a person was sent once, as it was approved.
//
// The error is for input that can't be read; tampering is reported in the
// Report.
func Verify(log, checkpoints io.Reader) (*Report, error) {
	rep := &Report{}
	hashes := map[uint64]string{}  // by record number
	open := map[uint64]Record{}    // intents with no outcome yet
	unknown := map[uint64]Record{} // intents whose result isn't settled
	found := map[uint64]*Found{}   // calls recovery found applied
	spent := map[string]bool{}     // by toolKey
	told := map[string]string{}    // when an agent was told a call with this key was applied
	var order []uint64
	held := map[uint64]*Approval{}   // by the seq of the held record
	sentAs := map[uint64]*Approval{} // by the seq of the intent
	var waited []uint64

	spend := func(r Record) {
		id := toolKey(r)
		if id == "" || spent[id] {
			return
		}
		spent[id] = true
		rep.Spent = append(rep.Spent, Record{Seq: r.Seq, Tool: r.Tool, Request: r.Request, Action: r.Action})
	}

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
			if r.HeldSeq == 0 && !strings.HasPrefix(r.Rule, askRule) {
				break
			}
			a := held[r.HeldSeq]
			if what := mismatch(a, r); what != "" {
				rep.problem(n, n, what)
				break
			}
			a.Sent, a.Time = true, r.Time
			sentAs[n] = a
		case TypeHeld:
			held[n] = &Approval{Held: r, Time: r.Time}
			waited = append(waited, n)
		case TypeDecided:
			a := held[r.HeldSeq]
			switch {
			case a == nil || a.Held.CallID != r.CallID:
				rep.problem(n, n, fmt.Sprintf("decides on record %d, which isn't a held call with the same number", r.HeldSeq))
			case !a.Open() || a.Decision != "" && r.Result != ResultCancelled:
				rep.problem(n, n, fmt.Sprintf("decides on record %d, which was already decided", r.HeldSeq))
			case r.By == "" && (r.Result == ResultApproved || r.Result == ResultRejected):
				rep.problem(n, n, fmt.Sprintf("says record %d was %s, but not by whom", r.HeldSeq, r.Result))
			default:
				a.Decision, a.By, a.Reason, a.Time = r.Result, r.By, r.Error, r.Time
			}
		case TypeOutcome:
			intent, ok := open[r.IntentSeq]
			if !ok || intent.CallID != r.CallID {
				rep.problem(n, n, fmt.Sprintf("is an outcome for intent %d, which isn't an open intent of the same call", r.IntentSeq))
				break
			}
			delete(open, r.IntentSeq)
			if a := sentAs[r.IntentSeq]; a != nil {
				a.Result, a.Time = r.Result, r.Time
				if r.Response != nil {
					a.Status = r.Response.Status
				}
			}
			if r.Result != ResultUnknown {
				delete(unknown, r.IntentSeq)
			}
			if r.Result == ResultCompleted && r.Response != nil && r.Response.Status >= 200 && r.Response.Status <= 299 {
				spend(intent)
			}
		case TypeDenied:
			if r.HeldSeq != 0 {
				if a := held[r.HeldSeq]; a == nil || a.Held.CallID != r.CallID || a.Decision != ResultApproved || !a.Open() {
					rep.problem(n, n, fmt.Sprintf("refuses the approved call of record %d, which isn't one that was still to be sent", r.HeldSeq))
				} else {
					a.Refused, a.Time = r.Rule, r.Time
				}
			}
			// Several tries with one key are one call to the agent.
			if f, ok := found[r.IntentSeq]; ok {
				if f.Told == "" {
					f.Told = r.Time
				}
				if id := toolKey(f.Intent); id != "" && told[id] == "" {
					told[id] = r.Time
				}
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
			if a := sentAs[r.IntentSeq]; a != nil {
				a.Result = r.Result
			}
			// Without a lookup it was settled by a retry the agent made.
			if r.Result == ResultApplied && (r.Request != nil || r.Rule == RulePerson) && intent.Request != nil {
				found[r.IntentSeq] = &Found{Intent: intent, Detail: r.Error}
			}
		}
	}
	for _, n := range order {
		if intent, ok := unknown[n]; ok {
			rep.Unknown = append(rep.Unknown, intent)
		}
		if f, ok := found[n]; ok {
			if f.Told == "" {
				f.Told = told[toolKey(f.Intent)]
			}
			rep.Found = append(rep.Found, *f)
		}
	}

	for _, n := range waited {
		rep.Approvals = append(rep.Approvals, *held[n])
	}

	if checkpoints != nil {
		if err := rep.checkpoints(checkpoints, hashes, last); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// askRule starts the rule of a call that needs a person.
const askRule = "ask "

// mismatch says why an intent is not what a person approved, or "".
func mismatch(a *Approval, intent Record) string {
	switch {
	case intent.HeldSeq == 0:
		return "was sent without the approval its rule asks for"
	case a == nil || a.Held.CallID != intent.CallID:
		return fmt.Sprintf("was sent for the approval of record %d, which isn't a held call with the same number", intent.HeldSeq)
	case a.Sent:
		return fmt.Sprintf("was sent again for the approval of record %d, which counts once", intent.HeldSeq)
	case a.Decision != ResultApproved || a.Refused != "":
		return fmt.Sprintf("was sent, but record %d has no approval", intent.HeldSeq)
	}
	h := a.Held
	if h.Program != intent.Program || h.Tool != intent.Tool || h.Action != intent.Action || !bytes.Equal(h.Arguments, intent.Arguments) ||
		h.Request == nil || intent.Request == nil || *h.Request != *intent.Request {
		return fmt.Sprintf("is not the request that was approved in record %d", intent.HeldSeq)
	}
	return ""
}

// toolKey names a call by its tool and Idempotency-Key, or is "" when it
// has no key that can be read.
func toolKey(r Record) string {
	if r.Request == nil || r.Request.IdempotencyKey == "" || Hidden(r.Request.IdempotencyKey) {
		return ""
	}
	return r.Tool + "\x00" + r.Request.IdempotencyKey
}

// checkpointLabel is in front of each checkpoint that writgate prints.
const checkpointLabel = "writgate: checkpoint "

// checkpoints compares each checkpoint with the log as it is now.
func (rep *Report) checkpoints(r io.Reader, hashes map[uint64]string, last uint64) error {
	sc := bufio.NewScanner(r)
	var prev uint64
	copied, others := false, 0
	for sc.Scan() {
		// In a saved copy of writgate's output, checkpoints are among other
		// lines and behind a label.
		line := sc.Bytes()
		if _, after, labelled := bytes.Cut(line, []byte(checkpointLabel)); labelled {
			line, copied = after, true
		} else if copied || !bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) {
			others++
			continue
		}
		rep.Checkpoints++
		var c Checkpoint
		if err := json.Unmarshal(line, &c); err != nil || c.Seq == 0 || c.Hash == "" {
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
	if others > 0 && !copied {
		return errors.New("the checkpoints hold a line that is not a checkpoint")
	}
	return nil
}

func (rep *Report) problem(from, to uint64, what string) {
	rep.Problems = append(rep.Problems, Problem{From: from, To: to, What: what})
}

func (rep *Report) checkpointProblem(from, to uint64, what string) {
	rep.Problems = append(rep.Problems, Problem{From: from, To: to, What: what, Checkpoint: true})
}
