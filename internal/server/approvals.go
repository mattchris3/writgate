package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// ApprovalTool is the tool an agent asks what became of a held call. It is
// served when the policy asks a person about anything.
const ApprovalTool = "get_approval"

const (
	// DefaultApprovalExpiry is how long a call waits for a person.
	DefaultApprovalExpiry = 24 * time.Hour
	// MaxWaiting is the most calls that can wait at once: more than people
	// can read, and few enough that an agent can't fill the memory.
	MaxWaiting = 200

	keepDecided = 24 * time.Hour // how long the agent can still ask for the result
	maxDecided  = 1000           // and how many are kept
	maxReason   = 500
	// maxHeldBytes is the most the requests of all of them take together.
	maxHeldBytes = 32 << 20
)

// The states of a held call.
const (
	stateWaiting  = "waiting"
	stateApproved = "approved" // and being sent
	stateSent     = "sent"     // the API answered, or didn't
	stateRefused  = "refused"  // approved, but not sent after all
)

// askNote is added to the description of a tool that needs a person.
const askNote = "A person has to approve each call. The answer is an approval number, not a result: ask " + ApprovalTool + " for the result."

// Approvals keeps the calls that wait for a person (docs/SPEC.md section 9).
// The exact request is kept in memory only, and writgate sends it itself
// once it is approved, so nothing can change in between.
type Approvals struct {
	expiry time.Duration
	now    func() time.Time
	g      *gate

	mu      sync.Mutex
	calls   []*held // oldest first
	closed  bool
	sending sync.WaitGroup
}

// NewApprovals returns an empty Approvals. Zero means DefaultApprovalExpiry.
func NewApprovals(expiry time.Duration) *Approvals {
	if expiry <= 0 {
		expiry = DefaultApprovalExpiry
	}
	// Wall time: the monotonic clock can stand still while a laptop sleeps.
	return &Approvals{expiry: expiry, now: func() time.Time { return time.Now().Round(0) }}
}

// held is a call that waits for a person, or did.
type held struct {
	tool     *tools.Tool
	prepared *upstream.Prepared // what will be sent; nil for a call from the log
	red      *audit.Redactor
	act      did
	record   audit.Record // the held record; the intent repeats it
	release  func()       // gives the action up, for a write
	timer    *time.Timer
	size     int      // of the request
	before   []before // the same action, approved earlier

	// Guarded by Approvals.mu.
	state   string
	expires time.Time
	decided time.Time // when it left the waiting state
	by      string
	reason  string
	result  *mcp.CallToolResult // what the agent gets, once it is over
	again   bool                // the same call may be asked for again
}

func (h *held) id() string { return h.record.CallID }

// before is an earlier approval of the same action. An agent that gave up
// waiting can ask again, and the person should know.
type before struct {
	ID      string `json:"id"`
	Decided string `json:"decided"`
	By      string `json:"by,omitempty"`
}

// sameRequest reports whether two calls ask for the same thing. Only the
// Idempotency-Key may differ.
func (h *held) sameRequest(o *held) bool {
	p, q := h.prepared, o.prepared
	return p.Method == q.Method && p.URL == q.URL && bytes.Equal(p.Body, q.Body) &&
		maps.EqualFunc(withoutKey(p.Header), withoutKey(q.Header), slices.Equal)
}

func withoutKey(h http.Header) http.Header {
	h = h.Clone()
	maps.DeleteFunc(h, func(name string, _ []string) bool { return tools.IsKeyName(name) })
	return h
}

// bind connects a to the gate, and takes over what the log says about
// earlier approvals. The requests of those still open are gone, so they are
// cancelled.
func (a *Approvals) bind(g *gate, past []audit.Approval) error {
	a.g = g
	for _, p := range past {
		if p.Open() {
			p.Decision, p.By, p.Reason = audit.ResultCancelled, "", "writgate was restarted before it was sent"
			rec := &audit.Record{Type: audit.TypeDecided, CallID: p.Held.CallID, HeldSeq: p.Held.Seq, Tool: p.Held.Tool, Result: p.Decision, Error: p.Reason}
			if _, err := g.audit.Append(rec, true); err != nil {
				return err
			}
			p.Time = rec.Time
		}
		when, err := time.Parse(time.RFC3339, p.Time)
		if err != nil || a.now().Sub(when) >= keepDecided {
			continue
		}
		h := &held{record: p.Held, state: p.Decision, decided: when, by: p.By, reason: p.Reason, again: true}
		h.tool, h.act = g.fromLog(g.recover.Tools, p.Held)
		switch {
		case p.Refused != "":
			h.state = stateRefused
			h.result = refusal(fmt.Sprintf("Approval %s was given, but writgate did not send the call: %s.", h.id(), p.Refused))
		case p.Sent:
			h.state = stateSent
			h.result = pastResult(p)
		default:
			h.result = notSent(h)
		}
		a.calls = append(a.calls, h)
	}
	return nil
}

// pastResult says what the log knows of a call that was sent before a
// restart. The API's answer itself isn't kept.
func pastResult(p audit.Approval) *mcp.CallToolResult {
	start := fmt.Sprintf("Approval %s was given and the call was sent. writgate has restarted since and no longer has the answer. ", p.Held.CallID)
	switch {
	case p.Result == audit.ResultApplied:
		return say(start + "The API has a record of it. Look the result up before asking for anything again.")
	case p.Result == audit.ResultNotApplied || p.Result == audit.ResultNotSent:
		return refusal(start + "It did not reach the API, so nothing happened.")
	case p.Result == audit.ResultCompleted && p.Status >= 200 && p.Status <= 299:
		return say(start + fmt.Sprintf("The API accepted it (HTTP %d). Look the result up before asking for anything again.", p.Status))
	case p.Result == audit.ResultCompleted:
		return refusal(start + fmt.Sprintf("The API refused it (HTTP %d).", p.Status))
	}
	return refusal(start + "Its result is unknown: it may have happened. Check before asking again, and use the same Idempotency-Key.")
}

// hold keeps a call for a person and tells the agent its approval number.
// The same call again gets the first one's number, so nobody is asked
// twice.
func (a *Approvals) hold(ctx context.Context, h *held, invalid *mcp.CallToolResult) *mcp.CallToolResult {
	g, t := a.g, h.tool
	rec := h.record
	if invalid != nil {
		g.refused(&rec, reason{rule: rec.Rule + ": the arguments don't fit the tool"})
		return invalid
	}
	repeat := func(first *held) *mcp.CallToolResult {
		if first.record.Program != rec.Program {
			g.refused(&rec, reason{rule: "another program asked for the same action: record " + fmt.Sprint(first.record.Seq)})
			return refusal("Refused by writgate: another program has already asked for this action. Look up whether it happened before asking for it again. Request not sent.")
		}
		if !h.sameRequest(first) {
			g.refused(&rec, reason{rule: "the same action was asked for with other arguments: record " + fmt.Sprint(first.record.Seq)})
			return refusal(fmt.Sprintf("Refused by writgate: approval %s is for a %s on the same target with other arguments. "+
				"Ask %s for its result before asking for another one. Request not sent.", first.id(), t.Name(), ApprovalTool))
		}
		g.refused(&rec, reason{rule: "the same call was asked for before, and answered with how that one stands: record " + fmt.Sprint(first.record.Seq)})
		res := a.answer(first)
		if key := first.prepared.IdempotencyKey; key != h.prepared.IdempotencyKey {
			// h can have been made before, and writgate restarted since.
			other := *res
			other.Content = append(slices.Clone(res.Content), &mcp.TextContent{Text: fmt.Sprintf("This is about an earlier call for the same action, with another Idempotency-Key (%s). "+
				"It says nothing about calls made before with yours.", first.prepared.SafeKey)})
			return &other
		}
		return res
	}

	a.mu.Lock()
	first, clash := a.find(h)
	a.mu.Unlock()
	if first != nil {
		return repeat(first)
	}
	if clash != nil {
		g.refused(&rec, reason{rule: "the Idempotency-Key is in use for another action: record " + fmt.Sprint(clash.record.Seq)})
		if clash.record.Program != rec.Program {
			return refusal(fmt.Sprintf("Refused by writgate: another program uses this Idempotency-Key (%s) for a %s with other arguments. "+
				"Use a new Idempotency-Key for a different action. Request not sent.", h.prepared.SafeKey, t.Name()))
		}
		return refusal(fmt.Sprintf("Refused by writgate: this Idempotency-Key (%s) belongs to a %s with other arguments that waits for a person, approval %s. "+
			"Use a new Idempotency-Key for a different action. Request not sent.", h.prepared.SafeKey, t.Name(), clash.id()))
	}
	h.release = func() {}
	if !t.ReadOnly() && !t.Idempotent() {
		// Refused now, not after a person took the time. The action stays
		// claimed while it waits.
		release, why, text := g.claim(ctx, t, h.act, h.prepared)
		if text != "" {
			// The same call at the same moment can have been held first.
			a.mu.Lock()
			first, _ = a.find(h)
			a.mu.Unlock()
			if first != nil {
				return repeat(first)
			}
			g.refused(&rec, why)
			return refusal(text)
		}
		h.release = release
	}

	a.mu.Lock()
	if first, _ = a.find(h); first != nil {
		a.mu.Unlock()
		h.release()
		return repeat(first)
	}
	defer a.mu.Unlock()
	h.size = len(h.prepared.URL) + len(h.prepared.Body)
	waiting, size := 0, h.size
	for _, o := range a.calls {
		switch o.state {
		case stateWaiting:
			waiting++
			size += o.size
		case stateApproved, stateSent:
			if o.tool == t && o.act.same(h.act) {
				h.before = append(h.before, before{ID: o.id(), Decided: audit.FormatTime(o.decided), By: o.by})
			}
		}
	}
	if a.closed || waiting >= MaxWaiting || size > maxHeldBytes {
		h.release()
		g.refused(&rec, reason{rule: "too many calls are waiting for a person"})
		return refusal("Refused by writgate: too many calls are waiting for a person already. Try again once some are decided. Request not sent.")
	}
	h.state, h.expires = stateWaiting, a.now().Add(a.expiry)
	h.record.Type, h.record.Expires = audit.TypeHeld, audit.FormatTime(h.expires)
	if _, err := g.audit.Append(&h.record, true); err != nil {
		h.release()
		if audit.Kept(err) {
			a.withdraw(h.record.Seq, &h.record)
		}
		return g.notLogged(t.Name(), err)
	}
	a.calls = append(a.calls, h)
	a.prune()
	h.timer = time.AfterFunc(a.expiry, func() { a.expire(h) })
	g.logger.Info("call held for a person", "tool", t.Name(), "approval", h.id())
	return a.answerLocked(h)
}

// find returns the held call that h repeats, if any: the one with its key,
// or else one still open for the same action. Otherwise clash is a waiting
// call that has h's key for another action. a.mu is held.
func (a *Approvals) find(h *held) (first, clash *held) {
	key := h.prepared.IdempotencyKey
	for _, o := range slices.Backward(a.calls) {
		if o.tool != h.tool || o.prepared == nil {
			continue
		}
		same, sameKey := o.act.same(h.act), key != "" && key == o.prepared.IdempotencyKey
		open := o.state == stateWaiting || o.state == stateApproved
		switch {
		case same && sameKey && (open || !o.again):
			return o, nil
		case same && open:
			first = o
		case sameKey && open:
			clash = o
		}
	}
	if first != nil {
		return first, nil
	}
	return nil, clash
}

// prune forgets what was decided long ago, and the oldest of what takes too
// much room. a.mu is held.
func (a *Approvals) prune() {
	over, size := -maxDecided, 0
	for _, h := range a.calls {
		size += h.size
		if !h.decided.IsZero() {
			over++
		}
	}
	a.calls = slices.DeleteFunc(a.calls, func(h *held) bool {
		if h.decided.IsZero() || h.state == stateApproved {
			return false
		}
		if over > 0 || size > maxHeldBytes {
			over--
			size -= h.size
			return true
		}
		return a.now().Sub(h.decided) >= keepDecided
	})
}

// Errors of Approve and Reject.
var (
	ErrNoApproval = errors.New("there is no approval with this number")
	ErrDecided    = errors.New("this was already decided")
	ErrStopped    = errors.New("the audit log has failed, so nothing can be decided until writgate is restarted")
	ErrAway       = errors.New("the audit log can't be reached, so nothing was sent; the agent has to ask again")
)

// take moves a waiting call to another state, so that only one decision
// counts. a.mu is held.
func (a *Approvals) take(id, state, by, why string) (*held, error) {
	i := slices.IndexFunc(a.calls, func(h *held) bool { return h.id() == id })
	if i < 0 {
		return nil, ErrNoApproval
	}
	h := a.calls[i]
	if h.state != stateWaiting || a.closed && state != audit.ResultCancelled {
		return h, ErrDecided
	}
	h.timer.Stop()
	h.state, h.by, h.reason, h.decided = state, by, why, a.now()
	return h, nil
}

// withdraw writes down that a held or approved call won't be sent, because
// the log couldn't be reached in time.
func (a *Approvals) withdraw(heldSeq uint64, rec *audit.Record) {
	_, _ = a.g.audit.Append(&audit.Record{Type: audit.TypeDecided, CallID: rec.CallID, HeldSeq: heldSeq, Tool: rec.Tool,
		Policy: a.g.policy.Digest, Result: audit.ResultCancelled, Error: "the audit log could not be reached in time"}, false)
}

// record writes a decision down. Only an approval has to be stored before it
// counts. The others stop a call, so they count at once, and are written when
// the log can be reached.
func (a *Approvals) record(h *held, result, by, why string) error {
	if why != "" && by != "" {
		why = h.red.Typed("error", why)
	}
	rec := &audit.Record{Type: audit.TypeDecided, CallID: h.id(), HeldSeq: h.record.Seq, Tool: h.record.Tool,
		Policy: a.g.policy.Digest, Result: result, By: by, Error: why, Redacted: h.red.TakePaths()}
	_, err := a.g.audit.Append(rec, true)
	if errors.Is(err, audit.ErrUnavailable) {
		switch {
		case result == audit.ResultApproved:
			a.withdraw(h.record.Seq, &h.record)
		case audit.Kept(err):
			err = nil
		default:
			_, err = a.g.audit.Append(rec, false)
		}
	}
	if err != nil {
		a.g.logger.Error("audit log failed; refusing calls", "tool", h.record.Tool, "err", err)
		if errors.Is(err, audit.ErrUnavailable) {
			return ErrAway
		}
		return ErrStopped
	}
	return nil
}

// finish sets what the agent gets, and gives the action up.
func (a *Approvals) finish(h *held, state string, result *mcp.CallToolResult, again bool) {
	h.release()
	a.mu.Lock()
	defer a.mu.Unlock()
	h.state, h.result, h.again = state, result, again
	h.red = nil
}

// Approve sends a waiting call, and returns once the API has answered. by
// is whose key it was. Of several decisions the first one counts; the others
// get ErrDecided.
func (a *Approvals) Approve(ctx context.Context, id, by string) error {
	a.mu.Lock()
	if h := a.due(id); h != nil {
		a.mu.Unlock()
		a.expire(h)
		return ErrDecided
	}
	h, err := a.take(id, stateApproved, by, "")
	if err != nil {
		a.mu.Unlock()
		return err
	}
	a.sending.Add(1)
	a.mu.Unlock()
	defer a.sending.Done()

	g, t := a.g, h.tool
	if err := a.record(h, audit.ResultApproved, by, ""); err != nil {
		text := StoppedMessage
		if errors.Is(err, ErrAway) {
			text = AwayMessage
		}
		a.finish(h, stateRefused, refusal(text), true)
		return err
	}
	// The person who approved can close the page: the call goes on.
	ctx = context.WithoutCancel(ctx)
	intent := h.record
	intent.HeldSeq, intent.Expires = h.record.Seq, ""
	// Much can have happened to an earlier call since this one was held.
	if !t.ReadOnly() && !t.Idempotent() {
		if why, text := g.earlier(ctx, t, h.act, h.prepared.IdempotencyKey); text != "" {
			g.refused(&intent, why)
			a.finish(h, stateRefused, refusal(text), true)
			return nil
		}
	}
	intent.Type = audit.TypeIntent
	result, logged := g.send(ctx, t, h.prepared, nil, h.red, h.act, &intent)
	if !logged {
		a.finish(h, stateRefused, result, true)
		if g.audit.Err() == nil {
			return ErrAway
		}
		return ErrStopped
	}
	a.finish(h, stateSent, result, result.IsError)
	return nil
}

// Reject drops a waiting call. The agent is told the reason, if there is
// one, but not a key that is in it. The log gets it without the call's
// marked values too: the person has just seen those.
func (a *Approvals) Reject(id, by, why string) error {
	why = audit.NewRedactor(nil, a.g.secrets...).Text("", why)
	a.mu.Lock()
	h, err := a.take(id, audit.ResultRejected, by, why)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	err = a.record(h, audit.ResultRejected, by, why)
	a.finish(h, audit.ResultRejected, notSent(h), false)
	return err
}

// due returns a waiting call whose time is up. A timer does the same, but
// can be late. a.mu is held.
func (a *Approvals) due(id string) *held {
	for _, h := range a.calls {
		if h.id() == id && h.state == stateWaiting && !a.now().Before(h.expires) {
			return h
		}
	}
	return nil
}

func (a *Approvals) expire(h *held) {
	a.drop(h, audit.ResultExpired, fmt.Sprintf("nobody decided within %s", a.expiry))
}

// drop ends the wait of a call that nobody decided on.
func (a *Approvals) drop(h *held, result, why string) {
	a.mu.Lock()
	_, err := a.take(h.id(), result, "", why)
	a.mu.Unlock()
	if err != nil {
		return
	}
	_ = a.record(h, result, "", why)
	a.finish(h, result, notSent(h), true)
}

// Close cancels the calls still waiting, and lets those being sent finish.
// Call it before closing the audit log.
func (a *Approvals) Close() {
	a.mu.Lock()
	a.closed = true
	calls := slices.Clone(a.calls)
	a.mu.Unlock()
	for _, h := range calls {
		a.drop(h, audit.ResultCancelled, "writgate stopped before it was decided")
	}
	a.sending.Wait()
}

// notSent is what the agent gets for a call that a person rejected, or that
// was dropped.
func notSent(h *held) *mcp.CallToolResult {
	switch h.state {
	case audit.ResultRejected:
		why := "No reason was given."
		if h.reason != "" {
			why = fmt.Sprintf("The reason: %q.", h.reason)
		}
		return refusal(fmt.Sprintf("A person rejected this %s (approval %s). %s Nothing was sent. Don't ask for the same again unless something has changed.", h.record.Tool, h.id(), why))
	default:
		return refusal(fmt.Sprintf("Approval %s for %s is no longer waiting: %s. Nothing was sent. If it is still needed, call %s again.", h.id(), h.record.Tool, h.reason, h.record.Tool))
	}
}

// answer tells the agent how a held call stands.
func (a *Approvals) answer(h *held) *mcp.CallToolResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.answerLocked(h)
}

func (a *Approvals) answerLocked(h *held) *mcp.CallToolResult {
	status := map[string]any{"status": h.state, "approval_id": h.id(), "tool": h.record.Tool}
	var res *mcp.CallToolResult
	switch {
	case h.state == stateWaiting:
		status["expires"] = audit.FormatTime(h.expires)
		res = say(fmt.Sprintf("Waiting for a person to approve this %s. Nothing has been sent, and it has not happened yet. Approval number: %s. "+
			"Ask %s with that number for the result, not more than once a minute. It is dropped if nobody decides before %s.",
			h.record.Tool, h.id(), ApprovalTool, audit.FormatTime(h.expires)))
	case h.result == nil:
		if h.state != stateApproved {
			return notSent(h) // its record is being written
		}
		res = say(fmt.Sprintf("Approval %s was given. The call is being sent now; ask %s again in a few seconds for the result.", h.id(), ApprovalTool))
	default:
		return h.result
	}
	res.StructuredContent = status
	return res
}

func say(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func approvalToolDef() *mcp.Tool {
	closed := false
	return &mcp.Tool{
		Name:        ApprovalTool,
		Description: "Ask what became of a call that waits for a person. Returns the call's own result once it was approved and sent, or why it was not sent.",
		InputSchema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"approval_id": map[string]any{"type": "string", "description": "The approval number the call was answered with."}},
			"required":             []string{"approval_id"},
			"additionalProperties": false,
		},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &closed},
	}
}

// status answers get_approval. It reads writgate's memory and sends nothing,
// so it isn't written to the audit log.
func (a *Approvals) status(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args struct {
		ID string `json:"approval_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil || args.ID == "" {
		return refusal("Invalid arguments: " + ApprovalTool + " takes one, approval_id, the number a call was answered with."), nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, h := range a.calls {
		// Another program's number is answered like one that doesn't exist.
		if h.id() == args.ID && h.record.Program == programName(req) {
			return a.answerLocked(h), nil
		}
	}
	return refusal("writgate knows no approval with this number. It forgets one a day after it was decided, or earlier when there are many. Check whether the action happened before asking for it again."), nil
}
