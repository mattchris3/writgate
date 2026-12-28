// Package server serves a set of tools as an MCP server. It enforces the
// permission decision for every tool: denied tools are left out of
// tools/list, and a call that names one anyway gets a denial result
// without any upstream request (docs/SPEC.md section 4). A tool the policy
// asks a person about is held until one approves it (section 9). Every call
// is written to the audit log (section 6).
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/audit"
	"github.com/mattchris3/writgate/internal/policy"
	"github.com/mattchris3/writgate/internal/recovery"
	"github.com/mattchris3/writgate/internal/tools"
	"github.com/mattchris3/writgate/internal/upstream"
)

// Config is what New needs.
type Config struct {
	Name    string // server name reported to clients
	Version string
	Tools   []*tools.Tool
	Client  *upstream.Client
	Policy  *policy.Policy
	Audit   *audit.Log // nil serves without an audit log, for tests
	// Secrets are values to keep out of the audit log wherever they appear,
	// such as the upstream API key.
	Secrets []string
	// Unresolved are the intent records of calls whose result is still
	// unknown after recovery. Each blocks a new attempt at the same action
	// under a different Idempotency-Key.
	Unresolved []audit.Record
	// Found are calls that recovery found applied. If no agent has been
	// told, the next attempt at the same action is refused to say so. The
	// same key is refused for good: the API may have forgotten it.
	Found []audit.Found
	// Spent are the intent records of calls the API took. Their keys are
	// refused for any other action.
	Spent []audit.Record
	// NoticeFor is how long after saying that a call did happen the same
	// action stays refused, so that a retry already on its way doesn't slip
	// through. Zero means DefaultNoticeFor; negative means not at all.
	NoticeFor time.Duration
	// Stop, when done, cancels the calls being made: nobody is there any
	// more to get their results. Nil never does.
	Stop context.Context
	// SettleAfter is passed on to recovery, which looks an unresolved call
	// up when the agent tries the same action again.
	SettleAfter time.Duration
	// CallsPerMinute limits tools/call requests, of all clients together.
	// Zero means no limit.
	CallsPerMinute int
	// Approvals keeps the calls that wait for a person. It is needed when
	// the policy asks for one.
	Approvals *Approvals
	// PastApprovals are the held calls in the log. Those still open are
	// cancelled: what they would have sent is gone.
	PastApprovals []audit.Approval
	Logger        *slog.Logger // nil discards logs
}

// gate is what every call goes through.
type gate struct {
	client  *upstream.Client
	policy  *policy.Policy
	audit   *audit.Log
	secrets []string
	logger  *slog.Logger

	recover *recovery.Recoverer
	perMin  int // 0 means no limit
	stop    context.Context

	noticeFor time.Duration

	approvals *Approvals // nil when nothing waits for a person
	ownTool   string     // the tool writgate adds itself, or ""

	settling sync.Mutex // held while a recovered record is written, so a call gets only one

	mu         sync.Mutex
	recent     []time.Time          // the calls let through in the last minute
	limited    bool                 // the last call was over the limit
	inFlight   map[string]*inFlight // writes being sent, by action
	unresolved []unresolved         // writes with an unknown result, or one no agent knows
	keys       map[string]*keyUse   // what each Idempotency-Key was used for, by keyID
}

// keyUse is the action an Idempotency-Key stands for. A key sent for
// another one gets the first one's result, or hides whether the second one
// arrived.
type keyUse struct {
	did   did
	seq   uint64 // the intent, once it is known
	calls int    // being made now
	spent bool   // the API took a call with it
}

func keyID(t *tools.Tool, key string) string { return t.Name() + "\x00" + key }

// DefaultNoticeFor is long enough for retries sent at the same moment.
const DefaultNoticeFor = time.Minute

// inFlight is a write that has been sent and not answered yet. The same
// key can be on its way more than once: the API applies it once.
type inFlight struct {
	key   string
	shown string // the key, redacted
	calls int
}

// unresolved is a call whose result was unknown to the agent.
type unresolved struct {
	intent audit.Record
	tool   *tools.Tool // as it is now: it can have been renamed since
	key    string      // its Idempotency-Key
	did    did
	found  string    // set once recovery found it applied: what the API has
	told   time.Time // when an agent was told that
}

// did says what a call does, in each way that can be compared.
type did struct {
	exact  string       // by its real arguments; not known for a call from the log
	signed string       // the same under a keyed hash; empty when the API key or the tool has changed since
	logged tools.Action // by its arguments as they are in the log
}

// same reports whether two calls of one tool do the same, going by the most
// exact form that both have. From the log alone, what neither shows counts
// as the same: refusing a new call costs less than paying twice.
func (d did) same(o did) bool {
	switch {
	case d.exact != "" && o.exact != "":
		return d.exact == o.exact
	case d.signed != "" && o.signed != "":
		return d.signed == o.signed
	}
	return d.logged.MayBe(o.logged, audit.Hidden)
}

// fromLog returns what a call in the log did, and the tool it was made
// with. The tool is nil when the spec no longer has it.
func (g *gate) fromLog(ts []*tools.Tool, intent audit.Record) (*tools.Tool, did) {
	if intent.Request == nil {
		return nil, did{}
	}
	t := tools.Find(ts, intent.Tool, intent.Request.Method, intent.Request.URL)
	if t == nil {
		return nil, did{}
	}
	d := did{logged: t.Action(intent.Arguments)}
	if g.client.Signed(t, intent.Action) {
		d.signed = intent.Action
	}
	return t, d
}

// sameKey reports whether a call has this one's key. A key redacted in the
// log can't be compared, so it never matches.
func (u unresolved) sameKey(key string) bool {
	return key != "" && key == u.key && !audit.Hidden(u.key)
}

// shown is the key as it may be written down.
func (u unresolved) shown() string { return u.intent.Request.IdempotencyKey }

// KeyLifetime is how long after a call a retry with the same key is trusted
// to be recognised by the API. Many keep keys for a day.
const KeyLifetime = 12 * time.Hour

// UnresolvedMessage is the result text for a call refused because an
// earlier attempt at the same action has an unknown result, and why it is.
// sameKey says whether a retry with its key is still safe.
func UnresolvedMessage(tool, key, why string, sameKey bool) string {
	next := "A person has to check it, and record what happened with \"writgate audit settle\"."
	if key != "" && sameKey {
		next = fmt.Sprintf("Retry with the same Idempotency-Key (%s) and arguments, or try again later.", key)
	}
	return fmt.Sprintf("Refused by writgate: an earlier %s on the same target has an unknown result, so it may already have happened (%s). "+
		"%s Request not sent.", tool, why, next)
}

// AppliedMessage is the result text for a call refused because an earlier
// attempt at the same action turns out to have happened.
func AppliedMessage(tool, key, detail string) string {
	return fmt.Sprintf("Refused by writgate: an earlier %s on the same target (Idempotency-Key %s) did reach the API: %s. "+
		"Check whether another one is still needed; if it is, wait a minute and call again with a new Idempotency-Key. Request not sent.", tool, key, detail)
}

// KeyUsedMessage is the result text for a call refused because its
// Idempotency-Key stands for a call with other arguments. open says that
// the result of that one isn't known. An agent that only worded a retry
// differently must not take this as advice to send it under a new key.
func KeyUsedMessage(tool, key string, open bool) string {
	result := "the API accepted that call, so if this is meant to be the same action, check the result of that call first"
	if open {
		result = "the result of that call is unknown, so if this is meant to be the same action, it may already have happened: retry it with this key and exactly the arguments of that call"
	}
	return fmt.Sprintf("Refused by writgate: this Idempotency-Key (%s) was already used for a %s with other arguments, and %s. "+
		"Use a new Idempotency-Key only for a different action. Request not sent.", key, tool, result)
}

// InProgressMessage is the result text for a call refused because the same
// action is still on its way.
func InProgressMessage(tool, key string) string {
	with := ""
	if key != "" {
		with = fmt.Sprintf(" (Idempotency-Key %s)", key)
	}
	return fmt.Sprintf("Refused by writgate: another %s on the same target%s is still in progress. "+
		"Wait for its result. Request not sent.", tool, with)
}

// New builds the MCP server. Decisions are made once, at startup: one
// policy per instance, so they can't change while it runs.
func New(cfg Config) (*mcp.Server, error) {
	if cfg.Client == nil || cfg.Policy == nil {
		return nil, fmt.Errorf("server: Client and Policy are required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Approvals == nil && len(cfg.PastApprovals) > 0 && cfg.Audit != nil {
		cfg.Approvals = NewApprovals(0) // to close what an earlier policy left open
	}
	g := &gate{client: cfg.Client, policy: cfg.Policy, audit: cfg.Audit, secrets: cfg.Secrets, logger: logger,
		inFlight: map[string]*inFlight{}, keys: map[string]*keyUse{}, perMin: cfg.CallsPerMinute, stop: cfg.Stop, noticeFor: cfg.NoticeFor, approvals: cfg.Approvals,
		recover: &recovery.Recoverer{Client: cfg.Client, Tools: cfg.Tools, Log: cfg.Audit, Secrets: cfg.Secrets, SettleAfter: cfg.SettleAfter}}
	if g.noticeFor == 0 {
		g.noticeFor = DefaultNoticeFor
	}
	add := func(u unresolved) {
		if u.tool, u.did = g.fromLog(cfg.Tools, u.intent); u.tool == nil {
			logger.Warn("a call with an unsettled result was made with a tool the spec no longer has, so the same action under another tool is not caught",
				"tool", u.intent.Tool, "record", u.intent.Seq)
			return
		}
		if u.tool.ReadOnly() || u.found != "" && u.tool.Idempotent() {
			return
		}
		u.key = u.intent.Request.IdempotencyKey
		g.unresolved = append(g.unresolved, u)
		if u.key != "" && !audit.Hidden(u.key) && g.keys[keyID(u.tool, u.key)] == nil {
			g.keys[keyID(u.tool, u.key)] = &keyUse{did: u.did, seq: u.intent.Seq, spent: u.found != ""}
		}
	}
	for _, intent := range cfg.Unresolved {
		if intent.Request != nil {
			add(unresolved{intent: intent})
		}
	}
	for _, f := range cfg.Found {
		if f.Intent.Request != nil {
			u := unresolved{intent: f.Intent, found: f.Detail}
			if f.Told != "" {
				u.told, _ = time.Parse(time.RFC3339, f.Told)
			}
			add(u)
		}
	}
	for _, intent := range cfg.Spent {
		if t, d := g.fromLog(cfg.Tools, intent); t != nil && d.signed != "" {
			g.keys[keyID(t, intent.Request.IdempotencyKey)] = &keyUse{did: did{signed: d.signed}, seq: intent.Seq, spent: true}
		}
	}

	s := mcp.NewServer(&mcp.Implementation{Name: cfg.Name, Version: cfg.Version}, &mcp.ServerOptions{Logger: logger})
	known := map[string]*tools.Tool{}
	denied := map[string]policy.Decision{}
	asks := false
	for _, t := range cfg.Tools {
		known[t.Name()] = t
		d := cfg.Policy.Decide(t)
		if !d.Allowed && !d.Ask {
			denied[t.Name()] = d
			logger.Info("tool hidden by policy", "tool", t.Name(), "rule", d.Rule)
			continue
		}
		def := t.Def
		if d.Ask {
			if cfg.Approvals == nil || cfg.Audit == nil {
				return nil, fmt.Errorf("server: the policy asks a person about %s, which needs Approvals and Audit", t.Name())
			}
			asks = true
			held := *t.Def
			held.Description = strings.TrimSpace(held.Description + "\n\n" + askNote)
			def = &held
		}
		s.AddTool(def, g.handler(t, d))
		if why := t.Unprotected(); why != "" {
			logger.Warn("a repeated call may not be caught: "+why, "tool", t.Name())
		}
		logger.Info("tool served", "tool", t.Name(), "rule", d.Rule)
	}
	if cfg.Approvals != nil {
		if err := cfg.Approvals.bind(g, cfg.PastApprovals); err != nil {
			return nil, err
		}
	}
	if asks {
		if known[ApprovalTool] != nil {
			return nil, fmt.Errorf("the spec has a tool named %s, which writgate adds itself when the policy asks a person: give it another name with x-writgate-name", ApprovalTool)
		}
		s.AddTool(approvalToolDef(), cfg.Approvals.status)
		g.ownTool = ApprovalTool
	}
	s.AddReceivingMiddleware(g.denyHidden(known, denied))
	return s, nil
}

// DeniedMessage is the result text for a call to a tool the policy denies.
func DeniedMessage(tool string) string {
	return fmt.Sprintf("Denied by writgate policy: %s is not allowed", tool)
}

// Result texts for a call refused because of the audit log.
const (
	StoppedMessage = "Refused by writgate: the audit log has failed, so no calls are accepted until an operator restarts writgate. Request not sent."
	LimitedMessage = "Refused by writgate: too many calls. Wait a few seconds and try again. Request not sent."
	refusedMessage = "Refused by writgate: the call could not be written to the audit log. Request not sent."
	// AwayMessage is for a log that can't be reached for now.
	AwayMessage = "Refused by writgate: the audit log can't be reached, and no call is made without it. Try again in a minute. Request not sent."
)

// handler runs an allowed call: intent record, upstream request, outcome
// record. A call that needs a person is held instead.
func (g *gate) handler(t *tools.Tool, d policy.Decision) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ctx, done := g.untilGone(ctx, req)
		defer done()
		if g.audit == nil {
			return g.client.Call(ctx, t, req.Params.Arguments), nil
		}
		if g.audit.Err() != nil {
			return refusal(StoppedMessage), nil
		}
		red := audit.NewRedactor(t.Sensitive, g.secrets...)
		p, invalid := g.client.Prepare(t, req.Params.Arguments)
		args := g.arguments(red, t, req.Params.Arguments, invalid == nil)
		intent := &audit.Record{
			Type:      audit.TypeIntent,
			CallID:    audit.NewCallID(),
			Program:   programName(req),
			Client:    g.clientName(req),
			Tool:      t.Name(),
			Arguments: audit.LimitArguments(args),
			Rule:      d.Rule,
			Policy:    g.policy.Digest,
		}
		if p != nil {
			hideAlike(g.client, p, t, req.Params.Arguments, args)
			if p.SafeURL != p.URL {
				red.Mark("request.url")
			}
			intent.Request = &audit.Request{
				Method:         p.Method,
				URL:            red.Text("request.url", p.SafeURL),
				IdempotencyKey: red.Text("request.idempotency_key", p.SafeKey),
			}
		}
		intent.Redacted = red.TakePaths()

		// A write is refused while the same action is on its way or
		// unresolved under another key. PUT and DELETE are left alone:
		// repeating one changes nothing more.
		var act did
		if (d.Ask || !t.ReadOnly()) && p != nil {
			action := t.Action(req.Params.Arguments)
			act = did{exact: action.String(), signed: g.client.Sign(t, action), logged: t.Action(intent.Arguments)}
			intent.Action = act.signed
		}
		if d.Ask {
			return g.approvals.hold(ctx, &held{tool: t, prepared: p, red: red, act: act, record: *intent}, invalid), nil
		}
		if !t.ReadOnly() && p != nil {
			if !t.Idempotent() {
				release, why, text := g.claim(ctx, t, act, p)
				if text != "" {
					g.refused(intent, why)
					return refusal(text), nil
				}
				defer release()
			}
		}

		result, _ := g.send(ctx, t, p, invalid, red, act, intent)
		return result, nil
	}
}

// refused writes a call down as denied.
func (g *gate) refused(rec *audit.Record, why reason) {
	rec.Type, rec.Request, rec.Action = audit.TypeDenied, nil, ""
	rec.Rule, rec.IntentSeq = why.rule, why.earlier
	g.logger.Warn("call refused", "tool", rec.Tool, "rule", why.rule)
	// The refusal of a call that a person approved has to end up in the log.
	// Others can be left out while the log can't be reached.
	if _, err := g.audit.Append(rec, rec.HeldSeq == 0); err != nil {
		g.logger.Error("audit log failed; refusing calls", "tool", rec.Tool, "err", err)
	}
}

// notLogged is what the agent gets for a call that couldn't be written down.
func (g *gate) notLogged(tool string, err error) *mcp.CallToolResult {
	g.logger.Error("audit log failed; refusing calls", "tool", tool, "err", err)
	if errors.Is(err, audit.ErrUnavailable) {
		return refusal(AwayMessage)
	}
	return refusal(refusedMessage)
}

// send writes the intent, makes the request and writes the outcome. invalid
// is the answer to a call whose arguments don't fit; then nothing is sent.
// logged is false when the intent could not be written: nothing is sent then
// either.
func (g *gate) send(ctx context.Context, t *tools.Tool, p *upstream.Prepared, invalid *mcp.CallToolResult, red *audit.Redactor, act did, intent *audit.Record) (result *mcp.CallToolResult, logged bool) {
	// The intent must be safely stored before anything is sent. If it
	// can't be, the call is refused.
	seq, err := g.audit.Append(intent, true)
	if err != nil {
		result = g.notLogged(t.Name(), err)
		switch {
		case audit.Kept(err):
			_, _ = g.audit.Append(&audit.Record{Type: audit.TypeOutcome, CallID: intent.CallID, IntentSeq: seq, Tool: t.Name(),
				Result: audit.ResultNotSent, Error: "the audit log could not be reached in time, request not sent"}, false)
		case intent.HeldSeq != 0:
			g.approvals.withdraw(intent.HeldSeq, intent)
		}
		return result, false
	}

	outcome := &audit.Record{Type: audit.TypeOutcome, CallID: intent.CallID, IntentSeq: seq, Tool: t.Name()}
	if invalid != nil {
		outcome.Result = audit.ResultNotSent
		outcome.Error = "Invalid arguments, request not sent" // the reason can repeat a value
		result = invalid
	} else {
		start := time.Now()
		resp, sendErr := g.client.Send(ctx, p)
		ms := time.Since(start).Milliseconds()
		outcome.Duration = &ms
		if sendErr != nil {
			outcome.Result = audit.ResultUnknown
			if notSent := (*upstream.NotSentError)(nil); errors.As(sendErr, &notSent) {
				outcome.Result = audit.ResultNotSent
			}
			outcome.Error = red.Text("error", strings.ReplaceAll(sendErr.Error(), p.URL, p.SafeURL))
		} else {
			outcome.Result = audit.ResultCompleted
			if upstream.Uncertain(t, resp.Status) {
				outcome.Result = audit.ResultUnknown
				outcome.Error = fmt.Sprintf("HTTP %d does not say whether the call was applied", resp.Status)
			}
			outcome.Response = red.Response(resp.Status, resp.Body, resp.Truncated)
		}
		result = g.client.Result(p, resp, sendErr)
	}
	outcome.Redacted = red.TakePaths()

	// The outcome doesn't wait for the disk: if it is lost, the intent
	// is left without one and recovery checks the call. If it can't be
	// written at all, the agent still gets the real result, because an
	// error here would invite a retry of a call that already happened.
	// The log is then stopped, so the next call is refused.
	if _, err := g.audit.Append(outcome, false); err != nil {
		g.logger.Error("audit log failed after a call was made; its result is not recorded and no more calls are accepted",
			"tool", t.Name(), "call_id", intent.CallID, "intent_seq", seq, "err", err)
		return result, true
	}
	if act.exact != "" && !t.ReadOnly() {
		g.settle(t, act, p.IdempotencyKey, intent, outcome)
	}
	return result, true
}

// reason is why a call was refused, for its record.
type reason struct {
	rule    string
	earlier uint64 // the intent of the call in the way, if it is in the log
}

// claim reserves an action for one call. It returns a function that gives
// the action up again, or the reason and text to refuse the call with.
func (g *gate) claim(ctx context.Context, t *tools.Tool, act did, p *upstream.Prepared) (release func(), why reason, text string) {
	key, id := p.IdempotencyKey, t.Name()+" "+act.exact
	g.mu.Lock()
	use := g.keys[keyID(t, key)]
	if key != "" && use != nil && !use.did.same(act) {
		rule := "the Idempotency-Key is in use for another action"
		if use.seq != 0 {
			rule = fmt.Sprintf("the Idempotency-Key was used for another action: record %d", use.seq)
		}
		open := !use.spent
		g.mu.Unlock()
		return nil, reason{rule: rule}, KeyUsedMessage(t.Name(), p.SafeKey, open)
	}
	now := g.inFlight[id]
	if now != nil && (key == "" || key != now.key) {
		g.mu.Unlock()
		return nil, reason{rule: "the same action is in progress"}, InProgressMessage(t.Name(), now.shown)
	}
	if now == nil {
		now = &inFlight{key: key, shown: p.SafeKey}
		g.inFlight[id] = now
	}
	now.calls++
	if key != "" {
		if use == nil {
			use = &keyUse{did: act}
			g.keys[keyID(t, key)] = use
		}
		use.calls++
	}
	g.mu.Unlock()

	release = func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if now.calls--; now.calls == 0 {
			delete(g.inFlight, id)
		}
		if use != nil {
			use.calls--
			g.freeKey(t, key)
		}
	}
	if why, text = g.earlier(ctx, t, act, key); text != "" {
		release()
		return nil, why, text
	}
	return release, reason{}, ""
}

// earlier checks a claimed action against the calls with an unknown result.
// It returns the reason and text to refuse the call with, if any.
func (g *gate) earlier(ctx context.Context, t *tools.Tool, act did, key string) (why reason, text string) {
	g.mu.Lock()
	var earlier []unresolved
	for _, u := range g.unresolved {
		if u.tool == t && u.did.same(act) {
			earlier = append(earlier, u)
		}
	}
	g.mu.Unlock()
	for _, u := range earlier {
		same := u.sameKey(key)
		why := reason{fmt.Sprintf("unresolved call: record %d", u.intent.Seq), u.intent.Seq}
		// A retry with the same key soon after is the safe way to get the
		// result. Later the API may have forgotten the key, so it is asked
		// first, as it is for any other key.
		if u.found == "" && same && !g.recover.Settled(u.intent) {
			continue
		}
		left, unknown, err := g.lookup(ctx, u)
		switch {
		case err != nil:
			g.logger.Error("audit log failed; refusing calls", "tool", t.Name(), "err", err)
			return why, refusedMessage
		case left == nil:
			continue // it didn't happen
		case unknown != "":
			young := recovery.Age(u.intent) < KeyLifetime && u.key != "" && !audit.Hidden(u.key)
			if same && young {
				continue
			}
			return why, UnresolvedMessage(t.Name(), u.shown(), unknown, young)
		}
		if g.tell(u.intent.Seq, same) {
			return why, AppliedMessage(t.Name(), u.shown(), left.found)
		}
	}
	return reason{}, ""
}

// freeKey forgets a key that no call with it reached the API for. g.mu is
// held.
func (g *gate) freeKey(t *tools.Tool, key string) {
	use := g.keys[keyID(t, key)]
	if use == nil || use.spent || use.calls > 0 {
		return
	}
	if !slices.ContainsFunc(g.unresolved, func(u unresolved) bool { return u.tool == t && u.key == key }) {
		delete(g.keys, keyID(t, key))
	}
}

// tell reports whether a call must be refused to say that an earlier one
// did happen. The same key is refused for good. Another key is refused
// until the agent has had time to read it.
func (g *gate) tell(seq uint64, same bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.find(seq)
	if i < 0 {
		return false
	}
	u := &g.unresolved[i]
	first := u.told.IsZero()
	if first {
		u.told = time.Now()
		// Several lost tries with one key are one call to the agent, so it
		// is told once.
		for j := range g.unresolved {
			if o := &g.unresolved[j]; o.tool == u.tool && o.sameKey(u.key) && o.told.IsZero() {
				o.told = u.told
			}
		}
	}
	return first || same || time.Since(u.told) < g.noticeFor
}

// find returns the place of an unresolved call, or -1. g.mu is held.
func (g *gate) find(seq uint64) int {
	return slices.IndexFunc(g.unresolved, func(u unresolved) bool { return u.intent.Seq == seq })
}

// lookup asks the API about an unresolved call and writes the answer down.
// It returns the call, now with what was found; or nil if it didn't happen
// or is settled; or why its result is still unknown.
func (g *gate) lookup(ctx context.Context, u unresolved) (left *unresolved, unknown string, err error) {
	if u.found != "" {
		return &u, "", nil
	}
	rec := g.recover.Lookup(ctx, u.intent)

	// Another retry can have asked at the same time and been first.
	g.settling.Lock()
	defer g.settling.Unlock()
	g.mu.Lock()
	i := g.find(u.intent.Seq)
	if i >= 0 {
		u = g.unresolved[i]
	}
	g.mu.Unlock()
	switch {
	case i < 0:
		return nil, "", nil
	case u.found != "":
		return &u, "", nil
	}
	// It doesn't have to be stored first: a call that relies on it comes
	// after it in the log, and without it the API is asked again.
	if _, err := g.audit.Append(rec, false); err != nil {
		return nil, "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i = g.find(u.intent.Seq) // only moved: removing one takes g.settling
	switch rec.Result {
	case audit.ResultNotApplied:
		g.unresolved = slices.Delete(g.unresolved, i, i+1)
		g.freeKey(u.tool, u.key)
		return nil, "", nil
	case audit.ResultUnknown:
		return &u, rec.Error, nil
	}
	u.found = rec.Error
	g.unresolved[i] = u
	if use := g.keys[keyID(u.tool, u.key)]; use != nil {
		use.spent = true
	}
	return &u, "", nil
}

// settle keeps the unresolved calls up to date after a write.
func (g *gate) settle(t *tools.Tool, act did, key string, intent, outcome *audit.Record) {
	if outcome.Result == audit.ResultUnknown {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.unresolved = append(g.unresolved, unresolved{intent: *intent, tool: t, key: key, did: act})
		if use := g.keys[keyID(t, key)]; use != nil && use.seq == 0 {
			use.seq = intent.Seq
		}
		return
	}
	if outcome.Response == nil || outcome.Response.Status < 200 || outcome.Response.Status > 299 {
		return
	}
	// A retry with the same key that the API accepted settles the earlier
	// attempts: whichever of them reached it, it was applied once. So does
	// an exact repeat of a call without a key, which is a PUT or DELETE.
	settles := func(u unresolved) bool {
		repeat := key == "" && u.key == "" && bytes.Equal(u.intent.Arguments, intent.Arguments)
		return u.found == "" && u.tool == t && u.did.same(act) && (u.sameKey(key) || repeat)
	}
	how := "a retry with the same Idempotency-Key"
	if key == "" {
		how = "the same call again"
	}
	g.settling.Lock()
	defer g.settling.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	if use := g.keys[keyID(t, key)]; use != nil && !use.spent {
		use.spent = true
		if use.seq == 0 {
			use.seq = intent.Seq
		}
		if use.did.signed != "" { // enough, and small
			use.did = did{signed: use.did.signed}
		}
	}
	var left []unresolved
	for i, u := range g.unresolved {
		if !settles(u) {
			left = append(left, u)
			continue
		}
		rec := &audit.Record{
			Type: audit.TypeRecovered, CallID: u.intent.CallID, IntentSeq: u.intent.Seq, Tool: intent.Tool,
			Result: audit.ResultApplied,
			Error:  fmt.Sprintf("settled by record %d, %s that the API accepted", outcome.Seq, how),
		}
		if _, err := g.audit.Append(rec, false); err != nil {
			g.logger.Error("audit log failed; refusing calls", "tool", intent.Tool, "err", err)
			left = append(left, g.unresolved[i:]...)
			break
		}
	}
	g.unresolved = left
}

// overLimit counts a call against the limit. first says it is the first
// one refused since calls were last let through.
func (g *gate) overLimit() (over, first bool) {
	if g.perMin <= 0 {
		return false, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	old := 0
	for old < len(g.recent) && now.Sub(g.recent[old]) >= time.Minute {
		old++
	}
	g.recent = g.recent[old:]
	if over = len(g.recent) >= g.perMin; !over {
		g.recent = append(g.recent, now)
	}
	first = over && !g.limited
	g.limited = over
	return over, first
}

// denyHidden answers a tools/call for a hidden tool with a denial result,
// instead of the SDK's "unknown tool" protocol error, so the agent gets a
// clear reason, and writes the attempt to the audit log. A call to a tool
// that doesn't exist at all is logged too, then left to the SDK.
func (g *gate) denyHidden(known map[string]*tools.Tool, denied map[string]policy.Decision) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if method != "tools/call" || !ok {
				return next(ctx, method, req)
			}
			name := call.Params.Name
			logged := g.label(name)
			// Only the first refusal is recorded: writing each one would
			// let a flood fill the log after all.
			if over, first := g.overLimit(); over {
				if first && g.audit != nil {
					g.logger.Warn("calls refused: over the limit", "tool", logged, "per_minute", g.perMin)
					rec := &audit.Record{Type: audit.TypeDenied, CallID: audit.NewCallID(), Program: programName(call), Client: g.clientName(call), Tool: logged,
						Rule: fmt.Sprintf("over the limit of %d calls a minute", g.perMin), Policy: g.policy.Digest}
					if _, err := g.audit.Append(rec, true); err != nil {
						g.logger.Error("audit log failed; refusing calls", "tool", logged, "err", err)
					}
				}
				return refusal(LimitedMessage), nil
			}
			if name == g.ownTool && name != "" {
				return next(ctx, method, req) // answered from memory
			}
			t, exists := known[name]
			d, isDenied := denied[name]
			if exists && !isDenied {
				return next(ctx, method, req)
			}
			rec := &audit.Record{Type: audit.TypeDenied, CallID: audit.NewCallID(), Program: programName(call), Client: g.clientName(call), Tool: logged, Policy: g.policy.Digest}
			if exists {
				red := audit.NewRedactor(t.Sensitive, g.secrets...)
				_, invalid := g.client.Prepare(t, call.Params.Arguments)
				rec.Arguments = audit.LimitArguments(g.arguments(red, t, call.Params.Arguments, invalid == nil))
				rec.Rule = d.Rule
				rec.Redacted = red.TakePaths()
			} else {
				// Nothing says which of an unknown tool's arguments are
				// sensitive, so none are written.
				rec.Rule = "unknown tool"
			}
			g.logger.Warn("call denied", "tool", logged, "rule", rec.Rule)
			if g.audit != nil {
				if _, err := g.audit.Append(rec, true); err != nil {
					g.logger.Error("audit log failed; refusing calls", "tool", logged, "err", err)
				}
			}
			if !exists {
				return next(ctx, method, req)
			}
			return refusal(DeniedMessage(name)), nil
		}
	}
}

// arguments returns the agent's arguments, redacted, for a record. Input
// that isn't a JSON object has no field names to tell a secret by. Nor can
// they be trusted in a call that doesn't fit the schema: a misspelled
// "pasword", an object sent as text or a customer's name where an id
// belongs would show one. Neither is ever sent, so only the size is
// written, and which of the tool's arguments were there.
func (g *gate) arguments(red *audit.Redactor, t *tools.Tool, raw []byte, valid bool) []byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	for name := range t.Args {
		red.Keep("arguments." + name)
	}
	out, ok := red.JSON("arguments", raw)
	switch {
	case !ok || raw[0] != '{':
		return fmt.Appendf(nil, `"[unreadable: %d bytes, not a JSON object]"`, len(raw))
	case !valid:
		var given map[string]json.RawMessage
		_ = json.Unmarshal(raw, &given)
		names := []string{}
		for name := range given {
			if _, known := t.Args[name]; known {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		text, _ := json.Marshal(fmt.Sprintf("[not logged: %d bytes that don't fit the tool's schema; %d arguments, of which it has: %s]", len(raw), len(given), strings.Join(names, ", ")))
		return text
	}
	return out
}

// hideAlike leaves out of the logged URL and key every argument that is
// masked in the logged arguments, also when its value is too short to be
// searched for.
func hideAlike(c *upstream.Client, p *upstream.Prepared, t *tools.Tool, raw, logged []byte) {
	var fields map[string]any
	_ = json.Unmarshal(logged, &fields)
	like := *t
	like.Sensitive = maps.Clone(t.Sensitive)
	for name, v := range fields {
		if s, ok := v.(string); ok && strings.Contains(s, audit.Marker) {
			like.Sensitive[name] = true
		}
	}
	if len(like.Sensitive) == len(t.Sensitive) {
		return
	}
	if safe, _ := c.Prepare(&like, raw); safe != nil {
		p.SafeURL, p.SafeKey = safe.SafeURL, safe.SafeKey
	}
}

// programName is whose key a call came with, or "" when the key has no name
// or there is none, as over stdio. Unlike clientName, the caller can't
// choose it.
func programName(req *mcp.CallToolRequest) string {
	if req.Extra == nil || req.Extra.TokenInfo == nil {
		return ""
	}
	return req.Extra.TokenInfo.UserID
}

// clientName is the MCP client as it introduced itself, e.g.
// "claude-code/2.1.0". It is a label, not a verified identity. Over
// stateless HTTP a call arrives without that introduction, so the
// User-Agent header stands in.
func (g *gate) clientName(req *mcp.CallToolRequest) string {
	if req.Session != nil && req.Session.InitializeParams() != nil && req.Session.InitializeParams().ClientInfo != nil {
		if info := req.Session.InitializeParams().ClientInfo; info.Name != "" {
			name := info.Name
			if info.Version != "" {
				name += "/" + info.Version
			}
			return g.label(name)
		}
	}
	if req.Extra != nil {
		if ua := req.Extra.Header.Get("User-Agent"); ua != "" {
			return g.label(ua)
		}
	}
	return "unknown"
}

// label is a name the agent picked, as it is written down.
func (g *gate) label(name string) string {
	return audit.Shorten(audit.NewRedactor(nil, g.secrets...).Text("", name), audit.MaxName)
}

// untilGone returns a context that is also done once nobody waits for the
// call's result: its HTTP client hung up, or writgate is stopping. A call
// that ends that way is recorded as unknown, so a retry looks it up,
// instead of as completed with a result no agent has seen.
func (g *gate) untilGone(ctx context.Context, req *mcp.CallToolRequest) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	stops := []func() bool{}
	for _, gone := range []context.Context{g.stop, caller(req)} {
		if gone != nil {
			stops = append(stops, context.AfterFunc(gone, cancel))
		}
	}
	return ctx, func() {
		for _, stop := range stops {
			stop()
		}
		cancel()
	}
}

func refusal(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}
