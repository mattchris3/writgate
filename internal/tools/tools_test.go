package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattchris3/writgate/internal/openapi"
)

func load(t *testing.T, file string) []*Tool {
	t.Helper()
	doc, err := openapi.LoadFile("testdata/"+file, openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	tools, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	return tools
}

func byName(t *testing.T, tools []*Tool) map[string]*Tool {
	t.Helper()
	m := map[string]*Tool{}
	for _, tl := range tools {
		m[tl.Name()] = tl
	}
	return m
}

// schemaOf round-trips a schema through JSON so tests compare plain values.
func schemaOf(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func propNames(s map[string]any) []string {
	var names []string
	for k := range s["properties"].(map[string]any) {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func requiredOf(s map[string]any) []string {
	var out []string
	if r, ok := s["required"].([]any); ok {
		for _, x := range r {
			out = append(out, x.(string))
		}
	}
	return out
}

func TestPaymentsSpec(t *testing.T) {
	tools := load(t, "payments.openapi.json")
	got := byName(t, tools)

	tests := []struct {
		name        string
		method      string
		path        string
		readOnly    bool
		destructive bool
		idempotent  bool
		props       []string
		required    []string
	}{
		{"create_charge", "POST", "/charges", false, true, false,
			[]string{"Idempotency-Key", "amount", "currency", "customer_id", "description"},
			[]string{"amount", "customer_id"}},
		{"list_charges", "GET", "/charges", true, false, false,
			[]string{"customer_id", "limit", "status"}, nil},
		{"get_charge", "GET", "/charges/{charge_id}", true, false, false,
			[]string{"charge_id"}, []string{"charge_id"}},
		{"create_refund", "POST", "/charges/{charge_id}/refunds", false, true, false,
			[]string{"Idempotency-Key", "amount", "charge_id", "reason"}, []string{"charge_id"}},
		{"list_refunds", "GET", "/charges/{charge_id}/refunds", true, false, false,
			[]string{"charge_id"}, []string{"charge_id"}},
		{"cancel_refund", "DELETE", "/refunds/{refund_id}", false, true, true,
			[]string{"refund_id"}, []string{"refund_id"}},
	}
	if len(tools) != len(tests) {
		t.Fatalf("got %d tools, want %d", len(tools), len(tests))
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tl, ok := got[tt.name]
			if !ok {
				t.Fatalf("no tool named %q", tt.name)
			}
			if tl.Method != tt.method || tl.Path != tt.path {
				t.Errorf("call = %s %s, want %s %s", tl.Method, tl.Path, tt.method, tt.path)
			}
			if tl.ReadOnly() != tt.readOnly || tl.Destructive() != tt.destructive {
				t.Errorf("readOnly=%v destructive=%v, want %v %v", tl.ReadOnly(), tl.Destructive(), tt.readOnly, tt.destructive)
			}
			if tl.Def.Annotations.IdempotentHint != tt.idempotent {
				t.Errorf("idempotent = %v, want %v", tl.Def.Annotations.IdempotentHint, tt.idempotent)
			}
			in := schemaOf(t, tl.Def.InputSchema)
			if p := propNames(in); !reflect.DeepEqual(p, tt.props) {
				t.Errorf("properties = %v, want %v", p, tt.props)
			}
			if r := requiredOf(in); !reflect.DeepEqual(r, tt.required) {
				t.Errorf("required = %v, want %v", r, tt.required)
			}
			if in["additionalProperties"] != false {
				t.Error("additionalProperties should be false")
			}
			if tl.Def.OutputSchema != nil {
				t.Error("an output schema makes clients drop an answer that doesn't fit it")
			}
			if !strings.HasSuffix(tl.Def.Description, "("+tt.method+" "+tt.path+")") {
				t.Errorf("description %q should end with the call", tl.Def.Description)
			}
		})
	}

	// The FastAPI auto-titles are gone everywhere, including on a collapsed
	// anyOf [ChargeStatus, null].
	b, _ := json.Marshal(got["list_charges"].Def.InputSchema)
	if strings.Contains(string(b), `"title"`) {
		t.Errorf("input schema still has a title: %s", b)
	}
	if got["create_charge"].Def.Annotations.Title != "Create Charge" {
		t.Errorf("title = %q", got["create_charge"].Def.Annotations.Title)
	}
	if d := got["create_charge"].Def.Description; d != "Create Charge. Charge a customer's payment method. Amounts are in minor units (pence). (POST /charges)" {
		t.Errorf("description = %q", d)
	}
	if a := got["create_charge"].Args["amount"]; a != (Arg{In: InBodyField, Name: "amount"}) {
		t.Errorf("amount binding = %+v", a)
	}
	if a := got["create_charge"].Args["Idempotency-Key"]; a != (Arg{In: InHeader, Name: "Idempotency-Key"}) {
		t.Errorf("Idempotency-Key binding = %+v", a)
	}
}

func TestEdgeCases(t *testing.T) {
	doc, err := openapi.LoadFile("testdata/edge-cases.openapi.yaml", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	tools, warnings, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	got := byName(t, tools)

	wantWarnings := []string{
		"skipped POST /upload: request body has no JSON media type",
		`skipped GET /session: required cookie parameter "sid" (cookie parameters are not supported)`,
	}
	if !reflect.DeepEqual(warnings, wantWarnings) {
		t.Errorf("warnings =\n%q\nwant\n%q", warnings, wantWarnings)
	}

	t.Run("credentials and cookies are never exposed", func(t *testing.T) {
		in := schemaOf(t, got["fetchNote"].Def.InputSchema)
		if p := propNames(in); !reflect.DeepEqual(p, []string{"note_id"}) {
			t.Errorf("properties = %v, want only note_id", p)
		}
	})

	t.Run("operation parameter overrides path-level one", func(t *testing.T) {
		in := schemaOf(t, got["fetchNote"].Def.InputSchema)
		id := in["properties"].(map[string]any)["note_id"].(map[string]any)
		if id["type"] != "string" {
			t.Errorf("note_id type = %v, want string", id["type"])
		}
	})

	t.Run("OpenAPI 3.0 forms become JSON Schema", func(t *testing.T) {
		out := schemaOf(t, got["replace-note"].Def.InputSchema)
		props := out["properties"].(map[string]any)
		if _, ok := props["title"]; !ok {
			t.Error("a field named title must survive title-stripping")
		}
		if _, ok := props["text"].(map[string]any)["title"]; ok {
			t.Error("title keyword should be dropped")
		}
		if _, ok := props["title"].(map[string]any)["nullable"]; ok {
			t.Error("nullable should be dropped")
		}
		score := props["score"].(map[string]any)
		if score["exclusiveMinimum"] != float64(0) || score["minimum"] != nil {
			t.Errorf("score = %v, want exclusiveMinimum 0 and no minimum", score)
		}
	})

	t.Run("x-writgate-name and x-writgate-destructive", func(t *testing.T) {
		tl, ok := got["replace-note"]
		if !ok {
			t.Fatal("no tool named replace-note")
		}
		if tl.Destructive() || !tl.Def.Annotations.IdempotentHint {
			t.Errorf("destructive=%v idempotent=%v, want false true", tl.Destructive(), tl.Def.Annotations.IdempotentHint)
		}
		in := schemaOf(t, tl.Def.InputSchema)
		if r := requiredOf(in); !reflect.DeepEqual(r, []string{"note_id", "text"}) {
			t.Errorf("required = %v", r)
		}
	})

	t.Run("body nests on a name clash", func(t *testing.T) {
		tl := got["patch_notes_note_id"]
		if tl == nil {
			t.Fatal("no tool patch_notes_note_id")
		}
		in := schemaOf(t, tl.Def.InputSchema)
		if p := propNames(in); !reflect.DeepEqual(p, []string{"body", "note_id"}) {
			t.Errorf("properties = %v", p)
		}
		if tl.Args["body"].In != InBody {
			t.Errorf("body binding = %+v", tl.Args["body"])
		}
		if r := requiredOf(in); !reflect.DeepEqual(r, []string{"note_id"}) {
			t.Errorf("required = %v (an optional body is not required)", r)
		}
	})

	t.Run("a non-object body nests under body", func(t *testing.T) {
		tl := got["post_notes"]
		if tl == nil {
			t.Fatal("no tool post_notes")
		}
		in := schemaOf(t, tl.Def.InputSchema)
		if r := requiredOf(in); !reflect.DeepEqual(r, []string{"body"}) {
			t.Errorf("required = %v", r)
		}
	})
}

func TestToolNames(t *testing.T) {
	tests := []struct {
		spec string
		want string
	}{
		{`operationId: get_charge_charges__charge_id__get`, "get_charge"},
		{`operationId: getCharge`, "getCharge"},
		{`operationId: "billing.get charge"`, "billing_get_charge"},
		{`x-writgate-name: refund`, "refund"},
		{``, "get_charges_charge_id"},
		{`operationId: ` + strings.Repeat("a", 70), strings.Repeat("a", 64)},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			tools, _, err := buildYAML(t, "/charges/{charge_id}", "get", tt.spec)
			if err != nil {
				t.Fatal(err)
			}
			if tools[0].Name() != tt.want {
				t.Errorf("name = %q, want %q", tools[0].Name(), tt.want)
			}
		})
	}
}

func TestBuildErrors(t *testing.T) {
	t.Run("invalid x-writgate-name", func(t *testing.T) {
		_, _, err := buildYAML(t, "/a", "get", `x-writgate-name: "has space"`)
		if err == nil || !strings.Contains(err.Error(), "x-writgate-name") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("duplicate tool names", func(t *testing.T) {
		doc, err := openapi.Load([]byte(`openapi: 3.1.0
info: {title: t, version: "1"}
paths:
  /a:
    get: {operationId: same, responses: {"200": {description: ok}}}
  /b:
    get: {operationId: same, responses: {"200": {description: ok}}}
`), openapi.Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = Build(doc)
		if err == nil || !strings.Contains(err.Error(), `"same" is used by both GET /a and GET /b`) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestArgumentValidation(t *testing.T) {
	tl := byName(t, load(t, "payments.openapi.json"))["create_charge"]
	tests := []struct {
		name string
		args map[string]any
		ok   bool
	}{
		{"valid", map[string]any{"amount": 1250, "customer_id": "cus_1"}, true},
		{"missing required", map[string]any{"amount": 1250}, false},
		{"amount must be positive", map[string]any{"amount": 0, "customer_id": "cus_1"}, false},
		{"unknown argument", map[string]any{"amount": 1, "customer_id": "cus_1", "Authorization": "x"}, false},
		{"bad currency", map[string]any{"amount": 1, "customer_id": "cus_1", "currency": "gbp"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var args map[string]any
			b, _ := json.Marshal(tt.args)
			_ = json.Unmarshal(b, &args)
			err := tl.Input.Validate(args)
			if (err == nil) != tt.ok {
				t.Errorf("Validate() err = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

// TestServedOverMCP registers every tool on a go-sdk server and lists them
// through a client, which proves the SDK accepts the generated schemas
// (including array output schemas).
func TestServedOverMCP(t *testing.T) {
	tools := load(t, "payments.openapi.json")
	server := mcp.NewServer(&mcp.Implementation{Name: "writgate-test", Version: "0"}, nil)
	for _, tl := range tools {
		server.AddTool(tl.Def, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != len(tools) {
		t.Errorf("listed %d tools, want %d", len(list.Tools), len(tools))
	}
}

// buildYAML builds the tools for a one-operation spec; opYAML is extra
// operation keys, one per line.
func buildYAML(t *testing.T, path, method, opYAML string) ([]*Tool, []string, error) {
	t.Helper()
	spec := "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\npaths:\n  " + path + ":\n    " + method + ":\n"
	if opYAML != "" {
		spec += "      " + opYAML + "\n"
	}
	spec += "      responses: {\"200\": {description: ok}}\n"
	doc, err := openapi.Load([]byte(spec), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Build(doc)
}

func TestSensitiveFields(t *testing.T) {
	ts := byName(t, load(t, "../../server/testdata/cards.openapi.yaml"))
	got := ts["verify_card"].Sensitive
	want := []string{"card_number", "card_token", "cvv", "pin", "session_token"}
	if len(got) != len(want) {
		t.Fatalf("Sensitive = %v, want %v", got, want)
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("%s isn't marked sensitive: %v", name, got)
		}
	}
	if len(byName(t, load(t, "payments.openapi.json"))["create_refund"].Sensitive) != 0 {
		t.Error("the payments spec marks nothing sensitive")
	}
}

// The demo API's own spec, the file writgate is pointed at in the README
// and the end-to-end test, must keep mapping to these six tools.
func TestDemoSpecMapsToSixTools(t *testing.T) {
	doc, err := openapi.LoadFile("../../examples/payments-api/openapi.json", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	built, warnings, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	var got []string
	for _, tl := range built {
		group := "destructive"
		if tl.ReadOnly() {
			group = "readonly"
		}
		if tl.ReadOnly() == tl.Destructive() {
			group = "neither or both"
		}
		got = append(got, tl.Name()+" "+group)
	}
	want := []string{
		"create_charge destructive", "list_charges readonly", "get_charge readonly",
		"create_refund destructive", "list_refunds readonly", "cancel_refund destructive",
	}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("tools = %v\nwant    %v", got, want)
	}
}

func TestLookup(t *testing.T) {
	doc, err := openapi.LoadFile("../../examples/payments-api/openapi.json", openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	built, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	ts := byName(t, built)
	if ts["create_refund"].Lookup != "list_refunds" || ts["create_charge"].Lookup != "list_charges" || ts["cancel_refund"].Lookup != "" {
		t.Errorf("lookups: create_refund %q, create_charge %q, cancel_refund %q",
			ts["create_refund"].Lookup, ts["create_charge"].Lookup, ts["cancel_refund"].Lookup)
	}

	// A lookup that can't work is a startup error, not a surprise during recovery.
	for spec, want := range map[string]string{
		"x-writgate-lookup: no_such_tool": "is not a tool",
		"x-writgate-lookup: post_a":       "is not read-only",
	} {
		if _, _, err := buildYAML(t, "/a", "post", spec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", spec, err, want)
		}
	}
	if _, _, err := buildYAML(t, "/a", "get", "x-writgate-lookup: get_a"); err == nil || !strings.Contains(err.Error(), `no "idempotency_key" query parameter`) {
		t.Errorf("lookup without the key parameter: err = %v", err)
	}
}

// A secret can be marked in more places than on the property itself.
func TestSensitiveMarksAreFoundEverywhere(t *testing.T) {
	doc, err := openapi.Load([]byte(`openapi: 3.0.3
info: {title: t, version: "1"}
components:
  schemas:
    Secret: {type: string, format: password}
paths:
  /x:
    post:
      operationId: x
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [plain]
              properties:
                plain: {type: string, format: password}
                quoted_mark: {type: string, x-writgate-sensitive: "true"}
                ref: {$ref: '#/components/schemas/Secret'}
                all_of: {allOf: [{$ref: '#/components/schemas/Secret'}], description: d}
                one_of: {oneOf: [{type: string, format: password}, {type: integer}]}
                any_of: {anyOf: [{type: integer}, {allOf: [{$ref: '#/components/schemas/Secret'}]}]}
                list: {type: array, items: {type: string, format: password}}
                map: {type: object, additionalProperties: {type: string, format: password}}
                nested: {type: object, properties: {inner: {type: string, format: password}, open: {type: string}}}
                ordinary: {type: string}
      responses:
        '200': {description: ok}
        '400':
          description: bad
          content:
            application/problem+json:
              schema: {type: object, properties: {recovery_code: {type: string, format: password}}}
        default:
          description: other
          content:
            application/json:
              schema: {type: object, properties: {debug_token: {type: string, format: password}}}
  /token:
    get:
      operationId: token
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema: {type: string, format: password}
`), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, warnings, err := Build(doc)
	if err != nil || len(warnings) != 0 {
		t.Fatal(warnings, err)
	}
	var got []string
	for name := range ts[0].Sensitive {
		got = append(got, name)
	}
	sort.Strings(got)
	want := "all_of any_of debug_token inner list map one_of plain quoted_mark recovery_code ref"
	if strings.Join(got, " ") != want {
		t.Errorf("sensitive = %v\nwant        %s", got, want)
	}
	if !ts[1].Sensitive[""] {
		t.Error("a response that is itself a secret is not marked")
	}
	if strings.Join(ts[0].Identity, " ") != "plain" {
		t.Errorf("identity = %v", ts[0].Identity)
	}
}

// A mark counts however YAML lets it be written, and wherever it stands.
func TestAMarkOnTheWholeBodyOrWithACapital(t *testing.T) {
	doc, err := openapi.Load([]byte(`openapi: 3.1.0
info: {title: T, version: "1"}
paths:
  /a:
    post:
      operationId: whole
      parameters: [{name: pin, in: query, x-writgate-sensitive: True, schema: {type: string}}]
      requestBody:
        content: {application/json: {schema: {type: object, x-writgate-sensitive: true, properties: {number: {type: string}, holder: {type: string}}}}}
      responses: {"200": {description: ok}}
`), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pin", "number", "holder"} {
		if !ts[0].Sensitive[name] {
			t.Errorf("%s is not marked: %v", name, ts[0].Sensitive)
		}
	}
}

func TestIdentityMustNameArguments(t *testing.T) {
	for name, want := range map[string]string{"[amount]": "", "[amuont]": "not an argument", "[Idempotency-Key]": "the key is what differs", "[]": "must be a list", "amount": "must be a list"} {
		doc, err := openapi.Load([]byte(`openapi: 3.1.0
info: {title: T, version: "1"}
paths:
  /a:
    post:
      operationId: pay
      x-writgate-identity: `+name+`
      parameters: [{name: Idempotency-Key, in: header, schema: {type: string}}, {name: amount, in: query, schema: {type: integer}}]
      responses: {"200": {description: ok}}
`), openapi.Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = Build(doc)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}

// FastAPI writes a mark or a default on a field that is a model of its own
// beside the $ref.
func TestWhatStandsBesideARefCounts(t *testing.T) {
	for _, version := range []string{"3.0.3", "3.1.0"} {
		doc, err := openapi.Load([]byte(`openapi: `+version+`
info: {title: T, version: "1"}
components:
  schemas:
    Card: {type: object, title: Card, description: from the model, required: [number], properties: {number: {type: string}}}
    Currency: {type: string, enum: [GBP, EUR]}
    Marked: {type: object, x-writgate-sensitive: true, properties: {pin: {type: string}}}
    Pay:
      type: object
      required: [amount]
      properties:
        amount: {type: integer}
        card: {$ref: "#/components/schemas/Card", x-writgate-sensitive: true, description: the card}
        code: {$ref: "#/components/schemas/Currency", format: password}
        inside: {$ref: "#/components/schemas/Marked", x-writgate-sensitive: false}
        currency: {$ref: "#/components/schemas/Currency", default: GBP}
        both: {$ref: "#/components/schemas/Currency", enum: [GBP]}
paths:
  /pay:
    post:
      operationId: pay
      x-writgate-identity: [amount, currency]
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/Pay", description: beside}}}}
      responses:
        "200":
          description: ok
          content: {application/json: {schema: {type: object, properties: {echo: {$ref: "#/components/schemas/Card", x-writgate-sensitive: true}}}}}
`), openapi.Options{})
		if err != nil {
			t.Fatal(err)
		}
		ts, _, err := Build(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"card", "code", "inside", "echo"} {
			if !ts[0].Sensitive[name] {
				t.Errorf("%s: %s is not marked: %v", version, name, ts[0].Sensitive)
			}
		}
		props := schemaOf(t, ts[0].Def.InputSchema)["properties"].(map[string]any)
		card, _ := props["card"].(map[string]any)
		if card["description"] != "the card" || card["type"] != "object" || card["allOf"] != nil {
			t.Errorf("%s: card = %v", version, card)
		}
		if both, _ := props["both"].(map[string]any); both["allOf"] == nil {
			t.Errorf("%s: two limits became one: %v", version, both)
		}
		a, b := ts[0].Action([]byte(`{"amount":1}`)), ts[0].Action([]byte(`{"amount":1,"currency":"GBP"}`))
		if a.String() != b.String() || a.String() == ts[0].Action([]byte(`{"amount":1,"currency":"EUR"}`)).String() {
			t.Errorf("%s: the default doesn't count: %s, %s", version, a, b)
		}
	}
}

func TestNotGiven(t *testing.T) {
	doc, err := openapi.Load([]byte(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/pay":{"post":{"operationId":"pay",
		"parameters":[{"name":"note","in":"query","schema":{"type":"string"}}],
		"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
			"note":{"type":"string"},"amount":{"type":["integer","null"],"description":"Omit for all."},
			"currency":{"type":"string","description":"ISO code.","default":"GBP"},
			"lines":{"type":"array","items":{"type":"object","properties":{"sku":{"type":"string"},"to":{"type":"object","properties":{"limit":{"type":"integer"}}}}}}}}}}},
		"responses":{"200":{"description":"ok"}}}}}}`), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	// note is in both places, so the body is one argument.
	for args, want := range map[string]string{
		`{}`:                     `map[body: note:]`,
		`{"note":"a","body":{}}`: `map[body.amount:Omit for all. body.currency:ISO code. (default: GBP) body.lines: body.note:]`,
		`{"note":"a","body":{"amount":null,"note":"b","currency":"USD","lines":[]}}`:                                `map[body.amount:Omit for all.]`,
		`{"note":"a","body":{"amount":0,"note":"","currency":"","lines":[{"sku":"a","to":{"limit":1}}]}}`:           `map[]`,
		`{"note":"a","body":{"amount":0,"note":"","currency":"","lines":[{"sku":"a","to":{}},{"to":{"limit":1}}]}}`: `map[body.lines[0].to.limit: body.lines[1].sku:]`,
	} {
		var m map[string]any
		if err := json.Unmarshal([]byte(args), &m); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(ts[0].NotGiven(m)); got != want {
			t.Errorf("%s: %s, want %s", args, got, want)
		}
	}

	// A long list doesn't push out what counts for the whole call.
	lines := make([]any, 1_000_000)
	for i := range lines {
		lines[i] = map[string]any{}
	}
	start := time.Now()
	got := ts[0].NotGiven(map[string]any{"body": map[string]any{"lines": lines}})
	if _, ok := got["body.amount"]; !ok || got["..."] == "" || len(got) > maxNotGiven+10 || time.Since(start) > time.Second {
		t.Errorf("%d are listed after %s: %.300s", len(got), time.Since(start), fmt.Sprint(got))
	}
}

func TestFindKnowsARenamedTool(t *testing.T) {
	ts := load(t, "payments.openapi.json")
	for _, tt := range []struct{ name, method, url, want string }{
		{"create_refund", "POST", "https://api.example/v1/charges/ch_1/refunds", "create_refund"},
		{"refund", "POST", "https://api.example/v1/charges/ch_1/refunds", "create_refund"},
		{"refund", "POST", "https://api.example/charges?x=/charges/ch_1/refunds", "create_charge"},
		{"create_refund", "POST", "https://api.example/elsewhere", "create_refund"},
		{"create_refund", "POST", "https://api.example/charges", "create_charge"}, // the name now means something else
		{"refund", "POST", "https://api.example/charges/ch_1", ""},
		{"refund", "PUT", "https://api.example/charges/ch_1/refunds", ""},
	} {
		got := ""
		if f := Find(ts, tt.name, tt.method, tt.url); f != nil {
			got = f.Name()
		}
		if got != tt.want {
			t.Errorf("%s %s %s: %q, want %q", tt.name, tt.method, tt.url, got, tt.want)
		}
	}
}

func TestFindPrefersTheLongestPath(t *testing.T) {
	mk := func(name, path string) *Tool { return &Tool{Def: &mcp.Tool{Name: name}, Method: "POST", Path: path} }
	for _, ts := range [][]*Tool{
		{mk("bulk", "/refunds"), mk("one", "/charges/{id}/refunds"), mk("all", "/charges/all/refunds")},
		{mk("all", "/charges/all/refunds"), mk("one", "/charges/{id}/refunds"), mk("bulk", "/refunds")},
	} {
		for url, want := range map[string]string{"http://a/refunds": "bulk", "http://a/v1/charges/ch_1/refunds": "one", "http://a/charges/all/refunds?x=1": "all"} {
			if got := Find(ts, "gone", "POST", url).Name(); got != want {
				t.Errorf("%s: %s, want %s", url, got, want)
			}
		}
	}
}

// The loader leaves some $refs in place: those of a union with a
// discriminator, and of schemas that refer back to themselves.
func TestMarksBehindARefTheLoaderKeeps(t *testing.T) {
	const schemas = `
    Bank: {type: object, required: [kind], properties: {kind: {type: string}, iban: {type: string, x-writgate-sensitive: true}}}
    Card: {type: object, required: [kind], properties: {kind: {type: string}, number: {type: string, x-writgate-sensitive: true}}}
    Method: {oneOf: [{$ref: "#/components/schemas/Bank"}, {$ref: "#/components/schemas/Card"}], discriminator: {propertyName: kind, mapping: {bank: "#/components/schemas/Bank"}}}
    Employee: {type: object, required: [name], properties: {name: {type: string}, salary: {type: string, x-writgate-sensitive: true}, manager: {$ref: "#/components/schemas/Employee"}, secret: {$ref: "#/components/schemas/Loop"}}}
    User: {type: object, properties: {tax_id: {type: string, format: password}, orders: {type: array, items: {$ref: "#/components/schemas/Order"}}}}
    Comment: {type: object, required: [text, replies], properties: {text: {type: string, format: password}, replies: {type: array, items: {$ref: "#/components/schemas/Comment"}}}}
    Order: {type: object, properties: {user: {$ref: "#/components/schemas/User"}}}
    Parent: {type: object, properties: {kind: {type: string}}, discriminator: {propertyName: kind, mapping: {bank: "#/components/schemas/Bank"}}}
    Loop: {type: object, x-writgate-sensitive: true, properties: {next: {$ref: "#/components/schemas/Loop"}}}`
	ref := func(name string) string { return `{$ref: "#/components/schemas/` + name + `"}` }
	for _, version := range []string{"3.0.3", "3.1.0"} {
		for _, tt := range []struct {
			schema string
			want   []string
		}{
			{ref("Method"), []string{"iban", "number"}},
			{`{type: object, properties: {method: ` + ref("Method") + `}}`, []string{"iban", "number"}},
			{`{type: object, properties: {methods: {type: array, items: ` + ref("Method") + `}}}`, []string{"iban", "number"}},
			{ref("Employee"), []string{"salary", "secret"}},
			{`{type: object, properties: {data: {type: array, items: ` + ref("Employee") + `}}}`, []string{"salary", "secret"}},
			{`{type: object, properties: {order: ` + ref("Order") + `}}`, []string{"tax_id"}},
			{ref("Comment"), []string{"text"}},
			{`{type: object, properties: {data: {type: array, items: ` + ref("Comment") + `}}}`, []string{"text"}},
			{ref("Parent"), []string{"iban"}},
			{`{type: object, properties: {loop: ` + ref("Loop") + `}}`, []string{"loop"}},
		} {
			for _, place := range []string{"request", "response"} {
				content := `content: {application/json: {schema: ` + tt.schema + `}}`
				body, answer := `requestBody: {required: true, `+content+`}`, `description: ok`
				if place == "response" {
					body, answer = "x-none: 1", "description: ok, "+content
				}
				doc, err := openapi.Load([]byte("openapi: "+version+"\ninfo: {title: T, version: \"1\"}\ncomponents:\n  schemas:"+schemas+
					"\npaths:\n  /x:\n    post:\n      operationId: x\n      "+body+"\n      responses: {\"200\": {"+answer+"}}\n"), openapi.Options{})
				if err != nil {
					t.Fatal(err)
				}
				ts, warnings, err := Build(doc)
				if err != nil || len(ts) != 1 || len(warnings) != 0 {
					t.Fatalf("%s %s: %v, %v", place, tt.schema, warnings, err)
				}
				for _, name := range tt.want {
					if !ts[0].Sensitive[name] {
						t.Errorf("%s %s %s: %s is not marked: %v", version, place, tt.schema, name, ts[0].Sensitive)
					}
				}
				if ts[0].Sensitive[""] || ts[0].Sensitive["name"] || ts[0].Sensitive["kind"] {
					t.Errorf("%s %s: too much is marked: %v", place, tt.schema, ts[0].Sensitive)
				}
			}
		}
	}
}

func TestASchemaThatRefersBackToItselfIsChecked(t *testing.T) {
	doc, err := openapi.Load([]byte(`openapi: 3.1.0
info: {title: T, version: "1"}
components:
  schemas:
    Node: {type: object, required: [id], properties: {id: {type: integer}, child: {$ref: "#/components/schemas/Node"}}}
paths:
  /x:
    post:
      operationId: x
      requestBody: {required: true, content: {application/json: {schema: {type: object, required: [node], properties: {node: {$ref: "#/components/schemas/Node"}}}}}}
      responses: {"200": {description: ok}}
  /gone:
    post:
      operationId: gone
      requestBody: {required: true, content: {application/json: {schema: {type: object, properties: {a: {oneOf: [{$ref: "#/components/schemas/Node"}], discriminator: {propertyName: id}}}}}}}
      responses: {"200": {description: ok}}
`), openapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	node := func(id any) map[string]any {
		return map[string]any{"node": map[string]any{"id": 1, "child": map[string]any{"id": 2, "child": map[string]any{"id": id}}}}
	}
	if err := ts[0].Input.Validate(node(3)); err != nil {
		t.Error(err)
	}
	if ts[0].Input.Validate(node("three")) == nil {
		t.Error("a wrong value deep inside was accepted")
	}
	if strings.Join(ts[0].Identity, " ") != "node.id" {
		t.Errorf("identity = %v", ts[0].Identity)
	}
}

// Fifty schemas that all refer to each other have more paths through them
// than there is memory.
func TestManySchemasThatReferToEachOther(t *testing.T) {
	var all []string
	const n = 50
	for i := range n {
		var props []string
		for j := range n {
			props = append(props, fmt.Sprintf(`p%d: {$ref: "#/components/schemas/S%d"}`, j, j))
		}
		all = append(all, fmt.Sprintf("    S%d: {type: object, properties: {k%d: {type: string, format: password}, %s}}", i, i, strings.Join(props, ", ")))
	}
	doc, err := openapi.Load([]byte("openapi: 3.1.0\ninfo: {title: T, version: \"1\"}\ncomponents:\n  schemas:\n"+strings.Join(all, "\n")+`
paths:
  /x:
    get:
      operationId: x
      responses: {"200": {description: ok, content: {application/json: {schema: {type: object, properties: {data: {$ref: "#/components/schemas/S0"}}}}}}}
    post:
      operationId: y
      requestBody: {content: {application/json: {schema: {type: object, properties: {data: {$ref: "#/components/schemas/S0"}}}}}}
      responses: {"200": {description: ok}}
`), openapi.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ts, _, err := Build(doc)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
	for i := range n {
		if !ts[0].Sensitive[fmt.Sprintf("k%d", i)] && !ts[0].Sensitive[""] {
			t.Errorf("k%d is not marked", i)
		}
	}
	for range 2 {
		if again, _, _ := Build(doc); again[1].Shape() != ts[1].Shape() {
			t.Fatal("the same spec gave another schema")
		}
	}
}
