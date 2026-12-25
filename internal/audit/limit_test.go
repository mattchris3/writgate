package audit

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLimitArguments(t *testing.T) {
	small := json.RawMessage(`{"charge_id":"ch_1"}`)
	if got := LimitArguments(small); string(got) != string(small) {
		t.Errorf("small arguments changed: %s", got)
	}

	big := strings.Repeat("A", 1<<20)
	many := map[string]int{}
	for i := range 50_000 {
		many[fmt.Sprintf("field_%d", i)] = i
	}
	for name, v := range map[string]any{
		"one big value":    map[string]any{"charge_id": "ch_1", "note": big},
		"a big nested one": map[string]any{"charge_id": "ch_1", "body": map[string]any{"note": big}},
		"many fields":      many,
		"a big field name": map[string]any{big: 1},
		"not an object":    big,
	} {
		raw, _ := json.Marshal(v)
		got := LimitArguments(raw)
		if len(got) > MaxArguments || !json.Valid(got) || !strings.Contains(string(got), cutPrefix) {
			t.Errorf("%s: %d bytes: %.120s", name, len(got), got)
		}
		if strings.Contains(string(raw), "ch_1") {
			var fields map[string]json.RawMessage
			if json.Unmarshal(got, &fields) != nil || string(fields["charge_id"]) != `"ch_1"` || IsCut(fields["charge_id"]) {
				t.Errorf("%s: the id was lost: %.120s", name, got)
			}
		}
	}
	// Two different long values stay different.
	a, _ := json.Marshal(map[string]string{"note": big})
	b, _ := json.Marshal(map[string]string{"note": big + "B"})
	if string(LimitArguments(a)) == string(LimitArguments(b)) {
		t.Error("two different values were logged alike")
	}
}

func TestShorten(t *testing.T) {
	if got := Shorten("abc", 3); got != "abc" {
		t.Errorf("got %q", got)
	}
	got := Shorten(strings.Repeat("é", 100), 20)
	if len(got) > 20 || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("got %q", got)
	}
}
