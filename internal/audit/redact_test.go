package audit

import (
	"strings"
	"testing"
	"unicode/utf8"
)

var sensitive = map[string]bool{"card_number": true, "cvv": true, "pin": true}

func TestMarkedFieldsAreMaskedAtAnyDepth(t *testing.T) {
	r := NewRedactor(sensitive)
	got, ok := r.JSON("arguments", []byte(`{"holder":"A Customer","card_number":"4242424242424242","billing":{"cvv":"123","postcode":"N1"},"cards":[{"pin":"0000"}]}`))
	if !ok {
		t.Fatal("not JSON")
	}
	want := `{"billing":{"cvv":"[redacted]","postcode":"N1"},"card_number":"[redacted]","cards":[{"pin":"[redacted]"}],"holder":"A Customer"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	paths := strings.Join(r.TakePaths(), " ")
	if paths != "arguments.billing.cvv arguments.card_number arguments.cards[0].pin" {
		t.Errorf("paths = %q", paths)
	}
	if r.TakePaths() != nil {
		t.Error("TakePaths didn't reset")
	}
}

func TestAMaskedValueIsRemovedWhereverElseItAppears(t *testing.T) {
	r := NewRedactor(sensitive, "sk_live_abcdefgh")
	if _, ok := r.JSON("arguments", []byte(`{"card_number":"4242424242424242","note":"card 4242424242424242 please"}`)); !ok {
		t.Fatal("not JSON")
	}
	r.TakePaths()
	got, _ := r.JSON("response.body", []byte(`{"error":"card 4242424242424242 declined","n":4242424242424242,"key":"Bearer sk_live_abcdefgh"}`))
	want := `{"error":"card [redacted] declined","key":"Bearer [redacted]","n":"[redacted]"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if text := r.Text("error", `Post "http://x/4242424242424242": refused`); text != `Post "http://x/[redacted]": refused` {
		t.Errorf("Text = %q", text)
	}
	if paths := strings.Join(r.TakePaths(), " "); paths != "response.body.error response.body.key response.body.n error" {
		t.Errorf("paths = %q", paths)
	}
}

// A short value is masked in its own field but not searched for: replacing
// every "123" would wreck amounts, ids and times.
func TestShortValuesAreOnlyMaskedInPlace(t *testing.T) {
	r := NewRedactor(sensitive)
	got, _ := r.JSON("arguments", []byte(`{"cvv":"123","amount":1234,"id":"ch_123"}`))
	if string(got) != `{"amount":1234,"cvv":"[redacted]","id":"ch_123"}` {
		t.Errorf("got %s", got)
	}
}

func TestNumbersAreCopiedExactly(t *testing.T) {
	in := `{"amount":12345678901234567890,"rate":0.10,"small":1e-7}`
	got, ok := NewRedactor(nil).JSON("arguments", []byte(in))
	if !ok || string(got) != in {
		t.Errorf("got %s, want %s", got, in)
	}
}

func TestNotJSON(t *testing.T) {
	for _, in := range []string{``, `{"a":1} trailing`, `{"a":`, `plain text`} {
		if _, ok := NewRedactor(nil).JSON("arguments", []byte(in)); ok {
			t.Errorf("%q was accepted as JSON", in)
		}
	}
}

func TestResponse(t *testing.T) {
	r := NewRedactor(sensitive)
	_, _ = r.JSON("arguments", []byte(`{"card_number":"4242424242424242"}`))

	t.Run("JSON that fits", func(t *testing.T) {
		res := r.Response(200, []byte(`{"id":"re_1", "card_number":"4242424242424242"}`), false)
		if string(res.Body) != `{"card_number":"[redacted]","id":"re_1"}` || res.BodyText != "" || res.Truncated || res.Bytes != 47 {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("no body", func(t *testing.T) {
		res := r.Response(204, nil, false)
		if res.Body != nil || res.BodyText != "" || res.Truncated || res.Status != 204 {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("text", func(t *testing.T) {
		res := r.Response(502, []byte("<html>bad gateway for 4242424242424242</html>"), false)
		if res.BodyText != "<html>bad gateway for [redacted]</html>" || res.Body != nil {
			t.Errorf("res = %+v", res)
		}
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		res := r.Response(200, []byte("caf\xe9"), false)
		if res.BodyText != "caf�" {
			t.Errorf("BodyText = %q", res.BodyText)
		}
	})
	t.Run("JSON too large is cut after redaction", func(t *testing.T) {
		// The secret sits across the 16 KB mark: cutting before redacting
		// would leave its first half in the record.
		body := `{"card_number":"4242424242424242","pad":"` + strings.Repeat("é", MaxBody/2-27) + `4242424242424242` + strings.Repeat("x", 100) + `"}`
		res := r.Response(200, []byte(body), false)
		if res.Body != nil || !res.Truncated || len(res.BodyText) > MaxBody || !utf8.ValidString(res.BodyText) {
			t.Fatalf("truncated = %v, len = %d", res.Truncated, len(res.BodyText))
		}
		if strings.Contains(res.BodyText, "4242") || res.Bytes != len(body) {
			t.Errorf("the cut body still holds part of the secret, or bytes is wrong (%d)", res.Bytes)
		}
	})
	t.Run("already cut when read", func(t *testing.T) {
		res := r.Response(200, []byte(`{"id":"re_1","x":"4242424242424242`), true)
		if !res.Truncated || res.Body != nil || strings.Contains(res.BodyText, "4242") {
			t.Errorf("res = %+v", res)
		}
	})
}
