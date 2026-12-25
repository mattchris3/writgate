package audit

import (
	"fmt"
	"strings"
	"testing"
	"time"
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

func TestSecretsAreRemovedFromFieldNamesAndEncodedForms(t *testing.T) {
	r := NewRedactor(sensitive)
	if _, ok := r.JSON("arguments", []byte(`{"pin":"p@ss/word 1"}`)); !ok {
		t.Fatal("not JSON")
	}
	r.TakePaths()
	got, _ := r.JSON("response.body", []byte(`{"errors":{"p@ss/word 1":{"note":"p@ss/word 1"},"[redacted]":2},"next":"/x?pin=p%40ss%2Fword+1","last":"/x?q=p%40ss%2Fword+1"}`))
	want := `{"errors":{"[redacted]":2,"[redacted] (2)":{"note":"[redacted]"}},"last":"/x?q=[redacted]","next":"[redacted]"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	paths := strings.Join(r.TakePaths(), " ")
	if strings.Contains(paths, "p@ss") || !strings.Contains(paths, "response.body.errors") {
		t.Errorf("paths = %q", paths)
	}
}

func TestAWholeBodyCanBeMarked(t *testing.T) {
	res := NewRedactor(map[string]bool{"": true}).Response(200, []byte(`"one-time-token"`), false)
	if string(res.Body) != `"[redacted]"` || res.Status != 200 {
		t.Errorf("res = %+v", res)
	}
}

// Some replies name a marked field but can't be read as one JSON value, so
// nothing says where the secret ends.
func TestAMarkedFieldInAnUnreadableReplyIsWithheld(t *testing.T) {
	for _, body := range []string{
		`{"pin":"8642-9753"}` + "\n" + `{"pin":"8642-9753"}`,
		`{"pin":"8642-9753","x":NaN}`,
		`data: {"PIN":"8642-9753"}`,
		`{"pin":"8642-97`,
	} {
		res := NewRedactor(sensitive).Response(200, []byte(body), false)
		if strings.Contains(string(res.Body)+res.BodyText, "8642") || !strings.HasPrefix(res.BodyText, "[not logged") {
			t.Errorf("%s: %+v", body, res)
		}
	}
	res := NewRedactor(sensitive).Response(200, []byte("\ufeff"+`{"pin":"8642-9753","id":1}`), false)
	if string(res.Body) != `{"id":1,"pin":"[redacted]"}` {
		t.Errorf("after a byte-order mark: %+v", res)
	}
}

func TestAMarkedValueInOtherClothes(t *testing.T) {
	for name, tt := range map[string][2]string{ // the arguments, the reply
		"JSON held as text":      {`{}`, `{"payload":"{\"card_number\":\"4111111111111111\",\"id\":7}"}`},
		"JSON in JSON in JSON":   {`{}`, `{"a":"{\"b\":\"{\\\"card_number\\\":4111111111111111}\"}"}`},
		"JSON inside a sentence": {`{}`, `{"error":"rejected {\"card_number\": \"4111111111111111\"} as invalid"}`},
		"other capitals":         {`{}`, `{"Card_Number":"4111111111111111"}`},
		"a number with a point":  {`{"card_number":4111111111111111.0}`, `{"error":"4111111111111111 declined","n":4111111111111111}`},
		"a number with an e":     {`{"card_number":4.111111111111111e15}`, `{"error":"4111111111111111 declined"}`},
		"digits nobody needs":    {`{"card_number":"4111111111111111"}`, `{"n":41.111111111111110e+14}`},
		"text back as a number":  {`{"card_number":"4111111111111111"}`, `{"n":4.111111111111111e+15,"e":"got 4.111111111111111e+15"}`},
	} {
		r := NewRedactor(sensitive)
		args, ok := r.JSON("arguments", []byte(tt[0]))
		res := r.Response(200, []byte(tt[1]), false)
		if got := string(args) + string(res.Body) + res.BodyText; !ok || strings.Contains(got, "111111") || len(r.TakePaths()) == 0 {
			t.Errorf("%s: %s", name, got)
		}
	}
	// Ordinary text that names a field stays.
	res := NewRedactor(sensitive).Response(400, []byte(`{"error":"\"pin\" is required","x":"{\"id\":1}"}`), false)
	if want := `{"error":"\"pin\" is required","x":"{\"id\":1}"}`; string(res.Body) != want {
		t.Errorf("got %s", res.Body)
	}
}

func TestManyMarkedValuesAreQuick(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := range 20000 {
		fmt.Fprintf(&b, `{"card_number":"41111111%08d","name":"a%%20b"},`, i)
	}
	b.WriteString(`{}]}`)
	start := time.Now()
	NewRedactor(sensitive).Response(200, []byte(b.String()), false)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
}

// A marked value can come back written another way, or in text that isn't
// JSON.
func TestAMarkedValueInAnotherForm(t *testing.T) {
	fields := map[string]bool{"account": true, "n\u00famero": true}
	for args, replies := range map[string][]string{
		`{"account":"0012345678"}`:           {`{"to":12345678}`, `{"to":"account no 12345678"}`, `{"to":12345678.0}`},
		`{"account":"1234567.80"}`:           {`{"to":1234567.8}`, `{"to":"paid 1234567.8 out"}`},
		`{"account":1234567.80}`:             {`{"to":"paid 1234567.8 out"}`, `{"to":"1234567.800"}`},
		`{"account":4111111111111111}`:       {`{"to":"4.111111111111111E15"}`, `{"to":"x 4111111111111111.00 y"}`},
		`{"account":-12345678.5}`:            {`{"to":-12345678.50}`, `{"to":"12345678.50"}`},
		`{"note":"nothing marked in there"}`: {`{"to":"{\"n\\u00famero\":\"98765432\"}"}`, `{"to":"account=98765432"}`, `{"to":"card[account]=98765432"}`, `{"to":"card%5Baccount%5D%3D98765432"}`, `{"to":"{'account': 98765432}"}`, `{"to":"<account>98765432</account>"}`, `account=98765432`},
	} {
		for _, reply := range replies {
			r := NewRedactor(fields)
			r.JSON("arguments", []byte(args))
			res := r.Response(200, []byte(reply), false)
			got := string(res.Body) + res.BodyText
			for _, left := range []string{"12345678", "1234567.8", "4.1111", "41111", "98765432"} {
				if strings.Contains(got, left) {
					t.Errorf("%s, then %s: logged %s", args, reply, got)
				}
			}
		}
	}
	// What only looks alike stays.
	r := NewRedactor(fields)
	r.JSON("arguments", []byte(`{"account":"0012345678"}`))
	if got, _ := r.JSON("response.body", []byte(`{"a":87654321,"b":"1234567","c":"my accounts: 3"}`)); string(got) != `{"a":87654321,"b":"1234567","c":"my accounts: 3"}` {
		t.Errorf("got %s", got)
	}
}

func TestTheListOfMaskedPlacesHasALimit(t *testing.T) {
	r := NewRedactor(sensitive)
	start := time.Now()
	r.Response(200, []byte("["+strings.Repeat(`{"pin":"1"},`, 50_000)+`{"pin":"1"}]`), false)
	paths := r.TakePaths()
	if len(paths) != MaxPaths+1 || paths[MaxPaths] != "and 49901 more" {
		t.Errorf("%d paths, ending with %q", len(paths), paths[len(paths)-1])
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("it took %s", took)
	}
	r.Mark("x")
	if got := r.TakePaths(); len(got) != 1 {
		t.Errorf("the next record's list = %v", got)
	}
}
