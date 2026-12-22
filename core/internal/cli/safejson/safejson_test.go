package safejson

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"unicode"
)

// Every character must decode to itself, and none may print raw unless it is
// printable or the indentation's line feed.
func TestEscapeKeepsEveryValueAndPrintsNothingHidden(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue // no character: a string cannot hold it
		}
		value := map[string]string{"k" + string(r): "v" + string(r) + "w"}
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		escaped := Escape(encoded)
		var decoded map[string]string
		if err := json.Unmarshal(escaped, &decoded); err != nil || !reflect.DeepEqual(decoded, value) {
			t.Fatalf("%U: %q decodes to %q (%v), want %q", r, escaped, decoded, err, value)
		}
		for _, c := range string(escaped) {
			if c != '\n' && !strconv.IsPrint(c) {
				t.Fatalf("%U: the output holds %U raw: %q", r, c, escaped)
			}
		}
	}
}

func TestEscapeSpelling(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"ASCII is untouched":          {"{\n  \"a\": \"b\\n\\u001b\"\n}", "{\n  \"a\": \"b\\n\\u001b\"\n}"},
		"letters and symbols stay":    {`"платёж — 支払い 💸"`, `"платёж — 支払い 💸"`},
		"DEL":                         {"\"a\x7fb\"", `"a\u007fb"`},
		"C1 control":                  {"\"\u009b2J\"", `"\u009b2J"`},
		"direction override":          {"\"\u202e\"", `"\u202e"`},
		"tag character above U+FFFF":  {"\"\U000e0041\"", `"\udb40\udc41"`},
		"last character of Unicode":   {"\"\U0010ffff\"", `"\udbff\udfff"`},
		"an escaped backslash before": {"\"\\\\\u009b\"", `"\\\u009b"`},
		"a byte that is not UTF-8":    {"\"a\xffb\"", `"a\ufffdb"`},
	} {
		if got := string(Escape([]byte(tc.in))); got != tc.want {
			t.Errorf("%s: Escape(%q) = %q, want %q", name, tc.in, got, tc.want)
		}
	}
}
