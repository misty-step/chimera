package secretscan

import (
	"encoding/json"
	"strings"
	"testing"
)

// A structured field the lane cut at its bound is a JSON prefix with a mark,
// not JSON. Every string literal it holds is still read as decoded — whole
// ones, the one the cut runs through, and through every escape JSON defines —
// so a cut never hides what was kept behind an escape.
func TestM3_3_CutJSONIsReadAsDecodedUpToTheCut(t *testing.T) {
	core := "acme" + gen(t, 4)
	term := `pa55\` + core + `\word`
	s := New([]Term{{Value: term, Rule: RuleDenylistTerm}})
	enc, _ := json.Marshal(term) // "pa55\\…\\word"
	quoted := string(enc)
	bs := `\` + "u005"
	unicode := `"pa55` + bs + "c" + core + bs + "Cword\"" // the same canary in \u escapes
	pad := strings.Repeat("x", 17000)
	for name, text := range map[string]string{
		"cut after the canary":      `{"env":{"SECRET":` + quoted + `},"pad":"` + pad[:100] + `…[17000 more bytes]`,
		"cut in the canary's value": `{"env":{"SECRET":` + strings.TrimSuffix(quoted, `"`) + ` ` + pad[:100] + `…[17000 more bytes]`,
		"unicode escapes":           `[{"k":` + unicode + `},"` + pad[:50],
		"cut inside an array":       `[` + quoted + `,"\t\n\"\/\b\f\r`,
		"nested once more":          `{"output":"{\"SECRET\":` + strings.ReplaceAll(strings.ReplaceAll(quoted, `\`, `\\`), `"`, `\"`) + `,\"pad\":\"` + pad[:20],
	} {
		if json.Valid([]byte(text)) {
			t.Fatalf("%s: fixture is valid JSON", name)
		}
		if has(s.Scan("", []byte(text)), RuleDenylistTerm) {
			t.Fatalf("%s: the bytes alone already match; the fixture hides nothing", name)
		}
		if fs := s.ScanText("", text); !has(fs, RuleDenylistTerm) {
			t.Fatalf("%s: got %v", name, fs)
		}
	}
	// An escape the cut leaves short is kept as written; nothing panics.
	u := `\` + "u" // a JSON \u escape, spelled so no tool decodes it first
	for _, text := range []string{`{"a":"\`, `{"a":"` + u + "00", `{"a":"` + u + "d83d" + u, `["` + u + "d83d" + u + "de00", `{"a`, `[`, `{"\`} {
		s.ScanText("", text)
	}
	// Cut JSON with no escape reads as its bytes and is not opened.
	if _, ok := jsonText(`{"a":"b","c":"d`); ok {
		t.Fatal("cut JSON without an escape was opened")
	}
	// Surrogate pairs decode to their rune.
	if v, ok := jsonText(`["` + u + "d83d" + u + "de00 " + u + "00e9"); !ok || v.([]any)[0] != "\U0001F600 \u00e9" {
		t.Fatalf("got %v", v)
	}
}

func has(fs []Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
