package secretscan

import (
	"encoding/json"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxJSONDepth bounds how many times a string holding JSON text is opened
// again. A harness's structured tool output is JSON compacted into a string
// field, which the transcript encodes once more: every layer is an escape
// that can hide a value from a scan of the layer above it.
const maxJSONDepth = 8

// WalkJSON calls visit with every string v holds — keys and values, at any
// depth — and opens each string that is itself JSON text (an object, an
// array, or a quoted string) and walks what it says too, so a value is seen
// as decoded however many encodings stand between it and the bytes.
func WalkJSON(v any, visit func(string)) { walkJSON(v, visit, 0) }

func walkJSON(v any, visit func(string), depth int) {
	switch x := v.(type) {
	case string:
		if x == "" {
			return
		}
		visit(x)
		if depth >= maxJSONDepth {
			return
		}
		if inner, ok := jsonText(x); ok {
			walkJSON(inner, visit, depth+1)
		}
	case []any:
		for _, e := range x {
			walkJSON(e, visit, depth)
		}
	case map[string]any:
		for k, e := range x {
			walkJSON(k, visit, depth)
			walkJSON(e, visit, depth)
		}
	}
}

// jsonText decodes s when it is JSON text that can hide something behind an
// escape: an object, an array, or a quoted string. Text that begins as JSON
// but does not parse — a structured field the lane cut at its bound and
// marked "…[N more bytes]", or any other prefix of JSON — still gives up
// every string literal it holds, decoded as far as it goes: a cut never hides
// what was kept behind an escape.
func jsonText(s string) (any, bool) {
	t := strings.TrimSpace(s)
	if t == "" || !strings.ContainsAny(t[:1], `{["`) || (t[0] == '"' && !strings.Contains(t, `\`)) {
		return nil, false
	}
	var v any
	if json.Unmarshal([]byte(t), &v) == nil {
		return v, true
	}
	if !strings.Contains(t, `\`) {
		return nil, false // no escape: every string in it reads as its bytes
	}
	return jsonStrings(t), true
}

// JSONText is what a scan of JSON text reads as decoded: the value when the
// text is JSON, and when it only begins as JSON (cut, or malformed after a
// point) every string literal in it, as decoded, up to where the text ends.
func JSONText(s string) (any, bool) { return jsonText(s) }

// jsonStrings decodes every string literal in t, which need not be valid or
// complete JSON: a literal the text ends inside is decoded up to the end, and
// an escape it cuts short or does not know is kept as written.
func jsonStrings(t string) []any {
	var out []any
	for i := 0; i < len(t); i++ {
		if t[i] != '"' {
			continue
		}
		var b strings.Builder
		j := i + 1
		for ; j < len(t) && t[j] != '"'; j++ {
			if t[j] != '\\' {
				b.WriteByte(t[j])
				continue
			}
			if j+1 >= len(t) {
				b.WriteByte('\\')
				break
			}
			j++
			switch c := t[j]; c {
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, n := hex4(t[j+1:])
				if n < 4 {
					b.WriteString(t[j-1 : j+1+n]) // cut short: as written
					j += n
					continue
				}
				j += 4
				if utf16.IsSurrogate(r) && strings.HasPrefix(t[j+1:], `\u`) {
					if r2, n2 := hex4(t[j+3:]); n2 == 4 {
						if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
							r = d
							j += 6
						}
					}
				}
				b.WriteRune(r)
			default:
				b.WriteByte(c) // \" \\ \/ and any escape JSON does not define
			}
		}
		if b.Len() > 0 {
			out = append(out, b.String())
		}
		i = j
	}
	return out
}

// hex4 reads up to four hex digits at the start of s: the rune they spell
// and how many there were.
func hex4(s string) (rune, int) {
	var r rune
	n := 0
	for ; n < 4 && n < len(s); n++ {
		c := s[n]
		switch {
		case '0' <= c && c <= '9':
			r = r<<4 | rune(c-'0')
		case 'a' <= c && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case 'A' <= c && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return r, n
		}
	}
	return r, n
}

// ScanText scans text as it reads and, when text is JSON — a tool's
// structured input or output, recorded as compact JSON — every string it
// holds as decoded, recursively. Findings are those of the bytes first,
// then any rule a decoded string adds; a rule is reported once.
func (s *Scanner) ScanText(path, text string) []Finding {
	out := s.Scan(path, []byte(text))
	seen := map[string]bool{}
	for _, f := range out {
		seen[f.Rule] = true
	}
	inner, ok := jsonText(text)
	if !ok {
		return out
	}
	WalkJSON(inner, func(v string) {
		if strings.Contains(text, v) {
			return // verbatim in the text already scanned
		}
		for _, f := range s.Scan(path, []byte(v)) {
			if !seen[f.Rule] {
				seen[f.Rule] = true
				out = append(out, Finding{Path: path, Line: 1, Col: 1, Rule: f.Rule})
			}
		}
	})
	return out
}
