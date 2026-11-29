package secretscan

import (
	"encoding/json"
	"strings"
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
// escape: an object, an array, or a quoted string.
func jsonText(s string) (any, bool) {
	t := strings.TrimSpace(s)
	if t == "" || !strings.ContainsAny(t[:1], `{["`) || (t[0] == '"' && !strings.Contains(t, `\`)) {
		return nil, false
	}
	var v any
	if json.Unmarshal([]byte(t), &v) != nil {
		return nil, false
	}
	return v, true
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
