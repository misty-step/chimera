package capsule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"chimera/pkg/secretscan"
)

// JSON hides a value behind its escapes: a secret holding a backslash, a
// quote, or (under HTML-safe encoders) an ampersand does not appear in the
// bytes as it reads. The gate scans every JSON string as decoded, in a
// transcript line and in a whole JSON member alike.
func TestM3_2_GateReadsJSONStringsAsDecoded(t *testing.T) {
	secrets := []string{`pa55\word-9931-xyz`, `say "friend"-4477-enter`, "hunter2&pepper<salt>9931"}
	var terms []secretscan.Term
	for _, s := range secrets {
		terms = append(terms, secretscan.Term{Value: s, Rule: secretscan.RuleConfiguredSecret})
	}
	gate := secretscan.New(terms)
	pack := func(members map[string][]byte) *Local {
		t.Helper()
		dir := t.TempDir()
		for name, data := range members {
			p := filepath.Join(dir, filepath.FromSlash(name))
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Pack(dir, Meta{Intent: "folio:" + strings.Repeat("9", 64), Checkpoint: "ckpt_01HF7YAT02R6VD6GGABK0CNJ1E"}); err != nil {
			t.Fatal(err)
		}
		l, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, secret := range secrets {
		// A transcript record whose tool output holds the secret, as json.Marshal
		// writes it (HTML-escaped) — line 2 of the transcript.
		record, _ := json.Marshal(map[string]string{"event": "tool", "output": "TOKEN=" + secret})
		transcript := []byte(`{"event":"start"}` + "\n" + string(record) + "\n")
		if strings.Contains(string(transcript), secret) {
			t.Fatalf("%q survives encoding; the case proves nothing", secret)
		}
		findings := Gate(pack(map[string][]byte{MemberTranscript: Zstd(transcript)}), gate)
		if len(findings) != 1 || findings[0].Path != MemberTranscript || findings[0].Line != 2 || findings[0].Rule != secretscan.RuleConfiguredSecret {
			t.Errorf("transcript %q: %+v", secret, findings)
		}
		// A pretty-printed JSON member: verdict evidence.
		verdicts, _ := json.MarshalIndent([]Verdict{{ID: "[M3-2]", Criterion: "c", Evidence: "exit 1: " + secret}}, "", "  ")
		findings = Gate(pack(map[string][]byte{MemberVerdicts: verdicts}), gate)
		if len(findings) != 1 || findings[0].Path != MemberVerdicts || findings[0].Rule != secretscan.RuleConfiguredSecret {
			t.Errorf("verdicts %q: %+v", secret, findings)
		}
	}
	// A value that appears verbatim is one finding, at its place, as before.
	plain, _ := json.Marshal(map[string]string{"event": "output", "line": `C:\tmp says ` + "ghp_" + strings.Repeat("a1B2c3", 6)})
	findings := Gate(pack(map[string][]byte{MemberTranscript: Zstd(append(plain, '\n'))}), gate)
	if len(findings) != 1 || findings[0].Rule != secretscan.RuleForgeToken || findings[0].Col == 1 {
		t.Fatalf("%+v", findings)
	}
	// Escapes with nothing behind them are not findings.
	clean, _ := json.Marshal(map[string]string{"event": "output", "line": `a "quoted" path C:\tmp & more`})
	if findings := Gate(pack(map[string][]byte{MemberTranscript: Zstd(append(clean, '\n'))}), gate); len(findings) != 0 {
		t.Fatalf("%+v", findings)
	}
}
