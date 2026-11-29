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

// A tool's structured output is a JSON object compacted into a string field
// that the transcript encodes again: the gate opens every string that is JSON
// text and reads what it says, however deep, so a value holding backslashes
// two encodings down is still found.
func TestM3_2_GateReadsStructuredToolOutputRecursively(t *testing.T) {
	secret := `pa55\vault\word-9931-xyz`
	gate := secretscan.New([]secretscan.Term{{Value: secret, Rule: secretscan.RuleDenylistTerm}})
	inner, _ := json.Marshal(map[string]any{"env": map[string]any{"SECRET": secret, "list": []any{1, "x"}}, "ok": true})
	twice, _ := json.Marshal(string(inner)) // a string output that is itself JSON text of JSON text
	for name, output := range map[string]string{"object": string(inner), "string-of-object": string(twice)} {
		record, _ := json.Marshal(map[string]any{"event": "tool", "name": "vault", "output": output})
		transcript := []byte(`{"event":"start"}` + "\n" + string(record) + "\n")
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, MemberTranscript), Zstd(transcript), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Pack(dir, Meta{Intent: "folio:" + strings.Repeat("9", 64), Checkpoint: "ckpt_01HF7YAT02R6VD6GGABK0CNJ1E"}); err != nil {
			t.Fatal(err)
		}
		l, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		findings := Gate(l, gate)
		if len(findings) != 1 || findings[0].Path != MemberTranscript || findings[0].Line != 2 || findings[0].Rule != secretscan.RuleDenylistTerm {
			t.Errorf("%s: %+v", name, findings)
		}
	}
}

// A Sealer seals what Pack seals: the same members, written ahead and one of
// them extended in place, give the same capsule.json and address.
func TestM3_2_SealerEqualsPack(t *testing.T) {
	meta := Meta{Intent: "folio:" + strings.Repeat("9", 64), Checkpoint: "ckpt_01HF7YAT02R6VD6GGABK0CNJ1E", Repo: "acme/widget", Tags: []string{"k:1"}}
	sealed := t.TempDir()
	s := NewSealer(sealed)
	head, tail := Zstd([]byte(`{"seq":1,"event":"start"}`+"\n")), Zstd([]byte(`{"seq":2,"event":"end"}`+"\n"))
	for _, err := range []error{s.Write(MemberTranscript, head), s.Write("proof/harness.log", []byte("fixed\n")), s.Append(MemberTranscript, tail), s.Write(MemberMetrics, []byte("{}\n"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	addr, err := s.Seal(meta)
	if err != nil {
		t.Fatal(err)
	}
	packed := t.TempDir()
	for name, data := range map[string][]byte{MemberTranscript: append(append([]byte{}, head...), tail...), "proof/harness.log": []byte("fixed\n"), MemberMetrics: []byte("{}\n")} {
		p := filepath.Join(packed, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, data, 0o644)
	}
	want, err := Pack(packed, meta)
	if err != nil || addr != want {
		t.Fatalf("sealer %s, pack %s (%v)", addr, want, err)
	}
	l, err := Load(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := Unzstd(l.Members[MemberTranscript]); err != nil || string(text) != `{"seq":1,"event":"start"}`+"\n"+`{"seq":2,"event":"end"}`+"\n" {
		t.Fatalf("two frames read as %q (%v)", text, err)
	}
	if err := s.Write("../escape", nil); err == nil {
		t.Fatal("a member path outside the capsule was accepted")
	}
}

// capsule.json is JSON too: a tag (or any field) whose escapes hide a value
// from the bytes is read as decoded, so the manifest cannot carry what a
// member could not. The repo field keeps its tenant exemption, decoded or not.
func TestM3_2_GateReadsTheManifestAsDecoded(t *testing.T) {
	secret := `zq9\Hidden7tok-4471`
	gate := secretscan.New([]secretscan.Term{
		{Value: secret, Rule: secretscan.RuleConfiguredSecret},
		{Value: `acme\widget`, Rule: secretscan.RuleTenantTerm},
	})
	pack := func(meta Meta) *Local {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, MemberDiff), []byte("diff\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		meta.Intent, meta.Checkpoint = "folio:"+strings.Repeat("9", 64), "ckpt_01HF7YAT02R6VD6GGABK0CNJ1E"
		if _, err := Pack(dir, meta); err != nil {
			t.Fatal(err)
		}
		l, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := pack(Meta{Tags: []string{"note:" + secret}})
	if strings.Contains(string(l.Raw), secret) {
		t.Fatal("the secret survives encoding; the case proves nothing")
	}
	if f := Gate(l, gate); len(f) != 1 || f[0].Path != ManifestName || f[0].Line != 1 || f[0].Rule != secretscan.RuleConfiguredSecret {
		t.Fatalf("tag: %+v", f)
	}
	// The repo field names a tenant repository by definition: exempt from
	// tenant terms as decoded as it is as bytes, and from nothing else.
	if f := Gate(pack(Meta{Repo: `acme\widget`}), gate); len(f) != 0 {
		t.Fatalf("repo: %+v", f)
	}
	if f := Gate(pack(Meta{Repo: `acme\widget`, Tags: []string{`acme\widget`}}), gate); len(f) != 1 || f[0].Rule != secretscan.RuleTenantTerm {
		t.Fatalf("tenant term outside the repo field: %+v", f)
	}
	if f := Gate(pack(Meta{Repo: secret}), gate); len(f) != 1 || f[0].Rule != secretscan.RuleConfiguredSecret {
		t.Fatalf("secret in the repo field: %+v", f)
	}
}
