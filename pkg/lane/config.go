package lane

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"chimera/pkg/capsule"
)

var refName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)

func validPolicy(p string) bool { return p == "" || p == "none" || p == "push" || p == "push+pull" }

func Defaults(lc capsule.LaneConfig) capsule.LaneConfig {
	if lc.ContextPolicy == "" {
		lc.ContextPolicy = "none"
	}
	if lc.Reasoning != "" {
		lc.Effort = lc.Reasoning
	}
	if len(lc.Skills) > 0 {
		lc.Skill = lc.Skills[0]
	}
	if lc.Sandbox != nil && lc.Sandbox.Runner != "" {
		lc.Runner = lc.Sandbox.Runner
	}
	if lc.Runner == "" {
		lc.Runner = "local"
	}
	return lc
}

func family(lc capsule.LaneConfig) string {
	if lc.ModelFamily != "" {
		return strings.ToLower(strings.TrimSpace(lc.ModelFamily))
	}
	f := strings.FieldsFunc(strings.ToLower(lc.Model), func(r rune) bool { return strings.ContainsRune("-/:._", r) })
	if len(f) == 0 {
		return ""
	}
	return strings.TrimSpace(f[0])
}

// ExternalVerifier reports whether the verifier is handed off instead of run.
func ExternalVerifier(lc capsule.LaneConfig) bool {
	v := lc.Verifier
	return v != nil && (v.Runner == "external" || v.Harness == "external" ||
		(v.Sandbox != nil && v.Sandbox.Runner == "external"))
}

func Validate(lc capsule.LaneConfig) error {
	if lc.Harness == "" || !validPolicy(lc.ContextPolicy) {
		return fmt.Errorf("lane requires a harness and a valid context_policy")
	}
	for _, m := range lc.MCPs {
		u, err := url.Parse(m.URL)
		if !refName.MatchString(m.Name) || (m.Command == "") == (m.URL == "") ||
			(m.URL != "" && (err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https"))) {
			return fmt.Errorf("invalid MCP: expected a name and one command or credential-free HTTP URL")
		}
		for k, v := range m.EnvRefs {
			if !refName.MatchString(k) || !refName.MatchString(v) {
				return fmt.Errorf("MCP env_refs must be names")
			}
		}
	}
	if s := lc.Sandbox; s != nil {
		if s.TTLSec < 0 || int64(s.TTLSec) > int64((1<<63-1)/time.Second) || (s.Environment != "" && !refName.MatchString(s.Environment)) {
			return fmt.Errorf("invalid sandbox environment or ttl_sec")
		}
		for _, ref := range s.Creds {
			if !refName.MatchString(ref) {
				return fmt.Errorf("sandbox creds must be named references")
			}
		}
	}
	if ExternalVerifier(lc) {
		v := lc.Verifier
		if !v.CrossFamily || strings.TrimSpace(lc.ModelFamily) == "" || strings.TrimSpace(v.ModelFamily) == "" || family(lc) == family(v.LaneConfig) {
			return fmt.Errorf("external verifier requires cross_family: true and explicit, different model families")
		}
		if v.Command != "" || v.Verifier != nil || len(v.Fallbacks) != 0 || v.Sandbox != nil ||
			(v.Runner != "" && v.Runner != "external") || !validPolicy(v.ContextPolicy) {
			return fmt.Errorf("external verifier must be terminal and cannot provision a sandbox or run a command")
		}
		return nil
	}
	if v := lc.Verifier; v != nil && v.Command == "" {
		if v.CrossFamily && (family(lc) == "" || family(v.LaneConfig) == "" || family(lc) == family(v.LaneConfig)) {
			return fmt.Errorf("cross_family verifier requires a different model family")
		}
		return Validate(v.LaneConfig)
	}
	return nil
}

// ConfigureRunner translates structured provisioning into adapter settings.
// Local worktrees cannot enforce a network or credential boundary.
func ConfigureRunner(r Runner, s *capsule.Sandbox) (Runner, error) {
	if s == nil {
		return r, nil
	}
	switch b := r.(type) {
	case Boat:
		switch s.NetworkPolicy {
		case "", "environment", "open", "deny":
		default:
			return nil, fmt.Errorf("unsupported network policy for remote runner")
		}
		if len(s.Creds) == 0 || s.Environment != "" {
			b.sandbox = s
			return b, nil
		}
	case Local:
		if s.Environment == "" && len(s.Creds) == 0 && (s.NetworkPolicy == "" || s.NetworkPolicy == "open") {
			return r, nil
		}
	}
	return nil, fmt.Errorf("runner cannot provision the requested environment, credential references or network policy")
}

var errRetryHarness = fmt.Errorf("harness reported quota or refusal")

func prepareAgent(ctx context.Context, ws Workspace, spec Spec, lc capsule.LaneConfig, checkpoint, prefix, runnerName string) (vars, []string, string, error) {
	prompt := strings.TrimSpace(lc.Prompt + "\n\n" + spec.Brief)
	v := vars{PromptFile: ws.OutDir() + "/" + prefix + "prompt.md", LaneFile: ws.OutDir() + "/" + prefix + "lane.json",
		OutDir: ws.OutDir(), Workspace: ws.Dir(), Model: lc.Model, Effort: lc.Effort, Reasoning: lc.Effort,
		Tools: lc.Tools, Skill: lc.Skill, Prompt: lc.Prompt, SystemPrompt: lc.SystemPrompt, ContextPolicy: lc.ContextPolicy,
		Intent: spec.Intent, Checkpoint: checkpoint, Brief: spec.Brief, Harness: lc.Harness, RunnerName: runnerName}
	v.SystemPromptFile = ws.OutDir() + "/" + prefix + "system.md"
	v.MCPConfigFile = ws.OutDir() + "/" + prefix + "mcp.json"
	v.SkillsDir = ws.OutDir() + "/" + prefix + "skills"
	v.ProofDir = ws.OutDir() + "/" + ProofDir
	mcps, err := capsule.Canonical(append([]capsule.MCP{}, lc.MCPs...))
	if err != nil {
		return v, nil, "", err
	}
	skills, err := capsule.Canonical(append([]string{}, lc.Skills...))
	if err != nil {
		return v, nil, "", err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{prefix + "system.md", []byte(lc.SystemPrompt)},
		{prefix + "mcp.json", mcps},
		{prefix + "skills/manifest.json", skills},
	} {
		if err := ws.Put(ctx, f.name, f.data); err != nil {
			return v, nil, "", err
		}
	}
	raw, err := capsule.Canonical(lc)
	if err != nil {
		return v, nil, "", err
	}
	if err := ws.Put(ctx, prefix+"lane.json", raw); err != nil {
		return v, nil, "", err
	}
	if err := ws.Put(ctx, prefix+"prompt.md", []byte(prompt+"\n")); err != nil {
		return v, nil, "", err
	}
	env := append([]string{
		"CHIMERA_OUT=" + ws.OutDir(), "CHIMERA_PROMPT_FILE=" + v.PromptFile, "CHIMERA_LANE_FILE=" + v.LaneFile,
		"CHIMERA_INTENT=" + v.Intent, "CHIMERA_CHECKPOINT=" + checkpoint, "CHIMERA_MODEL=" + v.Model,
		"CHIMERA_EFFORT=" + v.Effort, "CHIMERA_REASONING=" + v.Reasoning, "CHIMERA_CONTEXT_POLICY=" + v.ContextPolicy,
		"CHIMERA_TRACE_FILE=" + ws.OutDir() + "/" + TraceFile, "CHIMERA_PROOF_DIR=" + v.ProofDir,
	}, spec.Env...)
	if strings.HasPrefix(lc.ContextPolicy, "push") {
		v.ScentFile = ws.OutDir() + "/" + prefix + "scent.txt"
		if err := ws.Put(ctx, prefix+"scent.txt", []byte(spec.Scent)); err != nil {
			return v, nil, "", err
		}
		env = append(env, "CHIMERA_SCENT_FILE="+v.ScentFile)
	}
	return v, env, prompt, nil
}
