package cli

import (
	"encoding/json"
	"os"
	"slices"

	"chimera/pkg/capsule"
	"chimera/pkg/config"
	"chimera/pkg/lane"
)

func (c *ctx) loadLane(cfg *config.Config) (lc capsule.LaneConfig, name string, err error) {
	name, file, inline := c.flags["lane"], c.flags["lane-file"], c.flags["lane-json"]
	n := 0
	for _, v := range []string{name, file, inline} {
		if v != "" {
			n++
		}
	}
	if n == 0 && cfg.Active != nil {
		n, name = 1, cfg.Active.Lane
	}
	switch {
	case n != 1:
		err = usageErr("lane", "specify exactly one of --lane, --lane-file or --lane-json", "nothing ran")
	case name != "":
		var ok bool
		if lc, ok = cfg.Lanes[name]; !ok {
			err = usageErr("lane", "named lane not configured", "nothing ran")
		} else if cfg.Active != nil && name == cfg.Active.Lane && cfg.Active.Fallbacks != nil {
			lc.Fallbacks = cfg.Active.Fallbacks
		}
	default:
		raw := []byte(inline)
		if file != "" {
			raw, err = os.ReadFile(c.abs(file))
			if err != nil {
				return lc, "", usageErr("--lane-file", "cannot read lane config", "nothing ran")
			}
		}
		err = capsule.DecodeLane(raw, file == "" || json.Valid(raw), &lc)
		if err != nil {
			err = usageErr("lane", err.Error(), "nothing ran")
		}
		name = "declarative"
	}
	return
}

func sameSandbox(a, b *capsule.Sandbox) bool {
	if b == nil {
		return false
	}
	return (a.Runner == "" || a.Runner == b.Runner || b.Runner == "") && a.Environment == b.Environment &&
		a.NetworkPolicy == b.NetworkPolicy && a.TTLSec == b.TTLSec && slices.Equal(a.Creds, b.Creds)
}

func (c *ctx) resolveCell(cfg *config.Config, f lane.Fixture, lc capsule.LaneConfig, deps lane.Deps) (cell lane.Cell, err error) {
	// Screen caller-supplied input before it can reach a harness or runner.
	for _, input := range []struct{ field, value string }{{"brief", f.Brief}, {"repo", f.Repo}} {
		if findings := deps.Gate.ScanText(input.field, input.value); len(findings) > 0 {
			return cell, &cliError{code: ExitError, object: input.field, msg: "secret gate refused the " + input.field, next: "nothing ran", findings: findings}
		}
	}
	if cfg.Active != nil {
		bound := cfg.Active.Sandbox
		if (lc.Runner != "" && lc.Runner != bound.Runner) || (lc.Sandbox != nil && !sameSandbox(lc.Sandbox, bound)) {
			return cell, usageErr("sandbox", "lane cannot override profile sandbox bindings", "nothing ran")
		}
		lc.Sandbox = bound
	}
	if lc.Verifier != nil && len(f.Verifier.Argv) != 0 {
		return cell, usageErr("verifier", "fixture verifier conflicts with lane verifier", "nothing ran")
	}
	raw, err := capsule.Canonical(lc)
	if err != nil {
		return cell, usageErr("lane", "cannot encode lane config", "nothing ran")
	}
	if findings := deps.Gate.ScanText("lane", string(raw)); len(findings) > 0 {
		return cell, &cliError{code: ExitError, object: "lane", msg: "secret gate refused the lane config", next: "nothing ran", findings: findings}
	}
	lc = lane.Defaults(lc)
	if err := lane.Validate(lc); err != nil {
		return cell, usageErr("lane", err.Error(), "nothing ran")
	}
	r, err := deps.Runner(lc.Runner)
	if err != nil {
		return cell, failed("sandbox", err, "nothing ran")
	}
	r, err = lane.ConfigureRunner(r, lc.Sandbox)
	if err != nil {
		return cell, usageErr("sandbox", err.Error(), "nothing ran")
	}
	h, err := harnessCommand(cfg, lc.Harness)
	if err != nil {
		return cell, err
	}
	cell = lane.Cell{Fixture: f, Lane: lc, Harness: h, Price: price(cfg, lc.Model), Runner: r}
	if lc.Verifier == nil && len(f.Verifier.Argv) == 0 {
		return cell, usageErr("verifier", "no verifier configured", "nothing ran")
	}
	if v := lc.Verifier; v != nil {
		switch {
		case lane.ExternalVerifier(lc):
			// The external verifier runs on the coordinator, not in this workspace.
		case v.Command != "":
			cell.Fixture.Verifier = lane.Command{Argv: []string{"sh", "-c", v.Command}}
		default:
			vl := v.LaneConfig
			if vl.Runner == "" {
				vl.Runner = lc.Runner
			}
			vl = lane.Defaults(vl)
			if vl.Verifier != nil || len(vl.Fallbacks) > 0 || vl.Runner != lc.Runner || (vl.Sandbox != nil && !sameSandbox(vl.Sandbox, lc.Sandbox)) {
				return cell, usageErr("verifier", "agent verifier must share the builder sandbox and be terminal", "nothing ran")
			}
			cmd, err := harnessCommand(cfg, vl.Harness)
			if err != nil {
				return cell, err
			}
			cell.Fixture.Verifier = cmd
			vl.Sandbox = lc.Sandbox
			lc.Verifier = &capsule.VerifierConfig{LaneConfig: vl}
			cell.Lane = lc
			cell.AgentVerifier = &vl
		}
	}
	for _, overlay := range lc.Fallbacks {
		var merged map[string]any
		_ = json.Unmarshal(raw, &merged)
		delete(merged, "fallbacks")
		for k, v := range overlay {
			merged[k] = v
		}
		altRaw, err := json.Marshal(merged)
		var alt capsule.LaneConfig
		if _, nested := overlay["fallbacks"]; nested || err != nil || capsule.DecodeLane(altRaw, true, &alt) != nil {
			return cell, usageErr("fallbacks", "invalid lane override", "nothing ran")
		}
		attempt, err := c.resolveCell(cfg, f, alt, deps)
		if err != nil {
			return cell, err
		}
		cell.Alternates = append(cell.Alternates, attempt)
	}
	return cell, nil
}
