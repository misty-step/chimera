package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/ledger"
	"chimera/pkg/secretscan"
)

var settleFlags = []flagSpec{
	{Long: "capsule", Arg: "sha256:…", Help: "address of the pending builder capsule"},
	{Long: "verdicts", Arg: "path", Help: "external verdict report bound to the capsule and its base SHA"},
	flagJSON,
}

func (c *ctx) handoff(lr lane.LaneReport, brief string, gate *secretscan.Scanner, terms []secretscan.Term) error {
	if _, err := capsule.ParseAddress(lr.Capsule); err != nil {
		return failed("handoff", fmt.Errorf("invalid capsule address"), "no handoff emitted")
	}
	if len(gate.ScanText("capsule", lr.Capsule)) != 0 {
		return failed("handoff", fmt.Errorf("secret gate refused the capsule address"), "no handoff emitted")
	}
	recorded := "capsule " + lr.Capsule + " recorded"
	if len(gate.ScanText("brief", brief)) != 0 {
		return failed("handoff", fmt.Errorf("secret gate refused the brief"), recorded)
	}
	cmd := "chimera lane settle --capsule " + lr.Capsule + " --verdicts verdicts.json --json"
	for _, flag := range []string{"config", "profile"} {
		if value := c.flags[flag]; value != "" {
			argGate := gate
			if flag == "profile" {
				// Config loading already validated this selector. Its exact name
				// may also be a tenant term (e.g. the forge repo owner). Exclude
				// only that tenant term, only for this argv value. Filter before
				// scanner deduplication so a same-value credential or explicit
				// denylist entry still blocks the handoff.
				argGate = secretscan.New(slices.DeleteFunc(slices.Clone(terms), func(term secretscan.Term) bool {
					return term.Rule == secretscan.RuleTenantTerm && strings.EqualFold(strings.TrimSpace(term.Value), value)
				}))
			}
			if len(argGate.ScanText("settle_command", value)) != 0 {
				return failed("handoff", fmt.Errorf("secret gate refused the settle command"), recorded)
			}
			cmd += " --" + flag + " '" + strings.ReplaceAll(value, "'", `'\''`) + "'"
		}
	}
	if err := c.emitJSON(struct {
		Schema   string                  `json:"schema"`
		Status   string                  `json:"status"`
		Capsule  string                  `json:"capsule"`
		BaseSHA  string                  `json:"base_sha"`
		HeadTree string                  `json:"head_tree"`
		Verifier *capsule.VerifierConfig `json:"verifier"`
		Brief    string                  `json:"brief"`
		Command  string                  `json:"settle_command"`
	}{"chimera.lane.handoff/v1", "pending_external_verifier", lr.Capsule, lr.BaseSHA, lr.HeadTree, lr.EffectiveLane.Verifier, brief, cmd}); err != nil {
		return err
	}
	return &cliError{code: ExitPending, msg: "pending external verifier", noJSON: true}
}

func runLaneSettle(c *ctx) error {
	addr, err := capsule.ParseAddress(c.flags["capsule"])
	if err != nil || c.flags["verdicts"] == "" {
		return usageErr("", "--capsule <sha256:…> and --verdicts <path> are required", "nothing settled")
	}
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	store, err := c.openStore(cfg)
	if err != nil {
		return err
	}
	gate, err := c.gate(cfg)
	if err != nil {
		return err
	}
	ledgerPath, err := c.ledgerPath(cfg)
	if err != nil {
		return err
	}
	const maxReport = 1 << 20
	path := c.abs(c.flags["verdicts"])
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Size() > maxReport {
		return usageErr("--verdicts", "expected a readable regular file no larger than 1 MiB", "nothing settled")
	}
	f, err := os.Open(path)
	if err != nil {
		return usageErr("--verdicts", "cannot read verdict report", "nothing settled")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxReport+1))
	if err != nil || len(raw) > maxReport {
		return usageErr("--verdicts", "cannot read verdict report or report exceeds 1 MiB", "nothing settled")
	}
	res, err := lane.Settle(c, store, gate, addr, raw)
	if err != nil {
		var ge *capsule.GateError
		if errors.As(err, &ge) {
			return &cliError{code: ExitError, object: "verdicts", msg: ge.Error(), next: "nothing settled", findings: ge.Findings}
		}
		return failed("verdicts", err, "nothing settled")
	}
	if err := indexLedger(c, ledgerPath, ledger.Source{Store: store, Gate: gate}); err != nil {
		return failed("ledger", err, "capsule "+string(res.Capsule)+" recorded but not indexed; retry settlement")
	}
	if err := c.value(string(res.Capsule), struct {
		Schema string `json:"schema"`
		lane.Settlement
	}{"chimera.lane.settle/v1", res}); err != nil {
		return err
	}
	if !res.Pass {
		return &cliError{code: ExitError, msg: "external verifier failed", noJSON: true}
	}
	return nil
}
