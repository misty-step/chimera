package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/objstore"
	"chimera/pkg/secretscan"
)

const (
	pendingExternal       = "verifier:pending_external"
	externalHandoffMember = "proof/external-handoff.json"
	externalVerdictMember = "proof/external-verdict.json"
)

var gitObjectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

type externalWork struct {
	HeadTree string `json:"head_tree"`
	Brief    string `json:"brief"`
}

type externalVerdict struct {
	Capsule  capsule.Address `json:"capsule"`
	BaseSHA  string          `json:"base_sha"`
	Verdicts []struct {
		capsule.Verdict
		Pass *bool `json:"pass"` // distinguish a missing/null decision from false
	} `json:"verdicts"`
}

// Settlement describes an immutable verdict-bearing successor to a pending Capsule.
type Settlement struct {
	Capsule  capsule.Address   `json:"capsule"`
	Parent   capsule.Address   `json:"parent"`
	BaseSHA  string            `json:"base_sha"`
	HeadTree string            `json:"head_tree"`
	Pass     bool              `json:"pass"`
	Verdicts []capsule.Verdict `json:"verdicts"`
}

// Settle verifies the builder's pending Capsule and stores a successor that
// keeps its exact diff and evidence. The original Capsule is never modified.
// Identical verdicts produce the same successor address, including on retry.
func Settle(ctx context.Context, store objstore.Store, gate *secretscan.Scanner, addr capsule.Address, report []byte) (Settlement, error) {
	if gate == nil {
		return Settlement{}, fmt.Errorf("secret gate unavailable")
	}
	if findings := gate.ScanText("verdicts.json", string(report)); len(findings) > 0 {
		return Settlement{}, &capsule.GateError{Findings: findings}
	}
	var v externalVerdict
	var extra any
	d := json.NewDecoder(bytes.NewReader(report))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(&extra) != io.EOF || len(v.Verdicts) == 0 {
		return Settlement{}, fmt.Errorf("verdicts.json: expected one bound report with at least one criterion")
	}
	if v.Capsule != addr || !gitObjectID.MatchString(v.BaseSHA) {
		return Settlement{}, fmt.Errorf("verdicts.json: capsule or base_sha binding is invalid")
	}
	res := Settlement{Parent: addr, BaseSHA: v.BaseSHA, Pass: true}
	seen := map[string]bool{}
	for _, row := range v.Verdicts {
		id := strings.TrimSpace(row.ID)
		if id == "" || seen[id] || strings.TrimSpace(row.Criterion) == "" || row.Pass == nil || strings.TrimSpace(row.Evidence) == "" {
			return Settlement{}, fmt.Errorf("verdicts.json: each criterion needs a unique id, criterion, boolean pass and evidence")
		}
		seen[id] = true
		row.Verdict.Pass = *row.Pass
		res.Verdicts = append(res.Verdicts, row.Verdict)
		res.Pass = res.Pass && *row.Pass
	}
	parent, err := capsule.Get(ctx, store, addr)
	if err != nil {
		// Member names and store diagnostics may contain untrusted data.
		return Settlement{}, fmt.Errorf("cannot fetch or verify pending capsule")
	}
	m := parent.Manifest
	var work externalWork
	oldVerdicts, err := parent.Verdicts()
	if err != nil || len(oldVerdicts) > 0 || !slices.Contains(m.Tags, pendingExternal) ||
		!ExternalVerifier(m.Lane) || Validate(m.Lane) != nil || slices.Contains(m.Tags, "verifier:settled_external") ||
		json.Unmarshal(parent.Members[externalHandoffMember], &work) != nil || !gitObjectID.MatchString(work.HeadTree) {
		return Settlement{}, fmt.Errorf("capsule is not pending external verification")
	}
	if v.BaseSHA != m.BaseSHA {
		return Settlement{}, fmt.Errorf("verdicts.json: base_sha does not match pending capsule")
	}
	res.HeadTree = work.HeadTree

	dir, err := os.MkdirTemp("", "chimera-settlement-")
	if err != nil {
		return Settlement{}, fmt.Errorf("cannot create settlement directory")
	}
	defer os.RemoveAll(dir)
	sealer := capsule.NewSealer(dir)
	for _, member := range m.Members {
		if err := sealer.Write(member.Path, parent.Members[member.Path]); err != nil {
			return Settlement{}, fmt.Errorf("cannot copy parent capsule member")
		}
	}
	rows, _ := json.Marshal(res.Verdicts)
	binding, _ := json.Marshal(v)
	if err := sealer.Write(capsule.MemberVerdicts, rows); err != nil {
		return Settlement{}, err
	}
	if err := sealer.Write(externalVerdictMember, binding); err != nil {
		return Settlement{}, err
	}
	tags := append(slices.DeleteFunc(m.Tags, func(s string) bool { return s == pendingExternal }), "verifier:settled_external")
	start, _ := time.Parse(time.RFC3339, m.StartedAt)
	end, _ := time.Parse(time.RFC3339, m.EndedAt)
	res.Capsule, err = sealer.Seal(capsule.Meta{Intent: m.Intent, Checkpoint: m.Checkpoint, Repo: m.Repo,
		BaseSHA: m.BaseSHA, Lane: m.Lane, Tags: tags, StartedAt: start, EndedAt: end})
	if err != nil {
		return Settlement{}, err
	}
	_, err = capsule.Push(ctx, store, dir, gate)
	return res, err
}
