package lane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"chimera/pkg/capsule"
	"chimera/pkg/secretscan"
)

// Fixture is one frozen starting point: (repo, base_sha, task_brief, verifier).
type Fixture struct {
	Name     string
	Repo     string // name recorded in Capsules
	RepoDir  string
	Remote   *Remote // set for a worktree-free lane; RepoDir is then empty
	BaseSHA  string  // full commit SHA
	Brief    string
	Verifier Command
	Intent   string // task:<sha256> of the canonical task manifest, unless given
}

// TaskIntent hashes the canonical task manifest of a fixture: brief, target
// repo, base SHA, and verifier, as YAML with a fixed key order.
func TaskIntent(f Fixture) string {
	manifest := struct {
		Brief    string `yaml:"brief"`
		Repo     string `yaml:"repo"`
		BaseSHA  string `yaml:"base_sha"`
		Verifier struct {
			Command []string `yaml:"command"`
			Timeout string   `yaml:"timeout"`
		} `yaml:"verifier"`
	}{Brief: f.Brief, Repo: f.Repo, BaseSHA: f.BaseSHA}
	manifest.Verifier.Command = f.Verifier.Argv
	manifest.Verifier.Timeout = f.Verifier.Timeout.String()
	raw, _ := yaml.Marshal(manifest)
	sum := sha256.Sum256(raw)
	return "task:" + hex.EncodeToString(sum[:])
}

// Cell is one point of the matrix: a fixture and a LaneConfig.
type Cell struct {
	Fixture Fixture
	Lane    capsule.LaneConfig
	Harness Command
	Price   *Price

	Runner        Runner
	AgentVerifier *capsule.LaneConfig
	Alternates    []Cell
	// VerifyOnly runs the verifier alone on the fixture's tree (no harness).
	VerifyOnly bool
}

func (c Cell) wantsScent() bool {
	return strings.HasPrefix(c.Lane.ContextPolicy, "push") || (c.AgentVerifier != nil && strings.HasPrefix(c.AgentVerifier.ContextPolicy, "push"))
}

// Hash identifies the cell: 12 hex characters over its Intent and LaneConfig.
func (c Cell) Hash() string {
	raw, _ := capsule.Canonical(map[string]any{"intent": c.Fixture.Intent, "lane": c.Lane})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:6])
}

// Plan is a fully resolved Bench: every cell runs K lanes.
type Plan struct {
	ID    string // "" for a production run (no bench tag)
	K     int
	Cells []Cell
	Tags  []string // extra tags on every Capsule
}

// Matrix is the bench file (--matrix).
type Matrix struct {
	ID       string               `yaml:"id"`
	K        int                  `yaml:"k"`
	Fixtures []MatrixFixture      `yaml:"fixtures"`
	Axes     map[string][]any     `yaml:"axes"`
	Configs  []capsule.LaneConfig `yaml:"-"`
}

// MatrixFixture is a fixture as written in the bench file.
type MatrixFixture struct {
	Name      string         `yaml:"name"`
	Repo      string         `yaml:"repo"` // path to a Git work tree, relative to the bench file
	BaseSHA   string         `yaml:"base_sha"`
	TaskBrief string         `yaml:"task_brief"`
	Verifier  MatrixVerifier `yaml:"verifier"`
}

// MatrixVerifier is either the name of a configured verifier or an inline
// command.
type MatrixVerifier struct {
	Name    string
	Command []string `yaml:"command"`
	Timeout string   `yaml:"timeout"`
}

// UnmarshalYAML accepts a scalar (a configured verifier's name) or a mapping.
func (v *MatrixVerifier) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		v.Name = n.Value
		return nil
	}
	type plain MatrixVerifier
	return n.Decode((*plain)(v))
}

// ParseMatrix decodes a bench file strictly.
func ParseMatrix(data []byte) (*Matrix, error) {
	var m Matrix
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid matrix: malformed or unknown fields")
	}
	if dec.Decode(new(any)) != io.EOF || len(m.Fixtures) == 0 {
		return nil, fmt.Errorf("invalid matrix: no fixtures")
	}
	if len(m.Axes["harness"]) == 0 {
		return nil, fmt.Errorf("invalid matrix: axes.harness is empty")
	}
	if m.ID == "" {
		sum := sha256.Sum256(data)
		m.ID = hex.EncodeToString(sum[:6])
	}
	var err error
	m.Configs, err = expandAxes(m.Axes)
	return &m, err
}

// Preserve the v1 axis order, then visit additional paths lexically.
func expandAxes(axes map[string][]any) ([]capsule.LaneConfig, error) {
	order := []string{"model", "harness", "skill", "prompt", "effort", "context_policy", "runner"}
	var extra []string
	for key := range axes {
		if !slices.Contains(order, key) {
			extra = append(extra, key)
		}
		for parent := range axes {
			if strings.HasPrefix(key, parent+".") {
				return nil, fmt.Errorf("matrix axes overlap")
			}
		}
	}
	sort.Strings(extra)
	tree := map[string]any{}
	configs := []capsule.LaneConfig{}
	var expand func(int) error
	keys := append(order, extra...)
	expand = func(i int) error {
		if i == len(keys) {
			var lc capsule.LaneConfig
			raw, err := json.Marshal(tree)
			if err != nil || capsule.DecodeLane(raw, true, &lc) != nil || !validPolicy(lc.ContextPolicy) {
				return fmt.Errorf("invalid matrix: unknown axis or invalid value")
			}
			if len(configs) >= 10000 {
				return fmt.Errorf("matrix exceeds 10000 configurations")
			}
			configs = append(configs, Defaults(lc))
			return nil
		}
		values, ok := axes[keys[i]]
		if !ok {
			return expand(i + 1)
		}
		if len(values) == 0 {
			return fmt.Errorf("matrix axis has no alternatives")
		}
		parts := strings.Split(keys[i], ".")
		at := tree
		for _, p := range parts[:len(parts)-1] {
			if at[p] == nil {
				at[p] = map[string]any{}
			}
			at = at[p].(map[string]any)
		}
		for _, value := range values {
			at[parts[len(parts)-1]] = value
			if err := expand(i + 1); err != nil {
				return err
			}
		}
		return nil
	}
	err := expand(0)
	return configs, err
}

// Deps are the services a Bench needs from its caller.
type Deps struct {
	Gate   *secretscan.Scanner
	Runner func(name string) (Runner, error)
	// Push uploads a packed Capsule directory through the secret gate.
	Push func(ctx context.Context, dir string) error
	// Index adds new Capsules to the Ledger; nil skips indexing.
	Index func(ctx context.Context) error
	// Scent returns pre-flight text for a cell (context_policy push); nil means none.
	Scent func(ctx context.Context, c Cell) string
	Ring0 func(string) bool
	Env   []string
	Now   func() time.Time
	// Progress is called before each lane; nil means silent.
	Progress func(cell Cell, k, total int)
	// Budget is the wall time a lane's scope allows; zero means the defaults.
	Budget Budget
	// QueuedAt is when the work was requested, when that was before Run was
	// called (a change waiting in the landing queue); zero means now.
	QueuedAt time.Time
}

// LaneReport is one lane of a cell.
type LaneReport struct {
	K          int               `json:"k"`
	Capsule    string            `json:"capsule"` // "" when no Capsule was produced
	Checkpoint string            `json:"checkpoint,omitempty"`
	Error      string            `json:"error,omitempty"`
	Warning    string            `json:"warning,omitempty"`
	Pass       bool              `json:"pass"`
	WallMS     int64             `json:"wall_ms"`
	Timing     *capsule.Timing   `json:"timing,omitempty"`
	Scope      *capsule.Scope    `json:"scope,omitempty"`
	CostUSD    *float64          `json:"cost_usd"`
	BaseSHA    string            `json:"base_sha"`
	Tree       string            `json:"tree"`
	Verdicts   []capsule.Verdict `json:"verdicts"`
	Transcript []Event           `json:"-"`
	Diff       []byte            `json:"-"`

	HeadTree string `json:"head_tree,omitempty"`
	// Proof lists the members kept from $CHIMERA_OUT/proof; set only once
	// the Capsule is stored.
	Proof []capsule.Member `json:"proof,omitempty"`

	EffectiveLane capsule.LaneConfig `json:"-"`
}

// CellReport is one row of the Bench table.
type CellReport struct {
	Fixture   string             `json:"fixture"`
	Cell      string             `json:"cell"`
	Intent    string             `json:"intent"`
	Repo      string             `json:"repo"`
	Lane      capsule.LaneConfig `json:"lane"`
	K         int                `json:"k"`
	PassRate  float64            `json:"pass_rate"` // criteria passed / criteria judged, over all K lanes
	AllPass   int                `json:"all_pass"`  // lanes in which every criterion passed
	WallP50MS int64              `json:"wall_p50_ms"`
	WallP90MS int64              `json:"wall_p90_ms"`
	CostUSD   *float64           `json:"cost_usd"` // mean per lane; null unless every lane reported usage
	Lanes     []LaneReport       `json:"lanes"`
}

// Report is the result of a Bench.
type Report struct {
	Schema string       `json:"schema"`
	Bench  string       `json:"bench"`
	K      int          `json:"k"`
	Cells  []CellReport `json:"cells"`
}

// Failed counts lanes that produced no Capsule.
func (r *Report) Failed() int {
	n := 0
	for _, c := range r.Cells {
		for _, l := range c.Lanes {
			if l.Capsule == "" {
				n++
			}
		}
	}
	return n
}

// UsesExternalVerifier checks the primary attempt and its fallback waterfall.
func (cell Cell) UsesExternalVerifier() bool {
	if ExternalVerifier(cell.Lane) {
		return true
	}
	for _, alt := range cell.Alternates {
		if ExternalVerifier(alt.Lane) {
			return true
		}
	}
	return false
}

// Run executes every cell K times, sequentially and in plan order, so the
// same plan always visits lanes in the same order. Each lane's Capsule is
// tagged (bench:<id>, cell:<hash>, k:<n>), pushed, and indexed.
func Run(ctx context.Context, plan Plan, deps Deps) (*Report, error) {
	if plan.K < 1 {
		return nil, fmt.Errorf("K must be at least 1")
	}
	rep := &Report{Schema: "chimera.bench/v1", Bench: plan.ID, K: plan.K}
	// Lanes run one after another: every lane after the first waits for the
	// ones before it, and that wait is its queued phase.
	queued := deps.QueuedAt
	if queued.IsZero() {
		if deps.Now != nil {
			queued = deps.Now()
		} else {
			queued = time.Now()
		}
	}
	for _, cell := range plan.Cells {
		cr := CellReport{Fixture: cell.Fixture.Name, Cell: cell.Hash(), Intent: cell.Fixture.Intent, Repo: cell.Fixture.Repo, Lane: cell.Lane, K: plan.K}
		runner := cell.Runner
		var rerr error
		if runner == nil {
			runner, rerr = deps.Runner(cell.Lane.Runner)
		}
		for k := 1; k <= plan.K; k++ {
			if ctx.Err() != nil {
				return rep, ctx.Err()
			}
			if deps.Progress != nil {
				deps.Progress(cell, k, plan.K)
			}
			lr := LaneReport{K: k, BaseSHA: cell.Fixture.BaseSHA, Verdicts: []capsule.Verdict{}}
			if rerr != nil {
				lr.Error = rerr.Error()
				cr.Lanes = append(cr.Lanes, lr)
				continue
			}
			tags := append([]string{"cell:" + cr.Cell, "k:" + strconv.Itoa(k)}, plan.Tags...)
			if plan.ID != "" {
				tags = append(tags, "bench:"+plan.ID)
			}
			if cell.Fixture.Name != "" {
				tags = append(tags, "fixture:"+cell.Fixture.Name)
			}
			spec := Spec{
				Intent: cell.Fixture.Intent, Repo: cell.Fixture.Repo, RepoDir: cell.Fixture.RepoDir, Remote: cell.Fixture.Remote, BaseSHA: cell.Fixture.BaseSHA,
				Lane: cell.Lane, Brief: cell.Fixture.Brief, Harness: cell.Harness, Verifier: cell.Fixture.Verifier,
				Tags: tags, Env: deps.Env, Ring0: deps.Ring0, Price: cell.Price, Now: deps.Now, VerifyOnly: cell.VerifyOnly,
				QueuedAt: queued, Budget: deps.Budget, AgentVerifier: cell.AgentVerifier, Retry: len(cell.Alternates) > 0, requireCleanup: cell.UsesExternalVerifier(),
			}
			if deps.Gate != nil {
				spec.ProofGate = func(path string, data []byte) []string {
					var rules []string
					for _, f := range deps.Gate.Scan(path, data) {
						rules = append(rules, f.Rule)
					}
					slices.Sort(rules)
					return slices.Compact(rules)
				}
			}
			if deps.Scent != nil && cell.wantsScent() {
				spec.Scent = deps.Scent(ctx, cell)
			}
			res, err := Execute(ctx, runner, spec)
			lr.EffectiveLane = spec.Lane
			for i, alt := range cell.Alternates {
				if !errors.Is(err, errRetryHarness) {
					break
				}
				spec.Lane, spec.Harness, spec.Verifier, spec.AgentVerifier, spec.Price = alt.Lane, alt.Harness, alt.Fixture.Verifier, alt.AgentVerifier, alt.Price
				spec.Retry = i+1 < len(cell.Alternates)
				spec.Scent = ""
				if deps.Scent != nil && alt.wantsScent() {
					spec.Scent = deps.Scent(ctx, alt)
				}
				lr.EffectiveLane = spec.Lane
				res, err = Execute(ctx, alt.Runner, spec)
			}
			if err != nil {
				if ctx.Err() != nil {
					return rep, ctx.Err()
				}
				lr.Error = err.Error()
				cr.Lanes = append(cr.Lanes, lr)
				continue
			}
			lr.Checkpoint, lr.Tree, lr.Pass = res.Checkpoint, res.Tree, res.Passed()
			lr.WallMS, lr.CostUSD = res.Metrics.WallMS, res.Metrics.CostUSD
			lr.Timing, lr.Scope = res.Metrics.Timing, res.Metrics.Scope
			lr.Warning = res.Warning
			// The secret gate runs before anything the lane said is kept: a
			// Capsule the gate refuses (or that never reached the store)
			// leaves no transcript, diff, or verdict words in the report, so
			// neither the HTML page nor --json can show what was not stored.
			if err := deps.Push(ctx, res.Dir); err != nil {
				lr.Error = err.Error()
				lr.Pass = false
			} else {
				lr.Capsule = string(res.Address)
				lr.HeadTree = res.HeadTree
				lr.Verdicts, lr.Transcript, lr.Diff = res.Verdicts, res.Transcript, res.Diff
				lr.Proof = res.Proof
			}
			os.RemoveAll(res.Dir)
			cr.Lanes = append(cr.Lanes, lr)
		}
		summarize(&cr)
		rep.Cells = append(rep.Cells, cr)
	}
	if deps.Index != nil {
		if err := deps.Index(ctx); err != nil {
			return rep, fmt.Errorf("ledger: %w", err)
		}
	}
	return rep, nil
}

func summarize(cr *CellReport) {
	var walls []int64
	passed, judged := 0, 0
	var cost float64
	costKnown := len(cr.Lanes) > 0
	for _, l := range cr.Lanes {
		if l.Capsule == "" {
			// A lane with no Capsule proved nothing. It counts as one failed
			// criterion, so a crash can never raise the pass rate.
			judged++
			costKnown = false
			continue
		}
		if l.Pass {
			cr.AllPass++
		}
		for _, v := range l.Verdicts {
			judged++
			if v.Pass {
				passed++
			}
		}
		walls = append(walls, l.WallMS)
		if l.CostUSD == nil {
			costKnown = false
		} else {
			cost += *l.CostUSD
		}
	}
	if judged > 0 {
		cr.PassRate = float64(passed) / float64(judged)
	}
	cr.WallP50MS, cr.WallP90MS = Percentile(walls, 50), Percentile(walls, 90)
	if costKnown {
		mean := cost / float64(len(cr.Lanes))
		cr.CostUSD = &mean
	}
}

// Percentile returns the nearest-rank p-th percentile; 0 for no samples.
func Percentile(samples []int64, p int) int64 {
	if len(samples) == 0 {
		return 0
	}
	s := append([]int64{}, samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	rank := int(math.Ceil(float64(p) / 100 * float64(len(s))))
	if rank < 1 {
		rank = 1
	}
	return s[rank-1]
}
