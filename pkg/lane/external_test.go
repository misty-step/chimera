package lane

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"chimera/pkg/capsule"
)

func TestM4_4_ExternalBoatCleansBeforePush(t *testing.T) {
	dir, base := fixture(t)
	runner, root := boatFixture(t)
	c := cell(dir, base, "builder", Command{Argv: []string{"sh", "-ec",
		"printf 'echo hello\n' > greet.sh; git add greet.sh; git -c user.name=Example -c user.email=dev@example.com commit -qm edited"}})
	c.Runner = runner
	c.Lane.ModelFamily = "openai"
	c.Lane.Verifier = &capsule.VerifierConfig{LaneConfig: capsule.LaneConfig{Harness: "external", ModelFamily: "google", CrossFamily: true}}
	deps, store := testDeps(t)
	push := deps.Push
	deps.Push = func(ctx context.Context, dir string) error {
		if _, err := os.Stat(filepath.Join(root, "bx_fake0")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("sandbox still present at push: %v", err)
		}
		return push(ctx, dir)
	}
	got := mustRun(t, Plan{K: 1, Cells: []Cell{c}}, deps).Cells[0].Lanes[0]
	if got.Capsule == "" || got.HeadTree == "" || got.HeadTree == got.Tree || got.Pass || !strings.Contains(string(got.Diff), "+echo hello") {
		t.Fatalf("expected pending post-image even after builder commit: %+v", got)
	}
	p, err := capsule.Get(context.Background(), store, capsule.Address(got.Capsule))
	if err != nil || !slices.Contains(p.Manifest.Tags, pendingExternal) {
		t.Fatalf("not pending: %v", err)
	}
	for _, e := range got.Transcript {
		if e.Step == "verifier" || e.Event == "verdict" {
			t.Fatal("external verifier was run in the sandbox")
		}
	}
}

func TestM4_4_ExternalVerifierDoesNotOverrideBuilderFailures(t *testing.T) {
	dir, base := fixture(t)
	for _, tc := range []struct {
		name, command, criterion string
	}{
		{"nonzero", "exit 2", "harness"},
		{"ring0", "chmod u+w verify/check.sh && echo changed > verify/check.sh", "ring0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cell(dir, base, "builder", Command{Argv: []string{"sh", "-ec", tc.command}})
			c.Lane.ModelFamily = "openai"
			c.Lane.Verifier = &capsule.VerifierConfig{LaneConfig: capsule.LaneConfig{Runner: "external", ModelFamily: "google", CrossFamily: true}}
			deps, _ := testDeps(t)
			deps.Ring0 = func(p string) bool { return p == "verify/check.sh" }
			got := mustRun(t, Plan{K: 1, Cells: []Cell{c}}, deps).Cells[0].Lanes[0]
			if got.Capsule == "" || got.HeadTree != "" || got.Pass || len(got.Verdicts) != 1 || got.Verdicts[0].ID != tc.criterion {
				t.Fatalf("failed builder should not hand off: %+v", got)
			}
			c.Runner = teardownErrorRunner{Local{}, errors.New("fixture teardown report")}
			got = mustRun(t, Plan{K: 1, Cells: []Cell{c}}, deps).Cells[0].Lanes[0]
			if got.Capsule != "" || !strings.Contains(got.Error, "cleanup") {
				t.Fatalf("unclean teardown was not reported: %+v", got)
			}
		})
	}
}

func TestM4_4_QuotaFallbackCanHandOff(t *testing.T) {
	dir, base := fixture(t)
	primary := cell(dir, base, "quota-agent", Command{Argv: []string{"sh", "-c", "exit 75"}})
	alt := cell(dir, base, "builder", goodHarness)
	alt.Runner = Local{}
	alt.Lane.ModelFamily = "openai"
	alt.Lane.Verifier = &capsule.VerifierConfig{LaneConfig: capsule.LaneConfig{Runner: "external", ModelFamily: "google", CrossFamily: true}}
	primary.Alternates = []Cell{alt}
	deps, _ := testDeps(t)
	got := mustRun(t, Plan{K: 1, Cells: []Cell{primary}}, deps).Cells[0].Lanes[0]
	if got.Capsule == "" || got.HeadTree == "" || got.EffectiveLane.Harness != alt.Lane.Harness {
		t.Fatalf("quota fallback did not hand off: %+v", got)
	}
	primary.Runner = teardownErrorRunner{Local{}, errors.New("fixture teardown report")}
	got = mustRun(t, Plan{K: 1, Cells: []Cell{primary}}, deps).Cells[0].Lanes[0]
	if got.Capsule != "" || !strings.Contains(got.Error, "cleanup") {
		t.Fatalf("failed teardown was hidden by an external fallback: %+v", got)
	}
}
