package lane

import (
	"context"
	"errors"
	"testing"
)

type teardownErrorRunner struct {
	Runner
	err error
}

func (r teardownErrorRunner) Provision(ctx context.Context, dir, base string) (Workspace, error) {
	ws, err := r.Runner.Provision(ctx, dir, base)
	if err != nil {
		return nil, err
	}
	return teardownErrorWorkspace{ws, r.err}, nil
}

type teardownErrorWorkspace struct {
	Workspace
	err error
}

func (w teardownErrorWorkspace) Teardown(ctx context.Context) error {
	return errors.Join(w.Workspace.Teardown(ctx), w.err)
}

func TestM4_2_FallbackAfterTeardownError(t *testing.T) {
	dir, base := fixture(t)
	ctx := context.Background()
	cleanup := errors.New("forced cleanup failure")
	for _, exit := range []string{"75", "77"} {
		t.Run("exit_"+exit, func(t *testing.T) {
			h := Command{Argv: []string{"sh", "-c", "exit " + exit}}
			bad := cell(dir, base, "retry-agent", h)
			bad.Runner = teardownErrorRunner{Local{}, cleanup}
			res, err := Execute(ctx, bad.Runner, Spec{RepoDir: dir, BaseSHA: base, Harness: h, Lane: bad.Lane, Retry: true})
			if res != nil || !errors.Is(err, errRetryHarness) || !errors.Is(err, cleanup) {
				t.Fatalf("exit %s: expected both retry and cleanup errors, got %v", exit, err)
			}

			good := cell(dir, base, "fallback-agent", goodHarness)
			good.Runner = Local{}
			bad.Alternates = []Cell{good}
			deps, _ := testDeps(t)
			rep := mustRun(t, Plan{K: 1, Cells: []Cell{bad}}, deps)
			got := rep.Cells[0].Lanes[0]
			if !got.Pass || got.Capsule == "" || got.EffectiveLane.Harness != good.Lane.Harness {
				t.Fatalf("exit %s: fallback did not win: %+v", exit, got)
			}
		})
	}
}
