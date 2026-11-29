package capsule

import "testing"

func TestM3_2_TimingJudgeSumsPhasesAndFlagsWhatExceedsItsScope(t *testing.T) {
	phases := Timing{QueuedMS: 100, BootMS: 200, ExecuteMS: 3000, VerifyMS: 400, CollectMS: 50}
	// Budget: 2s before any change, plus 500ms per changed line.
	within := phases.Judge(Scope{Files: 1, Lines: 4}, 2000, 500)
	if within.TotalMS != 3750 || within.BudgetMS != 4000 || within.Anomaly || within.Dominant != "execute" {
		t.Fatalf("%+v", within)
	}
	// The same wall time for a smaller change is disproportionate.
	over := phases.Judge(Scope{Files: 1, Lines: 1}, 2000, 500)
	if over.TotalMS != 3750 || over.BudgetMS != 2500 || !over.Anomaly || over.Dominant != "execute" {
		t.Fatalf("%+v", over)
	}
	// Exactly on budget is not over it.
	if edge := (Timing{ExecuteMS: 2500}).Judge(Scope{Lines: 1}, 2000, 500); edge.Anomaly {
		t.Fatalf("%+v", edge)
	}
	// A run that mostly waited says so: the queue dominates.
	if q := (Timing{QueuedMS: 9000, ExecuteMS: 100}).Judge(Scope{}, 1000, 0); !q.Anomaly || q.Dominant != "queued" || q.TotalMS != 9100 {
		t.Fatalf("%+v", q)
	}
	var sum int64
	for _, name := range Phases {
		ms, ok := over.Phase(name)
		if !ok {
			t.Fatalf("phase %s unknown", name)
		}
		sum += ms
	}
	if total, _ := over.Phase("total"); sum != total {
		t.Fatalf("phases sum to %d, total is %d", sum, total)
	}
	if _, ok := over.Phase("nap"); ok {
		t.Fatal("unknown phase accepted")
	}
}

func TestM3_2_DiffScopeCountsFilesAndChangedLines(t *testing.T) {
	diff := "diff --git a/a.txt b/a.txt\nindex 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222 100644\n" +
		"--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n keep\n-old\n+new\n+added\n" +
		"diff --git a/b.bin b/b.bin\nindex 3333333333333333333333333333333333333333..4444444444444444444444444444444444444444 100644\nGIT binary patch\nliteral 3\n+abc\n"
	if s := DiffScope([]byte(diff)); s != (Scope{Files: 2, Lines: 3}) {
		t.Fatalf("%+v", s)
	}
	if s := DiffScope(nil); s != (Scope{}) {
		t.Fatalf("%+v", s)
	}
}
