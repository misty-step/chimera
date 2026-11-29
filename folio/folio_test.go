package folio_test

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"chimera/folio"
	"chimera/pkg/lane"
	"chimera/pkg/trail"
	"chimera/pkg/trail/trailtest"
)

// TestWriteBundlePruneAndBenchTrailParity: WriteBundle drops an older page's
// media only with pruneMedia (Bench does not prune, Trail does), never touches
// anything outside media/, and a Bench page and a Trail page ship the same
// Folio bundle — the Trail adds only Capsule media — with well-formed pages
// whose local references all resolve.
func TestWriteBundlePruneAndBenchTrailParity(t *testing.T) {
	ref := trailtest.NewReference(t)
	rep, err := trail.Build(context.Background(), trail.Options{RepoDir: ref.Dir, Repo: trailtest.Repo, Base: ref.Base, Head: "HEAD",
		Store: ref.Store, Ring0: trailtest.Ring0, RiskGlob: trailtest.RiskGlob})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := folio.BundleBase([]byte("<!doctype html>\n"), "")
	writers := map[string]func(dir string) error{
		"base":  func(dir string) error { return folio.WriteBundle(dir, base, false) },
		"bench": func(dir string) error { return lane.WritePage(dir, &lane.Report{Bench: "greeting", K: 1}) },
		"trail": func(dir string) error { return trail.WriteBundle(dir, rep) },
		"prune": func(dir string) error { return folio.WriteBundle(dir, base, true) },
	}
	want := append([]string{"index.html", "notes.txt", "trail.css"}, folio.LockedAssets()...)
	sort.Strings(want)
	for name, write := range writers {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "media"), 0o755)
		os.WriteFile(filepath.Join(dir, "media", "old.png"), []byte("old"), 0o644)
		os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o644)
		if err := write(dir); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(filepath.Join(dir, "media", "old.png"))
		if pruned := err != nil; pruned != (name == "trail" || name == "prune") {
			t.Errorf("%s: stale media pruned=%v", name, pruned)
		}
		var got []string
		filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			rel, _ := filepath.Rel(dir, p)
			if rel = filepath.ToSlash(rel); err == nil && !d.IsDir() && rel != "media/old.png" && (!strings.HasPrefix(rel, "media/") || rel == "media/capsule-write.svg") {
				got = append(got, rel)
			}
			return nil
		})
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: files %v, want %v", name, got, want)
		}
		if name != "bench" && name != "trail" {
			continue
		}
		page, _ := os.ReadFile(filepath.Join(dir, "index.html"))
		if s := string(page); !strings.HasPrefix(s, "<!doctype html>\n<html lang=\"en\">") || !strings.HasSuffix(s, "</html>\n") ||
			!strings.Contains(s, `<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`) {
			t.Errorf("%s: index.html is not a well-formed Folio page", name)
		}
		for _, m := range regexp.MustCompile(`(?:src|href)="([^"#:]+)"`).FindAllSubmatch(page, -1) {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(string(m[1])))); err != nil {
				t.Errorf("%s: index.html references missing %s", name, m[1])
			}
		}
	}
}
