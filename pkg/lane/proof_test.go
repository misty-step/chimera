package lane

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/secretscan"
)

// proofHarness fixes the greeting and leaves proof behind: four files that
// must be kept and one of each kind that must not. The video is larger than
// the command output cap, so a capped transfer would truncate it. The
// leaked cloud key is assembled at run time so no argv the transcript
// records holds it.
func proofHarness() Command {
	script := `set -e
sed -i.bak s/helo/hello/ greet.sh && rm greet.sh.bak
p="$CHIMERA_PROOF_DIR"
mkdir -p "$p/shots"
{ printf '\000\000\000\030ftypisom'; yes 0123456789abcdef | head -c 5000000; } > "$p/walkthrough.mp4"
printf '\211PNG\r\n\032\nIHDR' > "$p/shots/home.png"
printf '# Verdict\nhello is printed\n' > "$p/verdict.md"
printf '{"mission":"complete"}\n' > "$p/mission-complete.json"
printf 'TOKEN=1\n' > "$p/.env"
printf 'not an image' > "$p/fake.png"
printf 'k\n' > "$p/id_rsa.txt"
printf 'leaked AK%s%s here\n' IA "$(printf 'Q7%.0s' 1 2 3 4 5 6 7 8)" > "$p/leak.md"
printf 'x\n' > "$p/harness.log"
printf 'echo hi\n' > "$p/tool.sh"
ln -s /etc/hostname "$p/link.txt"
`
	return Command{Argv: []string{"sh", "-c", script}, Timeout: 30 * time.Second}
}

func TestM1_4_ProofFilesBecomeCapsuleMembers(t *testing.T) {
	secret := "AK" + "IA" + strings.Repeat("Q7", 8)
	video := append([]byte("\x00\x00\x00\x18ftypisom"), bytes.Repeat([]byte("0123456789abcdef\n"), 5000000/17+1)[:5000000]...)
	boat, _ := boatFixture(t)
	for _, r := range []Runner{Local{}, boat} {
		t.Run(r.Name(), func(t *testing.T) {
			dir, base := fixture(t)
			deps, store := testDeps(t)
			deps.Gate = secretscan.New(nil)
			deps.Runner = func(string) (Runner, error) { return r, nil }
			c := cell(dir, base, "proof-agent", proofHarness())
			c.Lane.Runner = r.Name()
			l := mustRun(t, Plan{ID: "proof", K: 1, Cells: []Cell{c}}, deps).Cells[0].Lanes[0]
			if l.Capsule == "" || !l.Pass {
				t.Fatalf("lane: %+v", l)
			}
			var paths []string
			for _, m := range l.Proof {
				paths = append(paths, m.Path)
			}
			want := []string{"proof/mission-complete.json", "proof/shots/home.png", "proof/verdict.md", "proof/walkthrough.mp4"}
			if !slices.Equal(paths, want) {
				t.Fatalf("proof kept: %v", paths)
			}
			addr, _ := capsule.ParseAddress(l.Capsule)
			got, err := capsule.Get(context.Background(), store, addr)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Members["proof/walkthrough.mp4"], video) || string(got.Members["proof/verdict.md"]) != "# Verdict\nhello is printed\n" {
				t.Fatalf("stored proof differs: %d bytes", len(got.Members["proof/walkthrough.mp4"]))
			}
			for _, m := range got.Manifest.Members {
				if strings.HasPrefix(m.Path, "proof/") && !slices.Contains(want, m.Path) && m.Path != "proof/harness.log" && m.Path != "proof/verifier.log" {
					t.Errorf("refused proof stored: %s", m.Path)
				}
			}
			if strings.Contains(string(got.Members["proof/harness.log"]), "TOKEN") {
				t.Error("the lane's own harness.log was replaced")
			}
			// Every refusal is said, with its reason and never its content.
			var notes []string
			for _, e := range l.Transcript {
				if e.Event == "note" && strings.HasPrefix(e.Body, "proof not kept: ") {
					notes = append(notes, strings.TrimPrefix(e.Body, "proof not kept: "))
				}
				if strings.Contains(e.Body+e.Line+e.Path, secret) {
					t.Fatal("secret reached the transcript")
				}
			}
			slices.Sort(notes)
			wantNotes := []string{
				"proof/.env: hidden files are not proof",
				"proof/fake.png: content does not match its type",
				"proof/harness.log: name is reserved for the lane's own proof",
				"proof/id_rsa.txt: name suggests key material",
				"proof/leak.md: secret gate: cloud-key",
				"proof/link.txt: not a regular file",
				`proof/tool.sh: type ".sh" is not on the proof allowlist`,
			}
			if !slices.Equal(notes, wantNotes) {
				t.Fatalf("refusals:\n%s", strings.Join(notes, "\n"))
			}
		})
	}
}

func TestM1_4_NoProofDirectoryKeepsNoProof(t *testing.T) {
	dir, base := fixture(t)
	deps, _ := testDeps(t)
	l := mustRun(t, Plan{ID: "proof", K: 1, Cells: []Cell{cell(dir, base, "good-agent", goodHarness)}}, deps).Cells[0].Lanes[0]
	if l.Capsule == "" || len(l.Proof) != 0 {
		t.Fatalf("%+v", l)
	}
}

type entry struct {
	name string
	typ  byte
	data string
	size int64 // when set, a zero-filled body of this size
}

func archive(t *testing.T, entries ...entry) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		for _, e := range entries {
			h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Size: int64(len(e.data))}
			if e.typ == 0 {
				h.Typeflag = tar.TypeReg
			}
			if e.size > 0 {
				h.Size = e.size
			}
			if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeDir {
				h.Size, h.Linkname = 0, "/etc/hostname"
			}
			if err := tw.WriteHeader(h); err != nil {
				pw.CloseWithError(err)
				return
			}
			if e.size > 0 {
				io.CopyN(tw, zeros{}, e.size)
			} else if h.Size > 0 {
				tw.Write([]byte(e.data))
			}
		}
		pw.CloseWithError(tw.Close())
	}()
	return pr
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestM1_4_ProofScreensPathsCountAndSize(t *testing.T) {
	gate := func(path string, data []byte) []string {
		if bytes.Contains(data, []byte("SECRET")) {
			return []string{"configured-secret"}
		}
		return nil
	}
	entries := []entry{
		{name: "proof/", typ: tar.TypeDir},
		{name: "proof/../escape.md", data: "x"},
		{name: "proof/a/./b.md", data: "x"},
		{name: "proof/ok.md", data: "fine"},
		{name: "proof/bin.txt", data: "a\x00b"},
		{name: "proof/key.json", data: `{"v":"SECRET"}`},
		{name: "proof/big.txt", size: maxProofFileBytes + 1},
		{name: "proof/link.md", typ: tar.TypeSymlink},
	}
	for i := 0; i < maxProofFiles; i++ {
		entries = append(entries, entry{name: "proof/many/" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".txt", data: "n"})
	}
	kept, refused, err := collectProof(archive(t, entries...), gate)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != maxProofFiles || kept[0].Path != "many/aa.txt" || slices.ContainsFunc(kept, func(p ProofFile) bool { return p.Path == "many/cl.txt" }) {
		t.Fatalf("kept %d files", len(kept))
	}
	want := []string{
		"proof/../escape.md: invalid path",
		"proof/a/./b.md: invalid path",
		"proof/bin.txt: content does not match its type",
		"proof/key.json: secret gate: configured-secret",
		"proof/big.txt: larger than 64 MiB",
		"proof/link.md: not a regular file",
		"proof/many/cl.txt: more than 64 proof files",
	}
	if len(refused) != len(want) {
		t.Fatalf("refused:\n%s", strings.Join(refused, "\n"))
	}
	for i := range want {
		if refused[i] != want[i] {
			t.Errorf("refusal %d: %q, want %q", i, refused[i], want[i])
		}
	}

	// A stream that leaves the proof directory, or is cut short, keeps nothing.
	if k, _, err := collectProof(archive(t, entry{name: "proof/ok.md", data: "x"}, entry{name: "tree/x.md", data: "x"}), nil); err == nil || k != nil {
		t.Fatalf("outside proof/: %v %v", k, err)
	}
	var b bytes.Buffer
	io.Copy(&b, archive(t, entry{name: "proof/ok.md", data: strings.Repeat("x", 4096)}))
	if k, _, err := collectProof(bytes.NewReader(b.Bytes()[:1024]), nil); err == nil || k != nil {
		t.Fatalf("truncated stream: %v %v", k, err)
	}
	if k, r, err := collectProof(bytes.NewReader(nil), nil); err != nil || len(k)+len(r) != 0 {
		t.Fatalf("empty stream: %v %v %v", k, r, err)
	}
}
