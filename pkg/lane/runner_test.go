package lane

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boatFixture(t *testing.T) (Boat, string) {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "boat")
	if err := os.WriteFile(bin, []byte(fakeBoat), 0o700); err != nil {
		t.Fatal(err)
	}
	return Boat{Command: bin, Env: append(baseEnv(), "FAKE_BOAT_ROOT="+root)}, root
}

func TestM1_4_BoatStreamsArchiveAndOutput(t *testing.T) {
	ctx := context.Background()
	runner, _ := boatFixture(t)
	dir, _ := fixture(t)

	// Incompressible fixture larger than the command output cap: routing the
	// archive through captured stdout would truncate it.
	data := make([]byte, maxOutput+1024)
	rand.New(rand.NewSource(1)).Read(data)
	name := "nested dir/script's $name.bin"
	file := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o700); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "add binary fixture")
	base := git(t, dir, "rev-parse", "HEAD")
	if err := os.WriteFile(file, []byte("uncommitted data"), 0o700); err != nil {
		t.Fatal(err)
	}

	ws, err := runner.Provision(ctx, dir, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ws.Teardown(ctx); err != nil {
			t.Error(err)
		}
	})
	if got, err := ws.Tree(ctx); err != nil || got != git(t, dir, "rev-parse", base+"^{tree}") {
		t.Fatalf("seeded tree mismatch: %q (%v)", got, err)
	}
	remote, err := os.ReadFile(filepath.Join(ws.Dir(), name))
	if err != nil || !bytes.Equal(remote, data) {
		t.Fatalf("archived file differs: got %d bytes (%v)", len(remote), err)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"flat.bin", []byte{0, 1, 13, 10, 255, '\n'}},
		{"nested 'dir'/$test;[x]\nname.bin", []byte("line 1\nline 2\r\n\x00\xff\n")},
	} {
		if err := ws.Put(ctx, tc.name, tc.data); err != nil {
			t.Fatal(err)
		}
		got, err := ws.Read(ctx, tc.name)
		if err != nil || !bytes.Equal(got, tc.data) {
			t.Fatalf("round trip %q: got %q (%v)", tc.name, got, err)
		}
		info, err := os.Stat(filepath.Join(ws.OutDir(), tc.name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("output mode = %04o, want 0600", info.Mode().Perm())
		}
	}

	if _, err := ws.Read(ctx, "missing/flat.bin"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing nested file should not fall back to a flat name: %v", err)
	}
	for _, bad := range []string{"../flat.bin", "nested/../flat.bin", "/flat.bin", "nested//flat.bin"} {
		if err := ws.Put(ctx, bad, nil); err == nil {
			t.Fatalf("accepted invalid write path %q", bad)
		}
		if _, err := ws.Read(ctx, bad); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("invalid read path %q was not rejected: %v", bad, err)
		}
	}
}

func TestM1_4_BoatTransferFailures(t *testing.T) {
	dir, base := fixture(t)
	ctx := context.Background()
	for _, tc := range []struct {
		fail, want, stages string
	}{
		{"ssh", "boat ssh failed", "ssh\n"},
		{"archive", "boat upload failed", "ssh\narchive\n"},
		{"seed", "boat seed failed", "ssh\narchive\nseed\n"},
		{"put", "boat upload failed", "ssh\narchive\nseed\nput\n"},
		{"exec", "boat ssh failed", "ssh\narchive\nseed\nexec\n"},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			runner, root := boatFixture(t)
			runner.Env = append(runner.Env, "FAKE_BOAT_FAIL="+tc.fail)
			ws, err := runner.Provision(ctx, dir, base)
			if tc.fail == "put" || tc.fail == "exec" {
				if err != nil {
					t.Fatal(err)
				}
				if tc.fail == "put" {
					err = ws.Put(ctx, "nested/file", []byte("payload"))
				} else {
					_, err = ws.Read(ctx, "nested/file")
				}
			}
			if ws != nil {
				if err := ws.Teardown(ctx); err != nil {
					t.Error(err)
				}
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("want %q without CLI diagnostics, got %v", tc.want, err)
			}
			stages, err := os.ReadFile(filepath.Join(root, "stages.log"))
			if err != nil || string(stages) != tc.stages {
				t.Fatalf("stages = %q, want %q (%v)", stages, tc.stages, err)
			}
			calls, err := os.ReadFile(filepath.Join(root, "calls.log"))
			if err != nil || !strings.HasSuffix(string(calls), "delete\ndeleted bx_fake0\n") {
				t.Fatalf("missing teardown: %q (%v)", calls, err)
			}
			if _, err := os.Stat(filepath.Join(root, "bx_fake0")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("sandbox not removed: %v", err)
			}
		})
	}
}

func TestM4_4_BadArchiveWinsOverUploadFailure(t *testing.T) {
	dir, _ := fixture(t)
	runner, root := boatFixture(t)
	ws, err := runner.Provision(context.Background(), dir, "not-a-revision")
	if ws != nil || err == nil || err.Error() != "boat archive failed" {
		t.Fatalf("want archive failure, got %v, %v", ws, err)
	}
	if _, err := os.Stat(filepath.Join(root, "bx_fake0")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("sandbox not removed: %v", err)
	}
}

func TestM4_4_OutputPathsMatchAcrossRunners(t *testing.T) {
	ctx := context.Background()
	boat, _ := boatFixture(t)
	for _, r := range []Runner{Local{}, boat} {
		t.Run(r.Name(), func(t *testing.T) {
			dir, base := fixture(t)
			ws, err := r.Provision(ctx, dir, base)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := ws.Teardown(ctx); err != nil {
					t.Error(err)
				}
			})
			for name, data := range map[string]string{"proof.txt": "flat", "nested/proof.txt": "nested"} {
				if err := ws.Put(ctx, name, []byte(data)); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := ws.Read(ctx, "nested/proof.txt"); err != nil || string(got) != "nested" {
				t.Fatalf("nested path: %q (%v)", got, err)
			}
			if _, err := ws.Read(ctx, "missing/proof.txt"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("nested path fell back to flat file: %v", err)
			}
		})
	}
	// No directory or SSH executable configured: validation must win.
	for _, ws := range []Workspace{&localWS{}, &boatWS{}} {
		for _, name := range []string{".", "../proof.txt", "/proof.txt", "nested//proof.txt"} {
			if err := ws.Put(ctx, name, nil); err == nil || err.Error() != "invalid output path" {
				t.Errorf("%T Put(%q): %v", ws, name, err)
			}
			if _, err := ws.Read(ctx, name); err == nil || err.Error() != "invalid output path" {
				t.Errorf("%T Read(%q): %v", ws, name, err)
			}
		}
	}
}
