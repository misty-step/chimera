package lane

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ProofDir is the directory under $CHIMERA_OUT (also $CHIMERA_PROOF_DIR and
// {{.ProofDir}}) whose files a lane keeps as Capsule members proof/<path>:
// screenshots, video, reports (PRODUCT.md §2.1).
const ProofDir = "proof"

// Proof bounds. A file outside them is refused and said in the transcript;
// it never fails the lane, and nothing refused is uploaded.
const (
	maxProofFiles      = 64
	maxProofFileBytes  = 64 << 20
	maxProofTotalBytes = 192 << 20
	maxProofPathBytes  = 200
	proofTransferLimit = 10 * time.Minute
)

// ProofFile is one accepted file, relative to the proof directory.
type ProofFile struct {
	Path string
	Data []byte
}

// reservedProof names members the lane itself writes under proof/.
var reservedProof = map[string]bool{"harness.log": true, "verifier.log": true, "external-verdict.json": true}

// proofTypes is the allowlist: a file is kept only with one of these
// extensions and content that matches it. Text must be UTF-8 without NUL;
// media must start with its format's signature. Archives, executables, key
// material and markup that a browser would run are not proof.
var proofTypes = map[string]func([]byte) bool{
	".md": isText, ".txt": isText, ".log": isText, ".json": isText, ".jsonl": isText, ".csv": isText,
	".png":  prefix("\x89PNG\r\n\x1a\n"),
	".jpg":  prefix("\xff\xd8\xff"),
	".jpeg": prefix("\xff\xd8\xff"),
	".gif":  func(b []byte) bool { return prefix("GIF87a")(b) || prefix("GIF89a")(b) },
	".webp": func(b []byte) bool { return len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP" },
	".mp4":  isISOBMFF,
	".m4v":  isISOBMFF,
	".mov":  isISOBMFF,
	".webm": prefix("\x1a\x45\xdf\xa3"),
	".pdf":  prefix("%PDF-"),
}

func prefix(sig string) func([]byte) bool {
	return func(b []byte) bool { return bytes.HasPrefix(b, []byte(sig)) }
}

func isText(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

func isISOBMFF(b []byte) bool { return len(b) >= 12 && string(b[4:8]) == "ftyp" }

// secretNames are file names that suggest key material whatever their
// extension says.
var secretNames = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credential", "secret", "private-key", "private_key", "netrc", "htpasswd"}

// checkProofPath validates a path relative to the proof directory.
func checkProofPath(rel string) error {
	switch {
	case len(rel) > maxProofPathBytes:
		return fmt.Errorf("path longer than %d bytes", maxProofPathBytes)
	case !utf8.ValidString(rel) || strings.ContainsFunc(rel, unicode.IsControl) || !fs.ValidPath(rel) || rel == ".":
		return fmt.Errorf("invalid path")
	case reservedProof[rel]:
		return fmt.Errorf("name is reserved for the lane's own proof")
	}
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") {
			return fmt.Errorf("hidden files are not proof")
		}
	}
	base := strings.ToLower(path.Base(rel))
	for _, s := range secretNames {
		if strings.Contains(base, s) {
			return fmt.Errorf("name suggests key material")
		}
	}
	if _, ok := proofTypes[strings.ToLower(path.Ext(rel))]; !ok {
		return fmt.Errorf("type %q is not on the proof allowlist", path.Ext(rel))
	}
	return nil
}

// collectProof reads a tar stream of the proof directory (entries under
// proof/) and keeps every regular file that passes the path, type, size and
// secret screens. gate returns the secret-gate rule IDs a file trips; nil
// gate means no secret screen here (the push gate still scans every byte).
// refused says, per file, what was not kept and why; err is set only when
// the stream itself is unreadable, and then nothing is kept.
func collectProof(r io.Reader, gate func(path string, data []byte) []string) (kept []ProofFile, refused []string, err error) {
	tr := tar.NewReader(r)
	var total int64
	refuse := func(rel, why string) { refused = append(refused, ProofDir+"/"+rel+": "+why) }
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("proof archive unreadable")
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == ProofDir || name == ProofDir+"/" {
			continue
		}
		rel, ok := strings.CutPrefix(name, ProofDir+"/")
		if !ok {
			return nil, nil, fmt.Errorf("proof archive holds a path outside %s/", ProofDir)
		}
		rel = strings.TrimSuffix(rel, "/")
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		label := strings.ToValidUTF8(rel, "�")
		if err := checkProofPath(rel); err != nil {
			refuse(label, err.Error())
			continue
		}
		switch {
		case hdr.Typeflag != tar.TypeReg:
			refuse(label, "not a regular file")
			continue
		case len(kept) >= maxProofFiles:
			refuse(label, fmt.Sprintf("more than %d proof files", maxProofFiles))
			continue
		case hdr.Size > maxProofFileBytes:
			refuse(label, fmt.Sprintf("larger than %d MiB", maxProofFileBytes>>20))
			continue
		case total+hdr.Size > maxProofTotalBytes:
			refuse(label, fmt.Sprintf("proof would exceed %d MiB in total", maxProofTotalBytes>>20))
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxProofFileBytes+1))
		if err != nil || int64(len(data)) != hdr.Size {
			return nil, nil, fmt.Errorf("proof archive unreadable")
		}
		if !proofTypes[strings.ToLower(path.Ext(rel))](data) {
			refuse(label, "content does not match its type")
			continue
		}
		if gate != nil {
			if rules := gate(ProofDir+"/"+rel, data); len(rules) > 0 {
				refuse(label, "secret gate: "+strings.Join(rules, ", "))
				continue
			}
		}
		total += hdr.Size
		kept = append(kept, ProofFile{Path: rel, Data: data})
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Path < kept[j].Path })
	return kept, refused, nil
}

// stream runs one process and hands its stdout, uncapped and unbuffered, to
// consume. A consumer that stops early kills the process.
func stream(ctx context.Context, dir string, argv, env []string, timeout time.Duration, consume func(io.Reader) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Env = dir, env
	cmd.Stderr = io.Discard
	out, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("proof transfer failed")
	}
	setProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("proof transfer failed")
	}
	cerr := consume(out)
	if cerr == nil {
		io.Copy(io.Discard, out) // the archive's trailing padding
	} else {
		killProcessGroup(cmd)
	}
	werr := cmd.Wait()
	killProcessGroup(cmd)
	if cerr != nil {
		return cerr
	}
	if werr != nil || ctx.Err() != nil {
		return fmt.Errorf("proof transfer failed")
	}
	return nil
}

func (w *localWS) Proof(ctx context.Context, consume func(io.Reader) error) error {
	if info, err := os.Lstat(filepath.Join(w.out, ProofDir)); err != nil || !info.IsDir() {
		return consume(bytes.NewReader(nil)) // no proof directory: no proof
	}
	return stream(ctx, w.out, []string{"tar", "-cf", "-", ProofDir}, baseEnv(), proofTransferLimit, consume)
}

// Proof streams the sandbox's proof directory over SSH stdout, which is not
// subject to the command output cap.
func (w *boatWS) Proof(ctx context.Context, consume func(io.Reader) error) error {
	script := "cd " + boatRoot + "/out && if [ -d " + ProofDir + " ] && [ ! -L " + ProofDir + " ]; then tar -cf - " + ProofDir + "; fi"
	return stream(ctx, "", []string{w.bin, "ssh", w.id, script}, w.env, proofTransferLimit, consume)
}
