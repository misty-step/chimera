package capsule

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sort"
)

// Sealer packs a Capsule in steps, so the work of sealing one can be done
// — and timed — before the last few bytes are known. Members are written and
// hashed as they are given; a member may be extended with Append, its hash
// carried forward rather than recomputed; Seal writes capsule.json from the
// hashes already taken. The result is byte-identical to Pack over the same
// directory: Pack is the reference, Sealer is the same seal done ahead.
type Sealer struct {
	dir    string
	hashes map[string]hash.Hash
	sizes  map[string]int64
}

// NewSealer starts a Capsule in dir, which must be empty.
func NewSealer(dir string) *Sealer {
	return &Sealer{dir: dir, hashes: map[string]hash.Hash{}, sizes: map[string]int64{}}
}

func (s *Sealer) path(name string) (string, error) {
	if !validMemberPath(name) {
		return "", fmt.Errorf("member %s: invalid path", name)
	}
	return filepath.Join(s.dir, filepath.FromSlash(name)), nil
}

// Write writes member name and hashes it.
func (s *Sealer) Write(name string, data []byte) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return fmt.Errorf("cannot write capsule member %s", name)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return fmt.Errorf("cannot write capsule member %s", name)
	}
	h := sha256.New()
	h.Write(data)
	s.hashes[name], s.sizes[name] = h, int64(len(data))
	return nil
}

// Append adds data to the end of a member already written, extending its
// hash: the cost is that of data, not of the member.
func (s *Sealer) Append(name string, data []byte) error {
	h, ok := s.hashes[name]
	if !ok {
		return s.Write(name, data)
	}
	p, err := s.path(name)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("cannot write capsule member %s", name)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("cannot write capsule member %s", name)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cannot write capsule member %s", name)
	}
	h.Write(data)
	s.sizes[name] += int64(len(data))
	return nil
}

// Seal writes capsule.json for the members written so far and returns the
// Capsule's address.
func (s *Sealer) Seal(meta Meta) (Address, error) {
	if !ValidIntent(meta.Intent) {
		return "", fmt.Errorf("intent must be folio:<64 hex> or task:<64 hex>")
	}
	if !ValidCheckpoint(meta.Checkpoint) {
		return "", fmt.Errorf("checkpoint must be ckpt_<ULID>")
	}
	members := make([]Member, 0, len(s.hashes))
	for name, h := range s.hashes {
		members = append(members, Member{Path: name, SHA256: hex.EncodeToString(h.Sum(nil)), Size: s.sizes[name]})
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Path < members[j].Path })
	return writeManifest(s.dir, meta, members)
}
