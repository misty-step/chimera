// Package folio embeds the Folio's canonical assets (folio/assets/**) so that
// generated reports ship them byte-for-byte. The files themselves are part
// of the Intent and are never edited here.
package folio

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// Assets holds folio/assets/trail-reference: the reference stylesheet, the
// self-hosted fonts, the favicon, and the reference media.
//
//go:embed assets/trail-reference
var Assets embed.FS

// TrailReference is the root of the reference bundle inside Assets.
const TrailReference = "assets/trail-reference"

// lockedAssets are copied into every report bundle byte-for-byte.
var lockedAssets = []string{
	"favicon.svg",
	"media/capsule-write.svg",
	"fonts/OFL.txt",
	"fonts/ibm-plex-mono-latin-400-normal.woff2",
	"fonts/ibm-plex-mono-latin-600-normal.woff2",
	"fonts/ibm-plex-sans-latin-400-normal.woff2",
	"fonts/ibm-plex-sans-latin-600-normal.woff2",
}

// LockedAssets returns the names of the Folio assets every report bundle
// ships byte-for-byte, relative to the bundle root.
func LockedAssets() []string { return append([]string{}, lockedAssets...) }

// BundleBase returns the files every report bundle starts from, keyed by
// path: index.html, trail.css (the Folio's stylesheet plus extraCSS), and the
// locked assets byte for byte.
func BundleBase(html []byte, extraCSS string) (map[string][]byte, error) {
	css, err := fs.ReadFile(Assets, TrailReference+"/trail.css")
	if err != nil {
		return nil, fmt.Errorf("reference stylesheet missing from the binary")
	}
	files := map[string][]byte{"index.html": html, "trail.css": append(css, extraCSS...)}
	for _, name := range lockedAssets {
		if files[name], err = fs.ReadFile(Assets, TrailReference+"/"+name); err != nil {
			return nil, fmt.Errorf("reference asset %s missing from the binary", name)
		}
	}
	return files, nil
}

// WriteBundle writes files to dir in name order. With pruneMedia, regular
// files in media/ that files does not hold — an older page's proof — go first.
func WriteBundle(dir string, files map[string][]byte, pruneMedia bool) error {
	if entries, err := os.ReadDir(filepath.Join(dir, "media")); pruneMedia && err == nil {
		for _, e := range entries {
			if _, keep := files["media/"+e.Name()]; !keep && e.Type().IsRegular() {
				if err := os.Remove(filepath.Join(dir, "media", e.Name())); err != nil {
					return fmt.Errorf("cannot remove stale media/%s", e.Name())
				}
			}
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fmt.Errorf("cannot create %s", filepath.Dir(name))
		}
		if err := os.WriteFile(p, files[name], 0o644); err != nil {
			return fmt.Errorf("cannot write %s", name)
		}
	}
	return nil
}
