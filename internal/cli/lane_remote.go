package cli

import (
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"chimera/pkg/capsule"
	"chimera/pkg/config"
	"chimera/pkg/gitx"
	"chimera/pkg/lane"
)

var (
	flagRemote  = flagSpec{Long: "remote", Inline: true, Help: "clone --base from the forge in the sandbox; no local checkout"}
	flagRunRepo = flagSpec{Long: "repo", Arg: "name|url", Help: "owner/name or clone URL; a URL or --remote needs no checkout"}
	ownerRepoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// laneRemote decides where a run's base comes from. It returns nil for a
// lane provisioned from the local checkout (the default inside one) and a
// Remote for a worktree-free lane: with --remote or a --repo URL, outside a
// work tree, or when --repo names a repository other than the checkout's
// origin. repo is the name the Capsule records.
func (c *ctx) laneRemote(cfg *config.Config, root string) (src *lane.Remote, repo string, err error) {
	repo = c.flags["repo"]
	var rawURL string
	if strings.Contains(repo, "://") {
		rawURL, repo = repo, repoFromURL(repo)
	}
	explicit := c.flags["remote"] == "true" || rawURL != ""
	if root != "" && !explicit {
		if repo == "" {
			return nil, c.repoName(cfg, root), nil
		}
		origin, oerr := gitx.Run(c, root, "remote", "get-url", "origin")
		if oerr != nil || originMatches(string(origin), repo) {
			return nil, repo, nil
		}
	}
	if repo == "" && cfg.Forge.Kind == "github" {
		repo = strings.Trim(cfg.Forge.Repo, "/")
	}
	if repo == "" {
		repo = c.repoName(cfg, "")
	}
	var token string
	if rawURL == "" {
		if !ownerRepoRE.MatchString(repo) {
			if root == "" && !explicit {
				return nil, "", failed("repository", errNotWorkTree, "run inside a git work tree or pass --repo <owner/name>")
			}
			return nil, "", usageErr("--repo", "must be owner/name for a worktree-free lane", "nothing ran")
		}
		rawURL, token = forgeCloneURL(cfg, repo)
	}
	if err := lane.CheckRemoteURL(rawURL); err != nil || repo == "" {
		msg := "names no repository"
		if err != nil {
			msg = err.Error()
		}
		return nil, "", usageErr("--repo", msg, "nothing ran")
	}
	return &lane.Remote{URL: rawURL, Env: lane.TokenEnv(token)}, repo, nil
}

var errNotWorkTree = errors.New("not a git work tree")

// forgeCloneURL is the HTTPS clone URL of owner/name on the configured
// GitHub forge (github.com unless forge.api names an Enterprise host), and
// the forge token to fetch it with. The token goes only to the forge's own
// URL, never to a caller-supplied one, and only to Git on this host.
func forgeCloneURL(cfg *config.Config, repo string) (rawURL, token string) {
	host := "https://github.com"
	if cfg.Forge.Kind == "github" && cfg.Forge.API != "" {
		if u, err := url.Parse(cfg.Forge.API); err == nil && u.Host != "" {
			// An Enterprise API root is <host>/api/v3; the public one is api.<host>.
			host = u.Scheme + "://" + strings.TrimPrefix(u.Host, "api.")
		}
	}
	if cfg.Forge.Kind == "github" {
		token = cfg.Secrets["CHIMERA_FORGE_TOKEN"]
	}
	return host + "/" + repo + ".git", token
}

// repoFromURL names the repository a clone URL points at: its last two path
// segments without .git, so https://example.com/acme/widget.git is acme/widget.
func repoFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	segs := strings.Split(strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git"), "/")
	if len(segs) > 2 {
		segs = segs[len(segs)-2:]
	}
	return strings.Trim(strings.Join(segs, "/"), "/")
}

// originMatches reports whether a Git remote URL (https, ssh, scp-like or a
// path) names repo, an owner/name pair, ignoring case and a .git suffix.
func originMatches(origin, repo string) bool {
	o := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(origin), "/"), ".git"))
	if i := strings.Index(o, "://"); i >= 0 {
		o = o[i+3:]
	} else if j := strings.IndexByte(o, ':'); j >= 0 && !strings.Contains(o[:j], "/") {
		o = o[j+1:] // scp-like: user@host:owner/name
	}
	want := strings.ToLower(strings.Trim(repo, "/"))
	return o == want || strings.HasSuffix(o, "/"+want)
}

// proofEntry is one kept proof file in run --json output.
type proofEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	URI    string `json:"uri"`
}

// proofURIs locates each proof member of a stored Capsule in the object
// store: file:// for a directory store, s3://<bucket>/<key> otherwise.
func proofURIs(cfg *config.Config, addr string, members []capsule.Member) ([]proofEntry, []string) {
	entries, uris := []proofEntry{}, []string{}
	a, err := capsule.ParseAddress(addr)
	if err != nil {
		return entries, uris
	}
	for _, m := range members {
		key := a.Key(m.Path)
		uri := "s3://" + cfg.Store.Bucket + "/" + key
		if u, err := url.Parse(cfg.Store.Endpoint); err == nil && u.Scheme == "file" {
			uri = (&url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(u.Path, filepath.FromSlash(key)))}).String()
		}
		entries = append(entries, proofEntry{Path: m.Path, SHA256: m.SHA256, Size: m.Size, URI: uri})
		uris = append(uris, uri)
	}
	return entries, uris
}
