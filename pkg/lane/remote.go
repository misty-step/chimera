package lane

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chimera/pkg/gitx"
)

// Remote is where a worktree-free lane fetches its base commit when there is
// no local checkout of the repository (PRODUCT.md §2.2).
type Remote struct {
	URL string // https://, ssh:// or file:// URL of the repository
	// Env is extra KEY=VALUE for Git on the Chimera host only (forge
	// credentials for a private repository). It never reaches a sandbox: a
	// Boat sandbox fetches with the credentials of its named environment.
	Env []string
}

// Cloner is a Runner that can provision a workspace from a Remote.
type Cloner interface {
	ProvisionRemote(ctx context.Context, src Remote, baseSHA string) (Workspace, error)
}

// CheckRemoteURL accepts an https, ssh or file URL with no embedded password,
// query or fragment. Credentials travel in Remote.Env or the sandbox
// environment, never in a URL that could be logged.
func CheckRemoteURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n'\"\\") {
		return fmt.Errorf("clone URL must be an https, ssh or file URL")
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" || u.User != nil {
			return fmt.Errorf("clone URL must not carry credentials")
		}
	case "ssh":
		if _, hasPassword := u.User.Password(); u.Host == "" || hasPassword {
			return fmt.Errorf("clone URL must not carry credentials")
		}
	case "file":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return fmt.Errorf("file clone URL must be absolute")
		}
	default:
		return fmt.Errorf("clone URL must be an https, ssh or file URL")
	}
	if u.Path == "" || u.Path == "/" {
		return fmt.Errorf("clone URL names no repository")
	}
	return nil
}

// TokenEnv returns Git configuration, passed through the environment so it is
// never written to disk or argv, that sends token as HTTP basic credentials.
func TokenEnv(token string) []string {
	if token == "" {
		return nil
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + basic}
}

// gitEnv never lets Git prompt: an unauthenticated private repository fails
// instead of hanging a lane.
func (r Remote) gitEnv() []string {
	return append([]string{"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true"}, r.Env...)
}

// ResolveRemoteBase resolves rev on the remote with git ls-remote: HEAD, a
// branch, a tag (peeled to its commit), or a full ref name. A full object ID
// is returned unchanged; the fetch that provisions the lane proves it exists.
func ResolveRemoteBase(ctx context.Context, src Remote, rev string) (string, error) {
	if err := CheckRemoteURL(src.URL); err != nil {
		return "", err
	}
	if rev == "" {
		rev = "HEAD"
	}
	if gitObjectID.MatchString(rev) {
		return rev, nil
	}
	if strings.HasPrefix(rev, "-") || strings.ContainsAny(rev, " \t\r\n*?[\\") {
		return "", fmt.Errorf("cannot resolve %q on the remote", rev)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := gitx.RunInput(ctx, "", nil, src.gitEnv(), "ls-remote", "--", src.URL, rev, rev+"^{}")
	if err != nil {
		return "", fmt.Errorf("ls-remote failed: %w", err)
	}
	refs := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		sha, ref, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if ok && gitObjectID.MatchString(sha) {
			refs[ref] = sha
		}
	}
	// Most specific first; a peeled annotated tag names its commit.
	for _, ref := range []string{rev, "refs/heads/" + rev, "refs/tags/" + rev + "^{}", "refs/tags/" + rev} {
		if sha, ok := refs[ref]; ok {
			return sha, nil
		}
	}
	return "", fmt.Errorf("cannot resolve %q on the remote", rev)
}

// fetchArgs fetch exactly baseSHA into the current (empty) repository:
// a shallow fetch by object ID first, then every branch and tag for servers
// that refuse unadvertised objects. It never writes a credential to config.
func fetchArgs(src Remote, baseSHA string) (shallow, full []string) {
	shallow = []string{"fetch", "-q", "--depth", "1", "--no-tags", "--", src.URL, baseSHA}
	full = []string{"fetch", "-q", "--no-tags", "--", src.URL, "+refs/heads/*:refs/chimera/heads/*", "+refs/tags/*:refs/chimera/tags/*"}
	return shallow, full
}

// ProvisionRemote implements Cloner: a private clone of src at baseSHA in a
// temporary directory. No local checkout of the repository is involved.
func (Local) ProvisionRemote(ctx context.Context, src Remote, baseSHA string) (Workspace, error) {
	if err := CheckRemoteURL(src.URL); err != nil {
		return nil, err
	}
	if !gitObjectID.MatchString(baseSHA) {
		return nil, fmt.Errorf("base must be a full commit ID")
	}
	root, err := os.MkdirTemp("", "chimera-lane-")
	if err != nil {
		return nil, fmt.Errorf("cannot create lane directory")
	}
	ws := &localWS{root: root, tree: filepath.Join(root, "tree"), out: filepath.Join(root, "out"), base: baseSHA}
	fail := func(err error) (Workspace, error) {
		os.RemoveAll(root)
		return nil, err
	}
	if err := os.Mkdir(ws.out, 0o755); err != nil {
		return fail(fmt.Errorf("cannot create lane directory"))
	}
	env := src.gitEnv()
	if _, err := gitx.RunInput(ctx, root, nil, env, "init", "-q", ws.tree); err != nil {
		return fail(err)
	}
	shallow, full := fetchArgs(src, baseSHA)
	if _, err := gitx.RunInput(ctx, ws.tree, nil, env, shallow...); err != nil {
		if _, err := gitx.RunInput(ctx, ws.tree, nil, env, full...); err != nil {
			return fail(fmt.Errorf("clone failed: %w", err))
		}
	}
	if _, err := gitx.RunInput(ctx, ws.tree, nil, env, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", baseSHA+"^{commit}"); err != nil {
		return fail(fmt.Errorf("clone failed: base %s is not a commit on the remote", short(baseSHA)))
	}
	return ws, nil
}

// ProvisionRemote implements Cloner: the sandbox itself fetches baseSHA from
// src and seeds the tree from it, exactly as Provision seeds it from an
// uploaded archive. src.Env is not sent: the sandbox fetches with the
// credentials of its named environment, or anonymously.
func (b Boat) ProvisionRemote(ctx context.Context, src Remote, baseSHA string) (Workspace, error) {
	if err := CheckRemoteURL(src.URL); err != nil {
		return nil, err
	}
	if !gitObjectID.MatchString(baseSHA) {
		return nil, fmt.Errorf("base must be a full commit ID")
	}
	return b.provision(ctx, func(ws *boatWS) error {
		shallow, full := fetchArgs(src, baseSHA)
		quote := func(args []string) string {
			q := make([]string, len(args))
			for i, a := range args {
				q[i] = shellQuote(a)
			}
			return strings.Join(q, " ")
		}
		script := "umask 077 && cd " + boatRoot + " && rm -rf src && git init -q src && cd src && export GIT_TERMINAL_PROMPT=0 && " +
			"{ git " + quote(shallow) + " || git " + quote(full) + "; } && " +
			"git cat-file -e " + baseSHA + "^{commit} && git archive --format=tar -o ../src.tar " + baseSHA + " && " +
			"tar -xf ../src.tar -C ../tree && cd .. && rm -rf src src.tar"
		if r := ws.sh(ctx, 10*time.Minute, script); r.ExitCode != 0 || r.Err != "" {
			return fmt.Errorf("boat clone failed")
		}
		return nil
	})
}
