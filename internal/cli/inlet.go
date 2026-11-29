package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"chimera/pkg/config"
	"chimera/pkg/forge"
	"chimera/pkg/gitx"
	"chimera/pkg/inlet"
	"chimera/pkg/land"
)

var (
	flagText      = flagSpec{Long: "text", Arg: "text", Help: "what should be different"}
	flagURL       = flagSpec{Long: "url", Arg: "url", Help: "page the nit is about"}
	flagSelector  = flagSpec{Long: "selector", Arg: "css", Help: "element the nit is about"}
	flagViewportW = flagSpec{Long: "viewport-w", Arg: "px", Help: "viewport width in CSS pixels (payload viewport.w)"}
	flagViewportH = flagSpec{Long: "viewport-h", Arg: "px", Help: "viewport height in CSS pixels (payload viewport.h)"}
	flagDPR       = flagSpec{Long: "dpr", Arg: "ratio", Help: "device pixel ratio (payload viewport.dpr)"}
	flagDay       = flagSpec{Long: "day", Arg: "YYYY-MM-DD", Help: "only entries received on this UTC day"}
	flagInbox     = flagSpec{Long: "limit", Arg: "n", Help: "most entries to print, newest first (default 20)"}
)

// inletConfigured reports whether chimera.yaml has an inlet block at all:
// any field of it set, so that half of one (a repo and its origins, say,
// with no way to tell an owner) is refused by openInlet instead of ignored.
func inletConfigured(cfg *config.Config) bool {
	return !reflect.ValueOf(cfg.Inlet).IsZero()
}

// openInlet builds the Inlet handler from the config: the same handler
// whether 'chimera serve' mounts it or 'chimera inlet nit' calls it once.
func (c *ctx) openInlet(cfg *config.Config) (*inlet.Handler, error) {
	opts, err := inlet.OptionsFromConfig(cfg)
	if err != nil {
		return nil, usageErr("inlet", err.Error(), "nothing was attempted")
	}
	root, err := gitx.Toplevel(c, c.inv.Dir)
	if err != nil {
		return nil, failed("repository", err, "the inlet needs a clone of the repository it proposes changes to")
	}
	store, err := c.openStore(cfg)
	if err != nil {
		return nil, err
	}
	f, err := c.openForge(cfg, root)
	if err != nil {
		return nil, err
	}
	gate, err := c.gate(cfg)
	if err != nil {
		return nil, err
	}
	pr := &inlet.BranchPR{RepoDir: root, Forge: f, Branch: opts.FolioBranch, Target: opts.Target, Store: store, Gate: gate, Repo: opts.Repo}
	if remote := cfg.Land.Remote; remote != "" {
		// The forge is not this clone: objects travel over the Git remote.
		ws := &land.GitWorkspace{Dir: root, Remote: remote}
		pr.Publish = func(ctx context.Context, sha forge.SHA) error {
			_, err := ws.Publish(ctx, sha)
			return err
		}
		pr.Fetch = func(ctx context.Context, sha forge.SHA) error {
			_, err := gitx.RunInput(ctx, root, nil, []string{"GIT_TERMINAL_PROMPT=0"}, "fetch", "--quiet", "--no-tags", remote, string(sha))
			return err
		}
	}
	h, err := inlet.New(opts, inlet.Deps{Store: store, Forge: f, FolioPR: pr, Gate: gate,
		Folio: inlet.GitFolio(root, f, opts.FolioBranch, opts.Target),
		Log:   func(format string, a ...any) { c.info(format, a...) }})
	if err != nil {
		return nil, usageErr("inlet", strings.TrimPrefix(err.Error(), "inlet: "), "nothing was attempted")
	}
	return h, nil
}

// answer collects what a handler writes, for a caller in the same process.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header         { return a.header }
func (a *answer) WriteHeader(code int)        { a.status = code }
func (a *answer) Write(p []byte) (int, error) { return a.body.Write(p) }

// runInletNit hands one nit to the Inlet handler, in process: the request a
// <chimera-nit> element would have posted, with the same routing and guards.
// The caller is an owner only if CHIMERA_INLET_TOKEN holds an edge token that
// verifies; anyone else's nit goes to the triage inbox.
func runInletNit(c *ctx) error {
	nit := inlet.Nit{Schema: inlet.NitSchema, URL: c.flags["url"], Selector: c.flags["selector"], Text: c.flags["text"]}
	if strings.TrimSpace(nit.Text) == "" {
		return usageErr("--text", "is required", "nothing was sent")
	}
	vp, err := viewportFlags(c.flags)
	if err != nil {
		return err
	}
	nit.Viewport = vp
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	h, err := c.openInlet(cfg)
	if err != nil {
		return err
	}
	// Close waits for a flush in progress; proposals still inside their
	// debounce window stay in the store for the next inlet to carry.
	defer h.Close()
	body, _ := json.Marshal(nit)
	req, err := http.NewRequestWithContext(c, http.MethodPost, "http://localhost"+inlet.Path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token := cfg.Secrets["CHIMERA_INLET_TOKEN"]; token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.RemoteAddr = "127.0.0.1:0"
	ans := &answer{header: http.Header{}, status: http.StatusOK}
	h.ServeHTTP(ans, req)
	var res inlet.Response
	if err := json.Unmarshal(ans.body.Bytes(), &res); err != nil {
		return &cliError{code: ExitError, object: "inlet", msg: "unreadable answer", next: "the nit may not have been recorded"}
	}
	if c.json {
		if err := c.emitJSON(res); err != nil {
			return err
		}
	} else {
		rows := [][]string{{"STATUS", res.Status}}
		for _, kv := range [][2]string{{"REASON", res.Reason}, {"INTENT", short(res.Intent)}, {"CLAUSE", res.Clause}, {"BRANCH", res.Branch}, {"RULING", res.Ruling}} {
			if kv[1] != "" {
				rows = append(rows, []string{kv[0], kv[1]})
			}
		}
		fmt.Fprint(c.inv.Stdout, grid(rows))
	}
	detail := res.Status
	if res.Reason != "" {
		detail += " (" + res.Reason + ")"
	}
	switch {
	case res.Status == inlet.StatusFolio:
		// Accepted, not yet in the pull request: the debounce window decides when.
		return &cliError{code: ExitPending, object: "inlet", msg: fmt.Sprintf("nit joined the Folio pull request queue (%d pending)", res.Pending),
			next: "a running 'chimera serve' carries it after the debounce window", noJSON: true}
	case ans.status == http.StatusBadRequest:
		return &cliError{code: ExitUsage, object: "inlet", msg: "nit refused: " + detail, next: "nothing was recorded", noJSON: true}
	case ans.status >= 400:
		return &cliError{code: ExitError, object: "inlet", msg: "nit refused: " + detail, next: "nothing was recorded", noJSON: true}
	}
	c.info("inlet nit: %s", detail)
	return nil
}

// inboxEntry is one triage entry as 'inlet inbox' reports it.
type inboxEntry struct {
	Key        string          `json:"key"`
	ReceivedAt string          `json:"received_at"`
	Owner      bool            `json:"owner"`
	Reason     string          `json:"reason"`
	Nit        json.RawMessage `json:"nit"`  // the body, when it is JSON; else null
	Text       string          `json:"text"` // the body, when it is not JSON but is text
	Bytes      int             `json:"bytes"`
}

type inboxResult struct {
	Schema  string       `json:"schema"`
	Repo    string       `json:"repo"`
	Day     string       `json:"day"`
	Total   int          `json:"total"`
	Entries []inboxEntry `json:"entries"`
}

var dayRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// runInletInbox reads the triage inbox: what everyone who is not an owner
// said, and the owner nits that could not be routed. It runs nothing the
// entries say; it only prints them.
func runInletInbox(c *ctx) error {
	day := c.flags["day"]
	if day != "" && !dayRE.MatchString(day) {
		return usageErr("--day", "must be YYYY-MM-DD", "nothing read")
	}
	limit := 20
	if v := c.flags["limit"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return usageErr("--limit", "must be a positive integer", "nothing read")
		}
		limit = n
	}
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	repo := c.flags["repo"]
	for _, r := range []string{cfg.Inlet.Repo, cfg.Forge.Repo} {
		if repo == "" {
			repo = r
		}
	}
	if repo == "" && len(cfg.Tenant.Repos) == 1 {
		repo = cfg.Tenant.Repos[0]
	}
	if repo == "" {
		return usageErr("--repo", "repository name not configured", "set inlet.repo or pass --repo")
	}
	store, err := c.openStore(cfg)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("inlet/%s/triage/", repo)
	keys, err := store.List(c, prefix+day)
	if err != nil {
		return remoteErr("store", err, "nothing read")
	}
	res := inboxResult{Schema: "chimera.inlet.inbox/v1", Repo: repo, Day: day, Total: len(keys), Entries: []inboxEntry{}}
	// Keys sort by day, then sequence: the newest are last.
	for i := len(keys) - 1; i >= 0 && len(res.Entries) < limit; i-- {
		raw, err := store.Get(c, keys[i])
		if err != nil {
			return remoteErr(keys[i], err, "inbox incomplete")
		}
		var e inlet.Entry
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		ie := inboxEntry{Key: keys[i], ReceivedAt: e.ReceivedAt.UTC().Format("2006-01-02T15:04:05Z"), Owner: e.Owner, Reason: e.Reason, Bytes: len(e.Body)}
		switch {
		case json.Valid(e.Body):
			ie.Nit = json.RawMessage(e.Body)
		case utf8.Valid(e.Body):
			ie.Text = string(e.Body)
		}
		res.Entries = append(res.Entries, ie)
	}
	if c.json {
		return c.emitJSON(res)
	}
	if len(res.Entries) == 0 {
		c.info("inlet inbox: empty")
		return nil
	}
	rows := [][]string{{"RECEIVED", "FROM", "REASON", "BODY"}}
	for _, e := range res.Entries {
		from := "anyone"
		if e.Owner {
			from = "owner"
		}
		body := e.Text
		if e.Nit != nil {
			body = string(e.Nit)
		}
		rows = append(rows, []string{e.ReceivedAt, from, dash(e.Reason), oneLine(body, 120)})
	}
	fmt.Fprint(c.inv.Stdout, grid(rows))
	if res.Total > len(res.Entries) {
		c.info("inlet inbox: %d of %d entries shown; raise --limit for more", len(res.Entries), res.Total)
	}
	return nil
}

// viewportFlags reads --viewport-w, --viewport-h, and --dpr into the
// viewport <chimera-nit> would have captured; an absent flag is 0, as an
// HTTP payload without the field is. A value out of the Inlet's range is a
// usage error, and the message never repeats it.
func viewportFlags(flags map[string]string) (inlet.Viewport, error) {
	var vp inlet.Viewport
	for _, f := range []struct {
		name string
		dst  *int
	}{{"viewport-w", &vp.W}, {"viewport-h", &vp.H}} {
		raw, ok := flags[f.name]
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 0 || n > inlet.MaxViewport {
			return vp, usageErr("--"+f.name, fmt.Sprintf("must be a whole number of pixels from 0 to %d", inlet.MaxViewport), "nothing was sent")
		}
		*f.dst = n
	}
	if raw, ok := flags["dpr"]; ok {
		d, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || d < 0 || d > inlet.MaxDPR || d != d {
			return vp, usageErr("--dpr", fmt.Sprintf("must be a ratio from 0 to %d", inlet.MaxDPR), "nothing was sent")
		}
		vp.DPR = d
	}
	return vp, nil
}
