package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"chimera/pkg/inlet"
	"chimera/pkg/lane"
	"chimera/pkg/secretscan"
)

var flagAddr = flagSpec{Long: "addr", Arg: "host:port", Help: "address to listen on (default 127.0.0.1:8787)"}

const (
	defaultServeAddr = "127.0.0.1:8787"
	// maxRequestBody bounds a command request: arguments and flags, never data.
	maxRequestBody = 1 << 20
)

// httpStatus maps an exit code to the status of the answer (DESIGN.md §1.6).
var httpStatus = map[int]int{ExitOK: http.StatusOK, ExitError: http.StatusUnprocessableEntity, ExitUsage: http.StatusBadRequest, ExitPending: http.StatusAccepted}

// apiServer serves the command table over HTTP. It has no behavior of its
// own: a request becomes an Invocation of the same Run a terminal reaches, so
// the two surfaces cannot drift apart.
type apiServer struct {
	inv      Invocation // environment and directory every request runs in
	config   string     // --config the server was started with; "" for discovery
	token    string     // bearer token; "" only on a loopback listener
	inlet    http.Handler
	sink     *errorSink
	gate     *secretscan.Scanner
	started  time.Time
	mux      *http.ServeMux
	muxOnce  sync.Once
	log      func(line string)
	writerMu sync.Mutex // one writing command at a time; reads run alongside
}

// apiRequest is the body of a POST: the command's positionals and flags.
type apiRequest struct {
	Args  []string                   `json:"args"`
	Flags map[string]json.RawMessage `json:"flags"`
}

// encode renders an object exactly as a command's --json does: one line, no
// HTML escaping, so both surfaces answer the same bytes.
func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return b.Bytes()
}

func loopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *apiServer) fail(w http.ResponseWriter, status, code int, command, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Chimera-Exit", strconv.Itoa(code))
	w.WriteHeader(status)
	w.Write(encode(errorJSON{Schema: "chimera.error/v1", Code: code, Command: command, Message: message, Findings: []any{}}))
}

// sameSite refuses what no request may carry, token or not, /healthz
// included (DESIGN.md §1.6): another origin's Origin, and, without a token, a
// Host that is not loopback — the name a rebinding page would arrive under.
func (s *apiServer) sameSite(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		if u, err := url.Parse(origin); err != nil || u.Host != r.Host {
			s.fail(w, http.StatusForbidden, ExitError, "", "serve: cross-origin request refused; nothing was attempted")
			return false
		}
	}
	if s.token == "" && !loopbackHost(r.Host) {
		s.fail(w, http.StatusForbidden, ExitError, "", "serve: host is not loopback; nothing was attempted")
		return false
	}
	return true
}

// guard decides who may reach the command endpoints. With a token, its
// bearer. Without one the listener is loopback, and a request must also name
// a loopback host, so a page that rebinds a hostname to 127.0.0.1 is refused.
// A request a browser sent from another origin is refused either way.
func (s *apiServer) guard(w http.ResponseWriter, r *http.Request) bool {
	if !s.sameSite(w, r) {
		return false
	}
	if s.token == "" {
		return true
	}
	got := ""
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "Bearer ") {
		got = strings.TrimSpace(a[7:])
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		s.fail(w, http.StatusUnauthorized, ExitError, "", "serve: bearer token missing or wrong; nothing was attempted")
		return false
	}
	return true
}

// statusWriter remembers what was answered, for the access line.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// ServeHTTP implements http.Handler.
func (s *apiServer) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w := &statusWriter{ResponseWriter: rw, status: http.StatusOK}
	began := time.Now()
	defer func() {
		if v := recover(); v != nil {
			// A panic is a server error: answered as one, and forwarded.
			s.sink.capture(fmt.Sprint(v), r.URL.Path, s.gate)
			s.fail(w, http.StatusInternalServerError, ExitError, "", "serve: internal error; the request did not complete")
		}
		// The access line carries the path only: a query string or a body may
		// hold what a flag was given.
		s.log(strings.TrimSpace(string(encode(accessLine{began.UTC().Format(time.RFC3339), r.Method, r.URL.Path, w.status,
			w.Header().Get("X-Chimera-Exit"), time.Since(began).Milliseconds()}))))
	}()
	s.routes().ServeHTTP(w, r)
}

// accessLine is one line of the access log.
type accessLine struct {
	At     string `json:"at"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Exit   string `json:"exit"`
	MS     int64  `json:"ms"`
}

// routes is the whole routing table: the health probe, and everything else.
func (s *apiServer) routes() *http.ServeMux {
	s.muxOnce.Do(func() {
		s.mux = http.NewServeMux()
		s.mux.HandleFunc("/healthz", s.health)
		s.mux.HandleFunc("/", s.dispatch)
	})
	return s.mux
}

// dispatch routes the Inlet, the command table, and each command.
func (s *apiServer) dispatch(w http.ResponseWriter, r *http.Request) {
	switch path := strings.TrimSuffix(r.URL.Path, "/"); {
	case path == inlet.Path:
		// The Inlet answers for itself: its callers are browsers holding an
		// edge session, not this server's token (PRODUCT.md §2.6).
		if s.inlet == nil {
			s.fail(w, http.StatusNotFound, ExitUsage, "", "serve: inlet: not configured; set the inlet block in chimera.yaml")
			return
		}
		s.inlet.ServeHTTP(w, r)
	case path == "/v1":
		if !s.guard(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			s.fail(w, http.StatusMethodNotAllowed, ExitUsage, "", "serve: /v1 answers GET; nothing was attempted")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Chimera-Exit", "0")
		w.Write(encode(helpData(func(*command) bool { return true })))
	case strings.HasPrefix(path, "/v1/"):
		if !s.guard(w, r) {
			return
		}
		s.command(w, r, path)
	default:
		s.fail(w, http.StatusNotFound, ExitUsage, "", "serve: no such endpoint; GET /v1 lists the commands")
	}
}

// health is GET /healthz: runtime status and the release actually running,
// read from the binary's own build information. It needs no token, so that a
// probe can reach it, and says nothing a caller could not learn from that;
// the Origin and Host rules hold for it as for every other request.
func (s *apiServer) health(w http.ResponseWriter, r *http.Request) {
	// The release is whatever this binary was built from: readVersion reads
	// debug.ReadBuildInfo (module version, vcs.revision, vcs.modified).
	v := readVersion()
	exposed := 0
	for _, c := range commands {
		if !c.Local {
			exposed++
		}
	}
	body := encode(struct {
		Schema   string `json:"schema"`
		Status   string `json:"status"`
		Version  string `json:"version"`
		Release  string `json:"release"`
		Modified bool   `json:"modified"`
		Go       string `json:"go"`
		Commands int    `json:"commands"`
		Inlet    bool   `json:"inlet"`
		UptimeMS int64  `json:"uptime_ms"`
	}{"chimera.health/v1", "ok", v.Version, v.Revision, v.Modified, v.Go, exposed, s.inlet != nil, time.Since(s.started).Milliseconds()})
	if !s.sameSite(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

func commandAt(path string) *command {
	for _, c := range commands {
		if !c.Local && route(c) == path {
			return c
		}
	}
	return nil
}

// flagArgs renders one flag of a request as command-line arguments. The
// value's JSON type must suit the flag: a boolean for a switch, a string or a
// number for a value, an array only where the flag repeats.
func flagArgs(spec flagSpec, raw json.RawMessage) ([]string, error) {
	label := "--" + spec.Long
	one := func(v string) []string {
		if spec.Long == "k" {
			return []string{"-K", v} // short-only (DESIGN.md §1.1)
		}
		return []string{label + "=" + v}
	}
	var b bool
	var str string
	var num json.Number
	var list []string
	switch {
	case spec.Arg == "":
		if json.Unmarshal(raw, &b) != nil {
			if json.Unmarshal(raw, &str) != nil || (str != "true" && str != "false") {
				return nil, fmt.Errorf("%s: takes true or false", label)
			}
			b = str == "true"
		}
		if !b {
			return nil, nil
		}
		return []string{label}, nil
	case json.Unmarshal(raw, &str) == nil:
		return one(str), nil
	case json.Unmarshal(raw, &num) == nil:
		return one(num.String()), nil
	case spec.Multi && json.Unmarshal(raw, &list) == nil:
		var out []string
		for _, v := range list {
			out = append(out, one(v)...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s: takes a string or a number", label)
}

// argv turns a request into the arguments of the command it names. Flags the
// server owns are not the caller's to set: --json is always on, and --config
// is the server's own.
func (s *apiServer) argv(cmd *command, req apiRequest) ([]string, error) {
	specs := map[string]flagSpec{flagQuiet.Long: flagQuiet}
	for _, f := range cmd.Flags {
		specs[f.Long] = f
	}
	out := append(append([]string{}, cmd.Path...), "--json")
	if s.config != "" {
		out = append(out, "--config="+s.config)
	}
	names := make([]string, 0, len(req.Flags))
	for name := range req.Flags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "json" {
			continue
		}
		spec, ok := specs[name]
		if !ok {
			if name == "config" || name == "help" {
				return nil, fmt.Errorf("--%s: not available over HTTP", name)
			}
			return nil, fmt.Errorf("--%s: unknown flag", name)
		}
		args, err := flagArgs(spec, req.Flags[name])
		if err != nil {
			return nil, err
		}
		out = append(out, args...)
	}
	// Positionals follow "--", so none can be read as a flag.
	return append(append(out, "--"), req.Args...), nil
}

// decode reads the request: a JSON body for POST; for GET, repeated arg
// parameters for positionals and every other parameter as a flag.
func decode(w http.ResponseWriter, r *http.Request) (apiRequest, error) {
	req := apiRequest{Flags: map[string]json.RawMessage{}}
	if r.Method == http.MethodGet {
		for name, values := range r.URL.Query() {
			if name == "arg" {
				continue
			}
			raw, _ := json.Marshal(values)
			if len(values) == 1 {
				raw, _ = json.Marshal(values[0])
			}
			req.Flags[name] = raw
		}
		req.Args = r.URL.Query()["arg"]
		return req, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		return req, fmt.Errorf("request body unreadable or over %d bytes", maxRequestBody)
	}
	// A page cannot send application/json to another origin without asking
	// first, and this server never says yes. So a POST that declares any
	// other type, or carries a body and declares none, is refused: a form
	// post from a page is never a command.
	declared := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(declared); (declared != "" || len(bytes.TrimSpace(body)) > 0) && (err != nil || mt != "application/json") {
		return req, fmt.Errorf("body must be application/json")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return req, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf(`body must be {"args":[…],"flags":{…}}`)
	}
	if req.Flags == nil {
		req.Flags = map[string]json.RawMessage{}
	}
	return req, nil
}

func (s *apiServer) command(w http.ResponseWriter, r *http.Request, path string) {
	cmd := commandAt(path)
	if cmd == nil {
		s.fail(w, http.StatusNotFound, ExitUsage, "", "serve: no such command; GET /v1 lists the commands")
		return
	}
	switch {
	case r.Method == http.MethodPost, r.Method == http.MethodGet && cmd.Reads:
	case r.Method == http.MethodGet:
		w.Header().Set("Allow", "POST")
		s.fail(w, http.StatusMethodNotAllowed, ExitUsage, cmd.name(), cmd.name()+": writes, so it answers POST only; nothing was attempted")
		return
	default:
		w.Header().Set("Allow", "GET, POST")
		s.fail(w, http.StatusMethodNotAllowed, ExitUsage, cmd.name(), cmd.name()+": method not allowed; nothing was attempted")
		return
	}
	req, err := decode(w, r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, ExitUsage, cmd.name(), cmd.name()+": "+err.Error()+"; nothing was attempted")
		return
	}
	args, err := s.argv(cmd, req)
	if err != nil {
		s.fail(w, http.StatusBadRequest, ExitUsage, cmd.name(), cmd.name()+": "+err.Error()+"; nothing was attempted")
		return
	}
	requested := time.Now() // a lane's queued phase counts the wait for its turn
	if !cmd.Reads {
		s.writerMu.Lock()
		defer s.writerMu.Unlock()
	}
	var out, errb bytes.Buffer
	// The request's context is the command's: a caller that hangs up cancels
	// the work, exactly as an interrupt does at a terminal.
	code := Run(r.Context(), Invocation{Args: args, Env: s.inv.Env, Dir: s.inv.Dir, Stdout: &out, Stderr: &errb, Requested: requested})
	if out.Len() == 0 && code == ExitOK {
		// An empty stream (ledger dump of an empty Ledger) is an answer: the
		// command's --json, byte for byte, is no bytes at all.
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("X-Chimera-Exit", strconv.Itoa(code))
		w.WriteHeader(httpStatus[code])
		return
	}
	if out.Len() == 0 {
		// Every command answers --json with an object; if one ever does not,
		// the exit code still has to reach the caller as data.
		lines := strings.Split(strings.TrimSpace(errb.String()), "\n")
		s.fail(w, httpStatus[code], code, cmd.name(), strings.TrimPrefix(lines[len(lines)-1], "chimera: "))
		return
	}
	kind := "application/json"
	if bytes.Count(out.Bytes(), []byte("\n")) > 1 {
		kind = "application/x-ndjson" // a stream: one object per line
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("X-Chimera-Exit", strconv.Itoa(code))
	w.WriteHeader(httpStatus[code])
	w.Write(out.Bytes())
}

// errorSink forwards server errors to the operator's error tracker as a
// Sentry-protocol envelope. The DSN comes from the environment alone
// (CHIMERA_SENTRY_DSN) and is never printed; without it nothing is sent.
type errorSink struct {
	endpoint, auth, release string
	client                  *http.Client
}

// newErrorSink parses a DSN (https://<key>@<host>/<project>) into the
// envelope endpoint it names.
func newErrorSink(dsn, release string) (*errorSink, error) {
	if dsn == "" {
		return nil, nil
	}
	u, err := url.Parse(dsn)
	project := ""
	if err == nil {
		project = strings.Trim(u.Path, "/")
	}
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User.Username() == "" || u.Host == "" || project == "" {
		return nil, fmt.Errorf("not a DSN of the form https://<key>@<host>/<project>")
	}
	return &errorSink{
		endpoint: u.Scheme + "://" + u.Host + "/api/" + project + "/envelope/",
		auth:     "Sentry sentry_version=7, sentry_client=chimera, sentry_key=" + u.User.Username(),
		release:  release, client: &http.Client{Timeout: 3 * time.Second},
	}, nil
}

// capture sends one error event. The message is screened first: what the
// gate matches leaves as rule IDs, never as a value.
func (k *errorSink) capture(message, route string, gate *secretscan.Scanner) {
	if k == nil {
		return
	}
	if gate != nil {
		if findings := gate.Scan("", []byte(message)); len(findings) > 0 {
			message = "[screened: " + strings.Join(secretscan.Rules(findings), ", ") + "]"
		}
	}
	var id [16]byte
	rand.Read(id[:])
	eventID := hex.EncodeToString(id[:])
	now := time.Now().UTC().Format(time.RFC3339)
	header, _ := json.Marshal(map[string]string{"event_id": eventID, "sent_at": now})
	event, _ := json.Marshal(map[string]any{"event_id": eventID, "timestamp": now, "platform": "go", "level": "error", "logger": "chimera.serve",
		"release": k.release, "message": message, "tags": map[string]string{"route": route}})
	body := string(header) + "\n" + `{"type":"event"}` + "\n" + string(event) + "\n"
	req, err := http.NewRequest(http.MethodPost, k.endpoint, strings.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-sentry-envelope")
	req.Header.Set("X-Sentry-Auth", k.auth)
	if resp, err := k.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// The server runs the command table, so its own entry joins the table here,
// after the table exists; it is the one command that is not also an endpoint.
func init() {
	commands = append(commands, &command{
		Path: []string{"serve"}, Summary: "serve every command over HTTP: POST /v1/<noun>/<verb>", Local: true,
		Detail: []string{
			"Each command is an endpoint. POST {\"args\":[…],\"flags\":{…}} runs it with",
			"--json and answers its object; a command that writes nothing also answers",
			"GET, flags as query parameters and positionals as arg=. The exit code is",
			"the status — 0→200, 1→422, 2→400, 3→202 — and the X-Chimera-Exit header.",
			"GET /v1 is the command table (chimera.help/v1); GET /healthz the release.",
			"POST /v1/inlet/nit is the Inlet when the inlet block is configured.",
			"With CHIMERA_SERVE_TOKEN set, /v1 needs Authorization: Bearer <token>;",
			"without it the server listens on loopback only. One writing command",
			"runs at a time; a caller that hangs up cancels its command.",
		},
		Flags: []flagSpec{flagAddr},
		Run:   runServe,
	})
}

func runServe(c *ctx) error {
	addr := c.flags["addr"]
	if addr == "" {
		addr = defaultServeAddr
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return usageErr("--addr", "must be host:port", "nothing was attempted")
	}
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	token := cfg.Secrets["CHIMERA_SERVE_TOKEN"]
	if token == "" && !loopbackHost(host) {
		// Every endpoint is a command: an open listener would hand the
		// repository, the store, and the forge to whoever can reach it.
		return usageErr("--addr", "not loopback and CHIMERA_SERVE_TOKEN is "+cfg.Redacted("CHIMERA_SERVE_TOKEN"), "export a token, or listen on 127.0.0.1")
	}
	gate, err := c.gate(cfg)
	if err != nil {
		return err
	}
	sink, err := newErrorSink(cfg.Secrets["CHIMERA_SENTRY_DSN"], readVersion().Revision)
	if err != nil {
		return usageErr("CHIMERA_SENTRY_DSN", err.Error(), "nothing was attempted")
	}
	var logMu sync.Mutex
	s := &apiServer{inv: c.inv, config: c.abs(c.flags["config"]), token: token, sink: sink, gate: gate, started: time.Now(),
		log: func(line string) {
			if c.quiet {
				return
			}
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintln(c.inv.Stderr, line)
		}}
	if inletConfigured(cfg) {
		// An inlet that cannot tell an owner from anyone else must not start.
		h, err := c.openInlet(cfg)
		if err != nil {
			return err
		}
		defer h.Close()
		s.inlet = h
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return &cliError{code: ExitError, object: "--addr", msg: "cannot listen on " + addr, next: "nothing is being served"}
	}
	// Every request's context descends from the command's own, so an
	// interrupt reaches the commands that are running, not only the listener.
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return c }}
	exposed := 0
	for _, cmd := range commands {
		if !cmd.Local {
			exposed++
		}
	}
	access := "loopback only, no token"
	if token != "" {
		access = "bearer token required"
	}
	c.info("serve: listening on http://%s  %d commands under /v1, GET /healthz; %s", ln.Addr(), exposed, access)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			sink.capture("listener stopped", "", gate)
			return &cliError{code: ExitError, object: "serve", msg: "listener stopped", next: "nothing is being served"}
		}
	case <-c.Done():
		// Interrupted: stop accepting. Running commands have seen the cancel
		// through their request contexts; wait for them to tear down.
		// The wait outlasts the longest sandbox teardown, so that no
		// sandbox is left running when the server exits.
		shut, cancel := context.WithTimeout(context.WithoutCancel(c), lane.TeardownTimeout+time.Minute)
		defer cancel()
		srv.Shutdown(shut)
	}
	return nil
}
