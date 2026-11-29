package cli

import (
	"fmt"
	"strings"
)

func synopsis(c *command) string {
	s := c.name()
	if c.Args != "" {
		s += " " + c.Args
	}
	return s + " [--flags]"
}

func flagLabel(f flagSpec) string {
	s := "--" + f.Long
	if f.Short != 0 {
		s = fmt.Sprintf("-%c, %s", f.Short, s)
	}
	if f.Long == "k" {
		s = "-K"
	}
	if f.Arg != "" {
		s += " <" + f.Arg + ">"
	}
	return s
}

// table renders rows as aligned plain text with two-space gutters.
func table(indent string, rows [][2]string) string {
	w := 0
	for _, r := range rows {
		if n := len([]rune(r[0])); n > w {
			w = n
		}
	}
	var b strings.Builder
	for _, r := range rows {
		pad := w - len([]rune(r[0]))
		fmt.Fprintf(&b, "%s%s%s  %s\n", indent, r[0], strings.Repeat(" ", pad), r[1])
	}
	return b.String()
}

func commandRows(filter func(*command) bool) [][2]string {
	var rows [][2]string
	for _, c := range commands {
		if filter(c) {
			label := c.name()
			if c.Args != "" {
				label += " " + c.Args
			}
			rows = append(rows, [2]string{label, c.Summary})
		}
	}
	return rows
}

func flagRows(fs []flagSpec) [][2]string {
	rows := make([][2]string, len(fs))
	for i, f := range fs {
		rows[i] = [2]string{flagLabel(f), f.Help}
	}
	return rows
}

const exitLine = "exit codes: 0 ok, 1 error, 2 usage, 3 pending\n"

// helpTop lists one row per noun (with its verbs) and one per top-level verb,
// all read from the command table, so it stays within 24 lines.
func helpTop() string {
	var rows [][2]string
	seen := map[string]bool{}
	for _, c := range commands {
		if seen[c.Path[0]] {
			continue
		}
		seen[c.Path[0]] = true
		verbs := strings.Join(verbsOf(c.Path[0]), ", ")
		switch {
		case len(c.Path) == 1 && verbs != "":
			// A word that is a verb on its own and a noun with verbs of its own.
			rows = append(rows, [2]string{c.Path[0], c.Summary + "; verbs: " + verbs})
		case len(c.Path) == 1:
			rows = append(rows, [2]string{c.Path[0], c.Summary})
		default:
			rows = append(rows, [2]string{c.Path[0] + " <verb>", verbs})
		}
	}
	var b strings.Builder
	b.WriteString("usage: chimera <noun> <verb> [args] [--flags]\n")
	b.WriteString("       chimera <verb> [args] [--flags]\n\n")
	b.WriteString("commands:\n")
	b.WriteString(table("  ", rows))
	b.WriteString("\nglobal flags:\n")
	b.WriteString(table("  ", flagRows(globals)))
	b.WriteString("\n" + exitLine)
	return b.String()
}

// verbsOf lists the verbs of a noun, in table order.
func verbsOf(noun string) []string {
	var verbs []string
	for _, v := range commands {
		if len(v.Path) == 2 && v.Path[0] == noun {
			verbs = append(verbs, v.Path[1])
		}
	}
	return verbs
}

func helpGroup(group []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: chimera %s <verb> [args] [--flags]\n\n", group[0])
	b.WriteString("verbs:\n")
	b.WriteString(table("  ", commandRows(func(c *command) bool { return len(c.Path) == 2 && c.Path[0] == group[0] })))
	fmt.Fprintf(&b, "\nrun 'chimera %s <verb> --help' for flags\n", group[0])
	return b.String()
}

func helpCommand(c *command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: chimera %s\n\n%s\n", synopsis(c), c.Summary)
	if len(c.Detail) > 0 {
		b.WriteString("\n")
		for _, d := range c.Detail {
			b.WriteString(d + "\n")
		}
	}
	if len(c.Path) == 1 && len(verbsOf(c.Path[0])) > 0 {
		b.WriteString("\nverbs:\n")
		b.WriteString(table("  ", commandRows(func(v *command) bool { return len(v.Path) == 2 && v.Path[0] == c.Path[0] })))
	}
	b.WriteString("\nflags:\n")
	b.WriteString(table("  ", flagRows(append(append([]flagSpec{}, c.Flags...), globals...))))
	b.WriteString("\n" + exitLine)
	return b.String()
}

// helpJSON is chimera.help/v1: the command table as data, for a caller that
// would rather read the grammar than parse the help text. It is the same
// table that parses arguments, prints --help, and routes 'chimera serve'.
type helpJSON struct {
	Schema      string            `json:"schema"`
	Commands    []commandJSON     `json:"commands"`
	GlobalFlags []flagDoc         `json:"global_flags"`
	ExitCodes   map[string]string `json:"exit_codes"`
}

type commandJSON struct {
	Command string     `json:"command"`
	Path    []string   `json:"path"`
	Usage   string     `json:"usage"`
	Summary string     `json:"summary"`
	Detail  []string   `json:"detail"`
	Args    string     `json:"args"`
	MinArgs int        `json:"min_args"`
	MaxArgs int        `json:"max_args"` // -1 means any number
	Reads   bool       `json:"reads"`    // writes nothing, whatever its flags
	Flags   []flagDoc  `json:"flags"`
	HTTP    *routeJSON `json:"http"` // null for a command 'chimera serve' does not expose
}

type routeJSON struct {
	Route   string   `json:"route"`
	Methods []string `json:"methods"`
	// Body names the request schema when it is not the command line
	// ({"args","flags"}): the Inlet takes chimera.nit/v1, as <chimera-nit> posts.
	Body string `json:"body,omitempty"`
}

type flagDoc struct {
	Name   string `json:"name"` // the key in an HTTP request's flags object
	Flag   string `json:"flag"` // as typed on the command line
	Arg    string `json:"arg"`  // value placeholder; "" for a boolean
	Repeat bool   `json:"repeat"`
	Help   string `json:"help"`
}

func flagsJSON(fs []flagSpec) []flagDoc {
	out := make([]flagDoc, len(fs))
	for i, f := range fs {
		out[i] = flagDoc{Name: f.Long, Flag: "--" + f.Long, Arg: f.Arg, Repeat: f.Multi, Help: f.Help}
		if f.Long == "k" {
			out[i].Flag = "-K" // short-only (DESIGN.md §1.1)
		}
	}
	return out
}

// route is a command's endpoint under 'chimera serve'.
func route(c *command) string { return "/v1/" + strings.Join(c.Path, "/") }

func helpData(filter func(*command) bool) helpJSON {
	h := helpJSON{Schema: "chimera.help/v1", Commands: []commandJSON{}, GlobalFlags: flagsJSON(globals),
		ExitCodes: map[string]string{"0": "ok", "1": "error", "2": "usage", "3": "pending"}}
	for _, c := range commands {
		if !filter(c) {
			continue
		}
		cj := commandJSON{Command: c.name(), Path: c.Path, Usage: "chimera " + synopsis(c), Summary: c.Summary, Detail: c.Detail, Args: c.Args,
			MinArgs: c.MinArgs, MaxArgs: c.MaxArgs, Reads: c.Reads, Flags: flagsJSON(c.Flags)}
		if cj.Detail == nil {
			cj.Detail = []string{}
		}
		switch {
		case !c.Local:
			cj.HTTP = &routeJSON{Route: route(c), Methods: []string{"POST"}}
			if c.Reads {
				cj.HTTP.Methods = []string{"GET", "POST"}
			}
		case c.Endpoint != nil:
			e := *c.Endpoint
			cj.HTTP = &e
		}
		h.Commands = append(h.Commands, cj)
	}
	return h
}
