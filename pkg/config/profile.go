package config

import (
	"net/url"
	"regexp"
	"strings"

	"chimera/pkg/capsule"
)

type Profile struct {
	Store     Store            `yaml:"object_store"`
	Forge     Forge            `yaml:"forge"`
	Sandbox   *capsule.Sandbox `yaml:"sandbox"`
	Lane      string           `yaml:"lane"`
	Fallbacks []map[string]any `yaml:"fallbacks"`
	Land      Land             `yaml:"land"`
}

var profileName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func (c *Config) selectProfile(name string, env Env) error {
	secret := func(profile, suffix string) string {
		return env("CHIMERA_PROFILE_" + strings.ToUpper(strings.ReplaceAll(profile, "-", "_")) + "_" + suffix)
	}
	keys := []string{"S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "S3_SESSION_TOKEN", "FORGE_TOKEN", "BOAT_API_KEY"}
	for p := range c.Profiles {
		if profileName.MatchString(p) {
			for _, k := range keys {
				c.profileSecrets = append(c.profileSecrets, secret(p, k))
			}
		}
	}
	if name == "" {
		return nil
	}
	p, ok := c.Profiles[name]
	fail := func(msg string) error { return &LoadError{Path: c.Path, Msg: msg} }
	if !ok || !profileName.MatchString(name) {
		return fail("unknown profile")
	}
	l, ok := c.Lanes[p.Lane]
	u, err := url.Parse(p.Store.Endpoint)
	if !ok || l.Harness == "" || len(c.Harnesses[l.Harness].Command) == 0 || p.Sandbox == nil ||
		err != nil || p.Store.Endpoint == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fail("profile requires a configured lane, explicit sandbox and object_store")
	}
	for _, k := range keys[:4] {
		key := "CHIMERA_" + k
		// Replace the adapter binding without forgetting what the gate must screen.
		if ambient := c.Secrets[key]; ambient != "" {
			c.profileSecrets = append(c.profileSecrets, ambient)
		}
		c.Secrets[key] = secret(name, k)
	}
	if (u.Scheme != "file" && (p.Store.Bucket == "" || c.Secrets["CHIMERA_S3_ACCESS_KEY_ID"] == "" || c.Secrets["CHIMERA_S3_SECRET_ACCESS_KEY"] == "")) ||
		(p.Forge.Kind == "git" && p.Forge.Dir == "") ||
		(p.Forge.Kind == "github" && (len(strings.Split(strings.Trim(p.Forge.Repo, "/"), "/")) != 2 || c.Secrets["CHIMERA_FORGE_TOKEN"] == "")) ||
		(p.Forge.Kind != "git" && p.Forge.Kind != "github") {
		return fail("profile requires explicit store and forge bindings with scoped credentials")
	}
	s := *p.Sandbox
	if s.Runner == "" {
		s.Runner = "boat"
	}
	p.Sandbox = &s
	switch s.Runner {
	case "boat":
		if _, ok := c.Runners["boat"]; !ok || secret(name, "BOAT_API_KEY") == "" {
			return fail("profile requires runners.boat and a scoped Boat API key")
		}
		c.BoatEnv = []string{"PATH=" + env("PATH"), "BOAT_API_KEY=" + secret(name, "BOAT_API_KEY")}
		for _, k := range []string{"BOAT_API_URL", "BOAT_ORG"} {
			if v := secret(name, k); v != "" {
				c.BoatEnv = append(c.BoatEnv, k+"="+v)
			}
		}
	case "local":
		if p.Sandbox.Environment != "" || len(p.Sandbox.Creds) > 0 {
			return fail("local profile cannot bind sandbox credentials or environment")
		}
	default:
		return fail("unknown profile sandbox runner")
	}
	p.Forge.Dir = expandHome(p.Forge.Dir, env("HOME"))
	c.activeProfileName = name
	c.Active, c.Store, c.Forge, c.Land = &p, p.Store, p.Forge, p.Land
	c.Inlet, c.Tenant.Repos = Inlet{}, nil
	return nil
}
