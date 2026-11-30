package capsule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"gopkg.in/yaml.v3"
)

// LaneConfig is the agent spec sealed in every Capsule. Legacy keys keep
// their original encoding so existing v1 manifests retain their addresses.
type LaneConfig struct {
	Model         string           `json:"model" yaml:"model"`
	Harness       string           `json:"harness" yaml:"harness"`
	Skill         string           `json:"skill" yaml:"skill"`
	Prompt        string           `json:"prompt" yaml:"prompt"`
	Effort        string           `json:"effort" yaml:"effort"`
	ContextPolicy string           `json:"context_policy" yaml:"context_policy"`
	Runner        string           `json:"runner" yaml:"runner"`
	ModelFamily   string           `json:"model_family,omitempty" yaml:"model_family,omitempty"`
	CrossFamily   bool             `json:"cross_family,omitempty" yaml:"cross_family,omitempty"`
	Reasoning     string           `json:"reasoning,omitempty" yaml:"reasoning,omitempty"`
	SystemPrompt  string           `json:"system_prompt,omitempty" yaml:"system_prompt,omitempty"`
	Skills        []string         `json:"skills,omitempty" yaml:"skills,omitempty"`
	MCPs          []MCP            `json:"mcps,omitempty" yaml:"mcps,omitempty"`
	Tools         []string         `json:"tools,omitempty" yaml:"tools,omitempty"`
	Sandbox       *Sandbox         `json:"sandbox,omitempty" yaml:"sandbox,omitempty"`
	Verifier      *VerifierConfig  `json:"verifier,omitempty" yaml:"verifier,omitempty"`
	Fallbacks     []map[string]any `json:"fallbacks,omitempty" yaml:"fallbacks,omitempty"`
}

func (lc LaneConfig) IsZero() bool { return reflect.ValueOf(lc).IsZero() }

type MCP struct {
	Name    string            `json:"name" yaml:"name"`
	Command string            `json:"command,omitempty" yaml:"command,omitempty"`
	URL     string            `json:"url,omitempty" yaml:"url,omitempty"`
	Args    []string          `json:"args,omitempty" yaml:"args,omitempty"`
	EnvRefs map[string]string `json:"env_refs,omitempty" yaml:"env_refs,omitempty"`
}

type Sandbox struct {
	Runner        string   `json:"runner,omitempty" yaml:"runner,omitempty"`
	Environment   string   `json:"environment,omitempty" yaml:"environment,omitempty"`
	Creds         []string `json:"creds,omitempty" yaml:"creds,omitempty"`
	NetworkPolicy string   `json:"network_policy,omitempty" yaml:"network_policy,omitempty"`
	TTLSec        int      `json:"ttl_sec,omitempty" yaml:"ttl_sec,omitempty"`
}

// VerifierConfig encodes as either a command string or an inline LaneConfig.
type VerifierConfig struct {
	Command string
	LaneConfig
}

func (v VerifierConfig) MarshalYAML() (any, error) {
	if v.Command != "" {
		return v.Command, nil
	}
	return v.LaneConfig, nil
}

func (v VerifierConfig) MarshalJSON() ([]byte, error) {
	value, _ := v.MarshalYAML()
	return json.Marshal(value)
}

func (v *VerifierConfig) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		return json.Unmarshal(raw, &v.Command)
	}
	return DecodeLane(raw, true, &v.LaneConfig)
}

func (v *VerifierConfig) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!str" {
		v.Command = n.Value
		return nil
	}
	raw, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	return DecodeLane(raw, false, &v.LaneConfig)
}

// DecodeLane strictly decodes one spec; errors never include input values.
func DecodeLane(raw []byte, asJSON bool, dst *LaneConfig) error {
	var decoded *LaneConfig
	var decode func(any) error
	if asJSON {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		d.UseNumber()
		decode = d.Decode
	} else {
		d := yaml.NewDecoder(bytes.NewReader(raw))
		d.KnownFields(true)
		decode = d.Decode
	}
	var extra any
	if decode(&decoded) != nil || decoded == nil || decode(&extra) != io.EOF {
		return fmt.Errorf("invalid lane config: expected one object with known fields and valid types")
	}
	*dst = *decoded
	return nil
}
