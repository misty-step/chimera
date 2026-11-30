package capsule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"gopkg.in/yaml.v3"
)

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
