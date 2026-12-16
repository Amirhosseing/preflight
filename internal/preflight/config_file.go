package preflight

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// AdapterList accepts either "keycloak,authelia" or a YAML list.
type AdapterList []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (a *AdapterList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		for _, part := range strings.Split(raw, ",") {
			if part = strings.TrimSpace(part); part != "" {
				*a = append(*a, part)
			}
		}
		return nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		for _, part := range list {
			if part = strings.TrimSpace(part); part != "" {
				*a = append(*a, part)
			}
		}
		return nil
	default:
		return fmt.Errorf("adapter must be a string or list")
	}
}

// FileConfig is the optional repository configuration loaded from
// .preflight.yaml. Flags override these values.
type FileConfig struct {
	Adapter     AdapterList `yaml:"adapter"`
	FailOn      string      `yaml:"fail-on"`
	Format      string      `yaml:"format"`
	Exclude     []string    `yaml:"exclude"`
	Baseline    string      `yaml:"baseline"`
	ChangedOnly bool        `yaml:"changed-only"`
	Since       string      `yaml:"since"`
	Profile     string      `yaml:"profile"`
	AllowEmpty  bool        `yaml:"allow-empty"`
	WarnDays    int         `yaml:"warn-days"`

	Dir string `yaml:"-"`
}

// Options converts config values to discovery options.
func (c FileConfig) Options() Options {
	return Options{
		Exclude:     append([]string(nil), c.Exclude...),
		ChangedOnly: c.ChangedOnly,
		Since:       c.Since,
	}
}

// AdapterValue joins configured adapters for the -adapter flag default.
func (c FileConfig) AdapterValue() string {
	return strings.Join(c.Adapter, ",")
}

// FindConfig searches for .preflight.yaml next to target and in parent
// directories.
func FindConfig(target string) string {
	if target == "" {
		target = "."
	}
	dir := target
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		dir = filepath.Dir(target)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	for {
		for _, name := range []string{".preflight.yaml", ".preflight.yml"} {
			candidate := filepath.Join(abs, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return ""
		}
		abs = parent
	}
}

// LoadConfig parses a config file.
func LoadConfig(path string) (FileConfig, error) {
	var cfg FileConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Profile != "" {
		if _, err := ProfileFailOn(cfg.Profile); err != nil {
			return cfg, fmt.Errorf("config %s: %w", path, err)
		}
	}
	for i := range cfg.Exclude {
		cfg.Exclude[i] = strings.TrimSpace(cfg.Exclude[i])
	}
	cfg.Dir = filepath.Dir(path)
	return cfg, nil
}

// ProfileFailOn maps a profile name to the default -fail-on threshold.
func ProfileFailOn(profile string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "":
		return "", nil
	case "baseline":
		return "error", nil
	case "hardened":
		return "warning", nil
	case "strict":
		return "note", nil
	default:
		return "", fmt.Errorf("invalid profile %q: use baseline, hardened or strict", profile)
	}
}
