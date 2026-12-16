package preflight

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Detection is one adapter/config pair found by auto-detection.
type Detection struct {
	Adapter string `json:"adapter"`
	Path    string `json:"path"`
}

var skipDetectDirs = map[string]bool{
	".git": true, ".github": true, "node_modules": true, "vendor": true,
	"dist": true, "testdata": true, "examples": true, "docs": true,
}

// Detect finds adapters and config files under path (or from the process
// environment when fromEnv is true).
func Detect(path string, fromEnv bool) ([]Detection, error) {
	if fromEnv {
		dets := detectEnvAdapters(EnvFromProcess())
		if len(dets) == 0 {
			return nil, fmt.Errorf("no adapter detected in the process environment")
		}
		for i := range dets {
			dets[i].Path = "(process environment)"
		}
		return dets, nil
	}
	if path == "" {
		path = "."
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var detections []Detection
	if !info.IsDir() {
		names, ok := detectFile(path)
		if !ok {
			return nil, fmt.Errorf("could not detect an adapter for %s", path)
		}
		for _, adapter := range names {
			detections = append(detections, Detection{Adapter: adapter, Path: path})
		}
		return detections, nil
	}
	err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != path && skipDetectDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if names, ok := detectFile(p); ok {
			for _, adapter := range names {
				detections = append(detections, Detection{Adapter: adapter, Path: p})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(detections) == 0 {
		return nil, fmt.Errorf("no recognized adapter config found in %s", path)
	}
	sort.Slice(detections, func(i, j int) bool {
		if detections[i].Adapter != detections[j].Adapter {
			return detections[i].Adapter < detections[j].Adapter
		}
		return detections[i].Path < detections[j].Path
	})
	return detections, nil
}

func detectEnvAdapters(env Env) []Detection {
	found := map[string]bool{}
	for key := range env.Values {
		switch {
		case strings.HasPrefix(key, "AUTHENTIK_"):
			found["authentik"] = true
		case strings.HasPrefix(key, "ZITADEL_"):
			found["zitadel"] = true
		case strings.HasPrefix(key, "GOIABADA_"):
			found["goiabada"] = true
		case strings.HasPrefix(key, "KC_"):
			found["keycloak"] = true
		case strings.HasPrefix(key, "OAUTH2_PROXY_"):
			found["oauth2-proxy"] = true
		case isVaultwardenSignatureKey(key):
			found["vaultwarden"] = true
		}
	}
	out := make([]Detection, 0, len(found))
	for name := range found {
		out = append(out, Detection{Adapter: name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Adapter < out[j].Adapter })
	return out
}

var vaultwardenSignatureKeys = map[string]bool{
	"DOMAIN": true, "ADMIN_TOKEN": true, "SIGNUPS_ALLOWED": true,
	"SIGNUPS_VERIFY": true, "PUSH_ENABLED": true, "SSO_ENABLED": true,
	"SMTP_HOST": true, "SMTP_FROM": true, "IP_HEADER_TRUSTED_PROXIES": true,
	"DATA_FOLDER": true, "WEB_VAULT_ENABLED": true, "INVITATIONS_ALLOWED": true,
	"ORG_CREATION_USERS": true, "SIGNUPS_DOMAINS_WHITELIST": true,
	"EXPERIMENTAL_CLIENT_FEATURE_FLAGS": true,
}

func isVaultwardenSignatureKey(key string) bool {
	return vaultwardenSignatureKeys[key]
}

func detectFile(path string) ([]string, bool) {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(base))
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	switch ext {
	case ".hcl":
		lower := strings.ToLower(string(raw))
		if !strings.Contains(lower, "listener") && !strings.Contains(lower, "storage") {
			return nil, false
		}
		if strings.Contains(base, "openbao") || strings.Contains(lower, "openbao") || strings.Contains(strings.ToLower(filepath.Base(filepath.Dir(path))), "openbao") {
			return []string{"openbao"}, true
		}
		return []string{"vault"}, true
	case ".toml", ".cfg":
		lower := string(raw)
		if strings.Contains(lower, "cookie_secret") || strings.Contains(lower, "client_id") || strings.Contains(lower, "providers") || strings.Contains(lower, "oauth2") {
			return []string{"oauth2-proxy"}, true
		}
		return nil, false
	case ".yaml", ".yml":
		adapter, ok := detectYAML(base, raw)
		if !ok {
			return nil, false
		}
		return []string{adapter}, true
	case ".json":
		return nil, false
	}
	if base == ".env" || base == ".env.local" || strings.HasPrefix(base, ".env.") || ext == ".env" || strings.HasSuffix(base, ".env") {
		env, err := parseEnvFile(path)
		if err != nil {
			return nil, false
		}
		dets := detectEnvAdapters(env)
		if len(dets) > 0 {
			names := make([]string, 0, len(dets))
			for _, d := range dets {
				names = append(names, d.Adapter)
			}
			return names, true
		}
		// Filename hints resolve empty or ambiguous prefixes.
		for _, name := range []string{"authentik", "zitadel", "goiabada", "vaultwarden", "oauth2-proxy", "keycloak"} {
			if strings.HasPrefix(base, name) {
				return []string{name}, true
			}
		}
	}
	return nil, false
}

func detectYAML(base string, raw []byte) (string, bool) {
	return detectYAMLBytes(base, raw, 0)
}

func detectYAMLBytes(base string, raw []byte, depth int) (string, bool) {
	if depth > 2 {
		return "", false
	}
	dec := yaml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	for {
		var root map[string]any
		err := dec.Decode(&root)
		if err == io.EOF {
			return "", false
		}
		if err != nil {
			return "", false
		}
		if root == nil {
			continue
		}
		if normalized, ok := normalizeYAML(root).(map[string]any); ok {
			root = normalized
		}
		if adapter, ok := detectYAMLRoot(base, root); ok {
			return adapter, true
		}
		// Kubernetes ConfigMaps and Secrets wrap the real config file in a
		// string value under data or stringData; inspect those too.
		for _, field := range []string{"data", "stringData"} {
			data, ok := root[field].(map[string]any)
			if !ok {
				continue
			}
			for key, value := range data {
				text, ok := value.(string)
				if !ok || strings.TrimSpace(text) == "" {
					continue
				}
				if adapter, ok := detectYAMLBytes(strings.ToLower(filepath.Base(key)), []byte(text), depth+1); ok {
					return adapter, true
				}
			}
		}
	}
}

func detectYAMLRoot(base string, root map[string]any) (string, bool) {
	has := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := root[k]; ok {
				return true
			}
		}
		return false
	}
	// Dex configs have issuer + storage and at least one of web/connectors/staticClients;
	// the filename hint catches minimal configs that only set issuer and storage.
	if (has("issuer") && has("storage") && (has("web", "connectors", "staticClients") || strings.Contains(base, "dex"))) ||
		(strings.Contains(base, "dex") && has("issuer", "web", "storage")) {
		return "dex", true
	}
	// Filename hints first for otherwise ambiguous files.
	if strings.Contains(base, "alpha") && has("providers", "upstreamConfig", "injectRequestHeaders") {
		return "oauth2-proxy", true
	}
	if has("tetragon") {
		return "tetragon", true
	}
	if has("authentication_backend", "access_control", "identity_providers") {
		return "authelia", true
	}
	if strings.Contains(base, "falco") || has("engine", "rules_files", "rule_matching", "syscall_event_drops", "watch_config_files") {
		return "falco", true
	}
	if has("db_config", "crowdsec_service", "config_paths") || strings.Contains(base, "crowdsec") {
		return "crowdsec", true
	}
	if strings.Contains(base, "trivy") || has("scan", "severity", "format", "report", "db", "cache", "server") {
		if has("scan", "severity", "format", "db", "cache", "server") {
			return "trivy", true
		}
	}
	if has("providers", "upstreamConfig", "injectRequestHeaders", "injectResponseHeaders", "metricsServer") {
		return "oauth2-proxy", true
	}
	return "", false
}

// RulesFor returns the union of rule catalogs for the named adapters.
func RulesFor(adapterNames []string) ([]Rule, error) {
	seen := map[string]bool{}
	var rules []Rule
	for _, name := range adapterNames {
		adapterRules, err := Rules(name)
		if err != nil {
			return nil, err
		}
		for _, r := range adapterRules {
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			rules = append(rules, r)
		}
	}
	return rules, nil
}

// RunAuto detects adapters and runs their checks, returning the combined
// report and the detected adapter names.
func RunAuto(path string, fromEnv bool) (Report, []string, error) {
	detections, err := Detect(path, fromEnv)
	if err != nil {
		return Report{}, nil, err
	}
	report := Report{Adapter: "auto", Path: path}
	if fromEnv {
		report.Path = "(process environment)"
	}
	var names []string
	seen := map[string]bool{}
	for _, d := range detections {
		var r Report
		if fromEnv {
			r, err = Run(d.Adapter, "", true)
		} else {
			r, err = Run(d.Adapter, d.Path, false)
		}
		if err != nil {
			return Report{}, nil, err
		}
		report.Findings = append(report.Findings, r.Findings...)
		if !seen[d.Adapter] {
			seen[d.Adapter] = true
			names = append(names, d.Adapter)
		}
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	sort.Strings(names)
	return report, names, nil
}
