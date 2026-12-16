package preflight

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Adapter is one product's configuration checks. Check handles dotenv or
// process-environment adapters; CheckFile handles structured config files. An
// adapter can provide both (for example oauth2-proxy's env and TOML configs).
type Adapter struct {
	Name            string
	Description     string
	Rules           []Rule
	VerifiedVersion string
	SourceURL       string
	DefaultFiles    []string
	Check           func(Env) []Finding
	CheckFile       func(FileSource) ([]Finding, error)
}

var adapters = map[string]Adapter{
	"authentik": {
		Name:            "authentik",
		Description:     "authentik identity provider configuration (env / dotenv)",
		Rules:           AuthentikRules(),
		Check:           CheckAuthentik,
		VerifiedVersion: "1a602520 (2026-12-16)",
		SourceURL:       "https://github.com/goauthentik/authentik",
	},
	"dex": {
		Name:            "dex",
		Description:     "Dex OIDC identity provider configuration (YAML)",
		Rules:           DexRules(),
		CheckFile:       CheckDex,
		DefaultFiles:    []string{"config.yaml", "dex.yaml", "config.yml", "dex.yml"},
		VerifiedVersion: "68029d97 (2026-12-11)",
		SourceURL:       "https://github.com/dexidp/dex",
	},
	"zitadel": {
		Name:            "zitadel",
		Description:     "ZITADEL identity platform configuration (env / dotenv)",
		Rules:           ZitadelRules(),
		Check:           CheckZitadel,
		VerifiedVersion: "a46a6e07 (2026-12-16)",
		SourceURL:       "https://github.com/zitadel/zitadel",
	},
	"goiabada": {
		Name:            "goiabada",
		Description:     "Goiabada auth server and admin console",
		Rules:           GoiabadaRules(),
		Check:           CheckGoiabada,
		VerifiedVersion: "fe303118 (2026-12-16)",
		SourceURL:       "https://github.com/leodip/goiabada",
	},
	"vaultwarden": {
		Name:            "vaultwarden",
		Description:     "Vaultwarden Bitwarden-compatible server",
		Rules:           VaultwardenRules(),
		Check:           CheckVaultwarden,
		VerifiedVersion: "d181d2a (2026-12-13)",
		SourceURL:       "https://github.com/dani-garcia/vaultwarden",
	},
	"oauth2-proxy": {
		Name:            "oauth2-proxy",
		Description:     "OAuth2 Proxy authentication gateway (env, TOML and alpha YAML)",
		Rules:           OAuth2ProxyRules(),
		Check:           CheckOAuth2Proxy,
		CheckFile:       CheckOAuth2ProxyFile,
		DefaultFiles:    []string{"oauth2-proxy.toml", "oauth2-proxy.cfg", "alpha-config.yaml"},
		VerifiedVersion: "b5f2ba9 (2026-12-01)",
		SourceURL:       "https://github.com/oauth2-proxy/oauth2-proxy",
	},
	"keycloak": {
		Name:            "keycloak",
		Description:     "Keycloak identity and access management server (env)",
		Rules:           KeycloakRules(),
		Check:           CheckKeycloak,
		VerifiedVersion: "3243e138 (2026-12-16)",
		SourceURL:       "https://github.com/keycloak/keycloak",
	},
	"authelia": {
		Name:            "authelia",
		Description:     "Authelia authentication and authorization gateway (YAML)",
		Rules:           AutheliaRules(),
		CheckFile:       CheckAuthelia,
		DefaultFiles:    []string{"configuration.yml", "configuration.yaml", "authelia/configuration.yml"},
		VerifiedVersion: "4cdd4e8 (2026-12-13)",
		SourceURL:       "https://github.com/authelia/authelia",
	},
	"vault": {
		Name:            "vault",
		Description:     "HashiCorp Vault server configuration (HCL)",
		Rules:           VaultRules(),
		CheckFile:       CheckVault,
		DefaultFiles:    []string{"vault.hcl", "config.hcl", "vault/config.hcl"},
		VerifiedVersion: "1dbd3f2 (2026-12-04)",
		SourceURL:       "https://github.com/hashicorp/vault",
	},
	"openbao": {
		Name:            "openbao",
		Description:     "OpenBao server configuration (HCL, Vault-compatible)",
		Rules:           OpenBaoRules(),
		CheckFile:       CheckOpenBao,
		DefaultFiles:    []string{"openbao.hcl", "config.hcl", "openbao/config.hcl"},
		VerifiedVersion: "ea93649 (2026-12-11)",
		SourceURL:       "https://github.com/openbao/openbao",
	},
	"tetragon": {
		Name:            "tetragon",
		Description:     "Cilium Tetragon Helm values (YAML)",
		Rules:           TetragonRules(),
		CheckFile:       CheckTetragon,
		DefaultFiles:    []string{"tetragon-values.yaml", "values.yaml", "tetragon/values.yaml"},
		VerifiedVersion: "9e51bbab (2026-12-16)",
		SourceURL:       "https://github.com/cilium/tetragon",
	},
	"falco": {
		Name:            "falco",
		Description:     "Falco runtime security configuration (YAML)",
		Rules:           FalcoRules(),
		CheckFile:       CheckFalco,
		DefaultFiles:    []string{"falco.yaml", "falco.yml"},
		VerifiedVersion: "7b0da58 (2026-08-21)",
		SourceURL:       "https://github.com/falcosecurity/falco",
	},
	"trivy": {
		Name:            "trivy",
		Description:     "Trivy scanner configuration (YAML)",
		Rules:           TrivyRules(),
		CheckFile:       CheckTrivy,
		DefaultFiles:    []string{"trivy.yaml", "trivy.yml", ".trivy.yaml"},
		VerifiedVersion: "70629ab (2026-12-15)",
		SourceURL:       "https://github.com/aquasecurity/trivy",
	},
	"crowdsec": {
		Name:            "crowdsec",
		Description:     "CrowdSec security engine configuration (YAML)",
		Rules:           CrowdsecRules(),
		CheckFile:       CheckCrowdsec,
		DefaultFiles:    []string{"crowdsec.yaml", "config.yaml", "crowdsec/config.yaml"},
		VerifiedVersion: "8a7a177 (2026-12-04)",
		SourceURL:       "https://github.com/crowdsecurity/crowdsec",
	},
}

// AdapterNames returns the adapters this build supports, sorted.
func AdapterNames() []string {
	names := make([]string, 0, len(adapters))
	for name := range adapters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// AdapterInfos returns metadata for every adapter, sorted by name.
func AdapterInfos() []AdapterInfo {
	infos := make([]AdapterInfo, 0, len(adapters))
	for _, name := range AdapterNames() {
		info, _ := AdapterInfoFor(name)
		infos = append(infos, info)
	}
	return infos
}

// AdapterInfoFor returns metadata for one adapter.
func AdapterInfoFor(adapterName string) (AdapterInfo, bool) {
	adapter, ok := adapters[adapterName]
	if !ok {
		return AdapterInfo{}, false
	}
	return AdapterInfo{
		Name:            adapter.Name,
		Description:     adapter.Description,
		VerifiedVersion: adapter.VerifiedVersion,
		SourceURL:       adapter.SourceURL,
		DefaultFiles:    append([]string(nil), adapter.DefaultFiles...),
		EnvBased:        adapter.Check != nil,
	}, true
}

// Rules returns the adapter's rule catalog.
func Rules(adapterName string) ([]Rule, error) {
	adapter, ok := adapters[adapterName]
	if !ok {
		return nil, fmt.Errorf("unknown adapter %q: use one of %v", adapterName, AdapterNames())
	}
	return adapter.Rules, nil
}

// LookupRule finds a rule by ID across all adapters.
func LookupRule(ruleID string) (adapter string, r Rule, info AdapterInfo, ok bool) {
	for _, name := range AdapterNames() {
		a := adapters[name]
		for _, candidate := range a.Rules {
			if candidate.ID == ruleID {
				meta, _ := AdapterInfoFor(name)
				return name, candidate, meta, true
			}
		}
	}
	return "", Rule{}, AdapterInfo{}, false
}

// Run loads the configuration and runs the adapter's checks.
func Run(adapterName, path string, fromEnv bool) (Report, error) {
	adapter, ok := adapters[adapterName]
	if !ok {
		return Report{}, fmt.Errorf("unknown adapter %q: use one of %v", adapterName, AdapterNames())
	}
	if path == "" {
		path = "."
	}

	if fromEnv {
		if adapter.Check == nil {
			return Report{}, fmt.Errorf("adapter %q reads a config file, so -from-env is not supported", adapterName)
		}
		env := EnvFromProcess()
		report := Report{Adapter: adapter.Name, Path: "(process environment)", Findings: adapter.Check(env)}
		return report, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return Report{}, fmt.Errorf("read %s: %w", path, err)
	}

	if info.IsDir() {
		// Environment-based adapters prefer a dotenv file in the directory.
		if adapter.Check != nil {
			if file := findEnvFile(path, adapter.Name); file != "" {
				env, err := parseEnvFile(file)
				if err != nil {
					return Report{}, err
				}
				return Report{Adapter: adapter.Name, Path: env.File, Findings: adapter.Check(env)}, nil
			}
		}
		if adapter.CheckFile != nil {
			file := findDefaultFile(path, adapter.DefaultFiles)
			if file == "" {
				if adapter.Check != nil {
					return Report{}, fmt.Errorf("no .env or %s config file found in %s; pass an explicit file", adapterName, path)
				}
				return Report{}, fmt.Errorf("no %s config file found in %s (looked for %s); pass an explicit file", adapterName, path, strings.Join(adapter.DefaultFiles, ", "))
			}
			return runFileAdapter(adapter, file)
		}
		env, err := LoadEnv(path)
		if err != nil {
			return Report{}, err
		}
		return Report{Adapter: adapter.Name, Path: env.File, Findings: adapter.Check(env)}, nil
	}

	if adapter.CheckFile != nil && (adapter.Check == nil || isStructuredConfig(path)) {
		return runFileAdapter(adapter, path)
	}
	if adapter.Check == nil {
		return Report{}, fmt.Errorf("adapter %q reads a config file", adapterName)
	}
	env, err := parseEnvFile(path)
	if err != nil {
		return Report{}, err
	}
	return Report{Adapter: adapter.Name, Path: env.File, Findings: adapter.Check(env)}, nil
}

func runFileAdapter(adapter Adapter, file string) (Report, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return Report{}, fmt.Errorf("read %s: %w", file, err)
	}
	source := FileSource{File: file, Dir: filepath.Dir(file), Raw: raw}
	findings, err := adapter.CheckFile(source)
	if err != nil {
		return Report{}, err
	}
	return Report{Adapter: adapter.Name, Path: file, Findings: findings}, nil
}

func findEnvFile(dir, adapterName string) string {
	for _, name := range []string{".env", adapterName + ".env", "goiabada.env", ".env.local"} {
		candidate := filepath.Join(dir, name)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func findDefaultFile(dir string, candidates []string) string {
	for _, candidate := range candidates {
		path := candidate
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, candidate)
		}
		if st, err := os.Stat(path); err == nil && !st.IsDir() {
			return path
		}
	}
	return ""
}

func isStructuredConfig(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".toml", ".yaml", ".yml", ".hcl", ".json", ".cfg":
		return true
	default:
		return false
	}
}
