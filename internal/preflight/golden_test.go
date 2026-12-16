package preflight

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func fixtureDir(adapter string) string {
	return filepath.Join("..", "..", "testdata", "fixtures", adapter)
}

func TestGoldenFixtures(t *testing.T) {
	t.Parallel()
	for _, adapter := range AdapterNames() {
		adapter := adapter
		t.Run(adapter, func(t *testing.T) {
			t.Parallel()
			dir := fixtureDir(adapter)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read fixture dir: %v", err)
			}
			foundValid, foundInvalid := 0, 0
			for _, entry := range entries {
				name := entry.Name()
				if strings.HasSuffix(name, ".rules") {
					continue
				}
				path := filepath.Join(dir, name)
				if strings.HasPrefix(name, "valid.") {
					foundValid++
					report, err := Run(adapter, path, false)
					if err != nil {
						t.Fatalf("valid fixture %s: %v", name, err)
					}
					if len(report.Findings) != 0 {
						t.Fatalf("valid fixture %s produced findings: %+v", name, report.Findings)
					}
					continue
				}
				if strings.HasPrefix(name, "invalid.") {
					foundInvalid++
					expectedRaw, err := os.ReadFile(path + ".rules")
					if err != nil {
						t.Fatalf("missing rules file for %s: %v", name, err)
					}
					want := map[string]bool{}
					for _, line := range strings.Split(string(expectedRaw), "\n") {
						line = strings.TrimSpace(line)
						if line != "" && !strings.HasPrefix(line, "#") {
							want[line] = true
						}
					}
					report, err := Run(adapter, path, false)
					if err != nil {
						t.Fatalf("invalid fixture %s: %v", name, err)
					}
					got := map[string]bool{}
					for _, f := range report.Findings {
						got[f.RuleID] = true
					}
					if !sameStringSet(got, want) {
						t.Fatalf("invalid fixture %s rules = %v, want %v (findings: %+v)", name, sortedKeys(got), sortedKeys(want), report.Findings)
					}
				}
			}
			if foundValid == 0 || foundInvalid == 0 {
				t.Fatalf("fixtures for %s need valid and invalid files (valid=%d invalid=%d)", adapter, foundValid, foundInvalid)
			}
		})
	}
}

func sameStringSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSecretRedactionAcrossRenderedFormats(t *testing.T) {
	t.Parallel()
	const sentinel = "PREFLIGHT_SECRET_SENTINEL_9f8e7d6c"
	envs := map[string]Env{
		"authentik": {
			File: ".env",
			Values: map[string]string{
				akSecretKey:         sentinel,
				akPGPassword:        sentinel,
				akBootstrapPassword: sentinel,
				akBootstrapToken:    sentinel,
				akWebBaseURL:        "not-a-url",
			},
			Lines: map[string]int{},
		},
		"zitadel": {
			File: ".env",
			Values: map[string]string{
				zitExternalDomain: "https://bad.example.com/path",
				zitPGPassword:     sentinel,
				zitExternalSecure: "maybe",
				zitTLSEnabled:     "maybe",
				zitRedisEnabled:   "maybe",
			},
			Lines: map[string]int{},
		},
		"goiabada": {
			File: ".env",
			Values: map[string]string{
				envClientSecret:  "short",
				envAdminPassword: sentinel,
				envAESKey:        sentinel,
			},
			Lines: map[string]int{},
		},
		"vaultwarden": {
			File: ".env",
			Values: map[string]string{
				vwDomain:          "vault.example.com",
				vwAdminToken:      sentinel,
				vwSmtpPassword:    sentinel,
				vwSmtpUsername:    "user",
				vwSmtpHost:        "smtp.example.com",
				vwSmtpFrom:        "v@example.com",
				vwDatabaseTimeout: "0",
			},
			Lines: map[string]int{},
		},
		"oauth2-proxy": {
			File: ".env",
			Values: map[string]string{
				opCookieSecret: sentinel,
				opClientID:     "client",
				opEmailDomains: "*",
				opUpstreams:    "ftp://bad",
			},
			Lines: map[string]int{},
		},
		"keycloak": {
			File: ".env",
			Values: map[string]string{
				kcHostname:      "https://",
				kcBootstrapUser: "admin",
				kcBootstrapPass: sentinel,
				kcDB:            "postgres",
				kcLogLevel:      "verbose",
			},
			Lines: map[string]int{},
		},
	}
	for adapter, env := range envs {
		report := Report{Adapter: adapter, Path: env.File, Findings: adapterCheck(adapter, env)}
		if len(report.Findings) == 0 {
			t.Fatalf("%s redaction fixture produced no findings", adapter)
		}
		renderings := map[string][]byte{}
		var text, md, jsonBuf, junit bytes.Buffer
		_ = WriteText(&text, report)
		_ = WriteMarkdown(&md, report)
		_ = WriteJSON(&jsonBuf, report)
		rules, _ := Rules(adapter)
		_ = WriteJUnit(&junit, report, rules)
		rawSARIF, _ := json.Marshal(SARIF(rules, report))
		renderings["text"] = text.Bytes()
		renderings["markdown"] = md.Bytes()
		renderings["json"] = jsonBuf.Bytes()
		renderings["junit"] = junit.Bytes()
		renderings["sarif"] = rawSARIF
		for format, raw := range renderings {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("%s %s output leaked secret sentinel:\n%s", adapter, format, raw)
			}
		}
	}

	fileSources := map[string]struct {
		src   FileSource
		check func(FileSource) ([]Finding, error)
	}{
		"authelia": {
			FileSource{File: "configuration.yml", Raw: []byte("access_control:\n  default_policy: invalid\nstorage:\n  encryption_key: " + sentinel + "\n")},
			CheckAuthelia,
		},
		"vault": {
			FileSource{File: "vault.hcl", Raw: []byte("listener \"udp\" {}\nseal \"transit\" { token = \"" + sentinel + "\" }\n")},
			CheckVault,
		},
		"openbao": {
			FileSource{File: "openbao.hcl", Raw: []byte("listener \"udp\" {}\nseal \"transit\" { token = \"" + sentinel + "\" }\n")},
			CheckOpenBao,
		},
		"tetragon": {
			FileSource{File: "values.yaml", Raw: []byte("tetragon:\n  exportFilename: tetragon.log\n  exportRateLimit: " + sentinel + "\n  processCacheGCInterval: 0s\n")},
			CheckTetragon,
		},
		"falco": {
			FileSource{File: "falco.yaml", Raw: []byte("priority: verbose\nrules_files: [" + sentinel + "]\n")},
			CheckFalco,
		},
		"trivy": {
			FileSource{File: "trivy.yaml", Raw: []byte("format: xml\nserver:\n  token: " + sentinel + "\n  token-header: X-Custom\n")},
			CheckTrivy,
		},
		"crowdsec": {
			FileSource{File: "config.yaml", Raw: []byte("db_config:\n  type: duckdb\n  password: " + sentinel + "\n")},
			CheckCrowdsec,
		},
	}
	for adapter, tc := range fileSources {
		findings, err := tc.check(tc.src)
		if err != nil {
			t.Fatalf("%s redaction fixture error: %v", adapter, err)
		}
		if len(findings) == 0 {
			t.Fatalf("%s redaction fixture produced no findings", adapter)
		}
		report := Report{Adapter: adapter, Path: tc.src.File, Findings: findings}
		rules, _ := Rules(adapter)
		var text, md, jsonBuf, junit bytes.Buffer
		_ = WriteText(&text, report)
		_ = WriteMarkdown(&md, report)
		_ = WriteJSON(&jsonBuf, report)
		_ = WriteJUnit(&junit, report, rules)
		rawSARIF, _ := json.Marshal(SARIF(rules, report))
		for format, raw := range map[string][]byte{
			"text": text.Bytes(), "markdown": md.Bytes(), "json": jsonBuf.Bytes(),
			"junit": junit.Bytes(), "sarif": rawSARIF,
		} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("%s %s output leaked secret sentinel:\n%s", adapter, format, raw)
			}
		}
	}
}

func adapterCheck(adapter string, env Env) []Finding {
	switch adapter {
	case "authentik":
		return CheckAuthentik(env)
	case "zitadel":
		return CheckZitadel(env)
	case "goiabada":
		return CheckGoiabada(env)
	case "vaultwarden":
		return CheckVaultwarden(env)
	case "oauth2-proxy":
		return CheckOAuth2Proxy(env)
	case "keycloak":
		return CheckKeycloak(env)
	default:
		return nil
	}
}
