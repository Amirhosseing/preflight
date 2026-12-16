package preflight

import (
	"strings"
	"testing"
)

// FuzzFileAdapters feeds arbitrary YAML and HCL through the file-based
// adapters. The checks must never panic on malformed or adversarial input.
func FuzzFileAdapters(f *testing.F) {
	seeds := []string{
		"access_control:\n  default_policy: deny\n",
		"api_addr = \"https://vault.example.com:8200\"\nlistener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = true\n}\n",
		"issuer: https://dex.example.com\nstorage:\n  type: memory\nweb:\n  http: 0.0.0.0:5556\n",
		"log:\n  level: info\n",
		"---\n- a\n- b\n",
		"\x00\xff\xfe",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}

	runners := []func(FileSource) ([]Finding, error){
		CheckAuthelia,
		CheckCrowdsec,
		CheckDex,
		CheckFalco,
		CheckTetragon,
		CheckTrivy,
		CheckVault,
		CheckOpenBao,
		CheckOAuth2ProxyFile,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, run := range runners {
			for _, name := range []string{"config.yaml", "config.toml"} {
				src := FileSource{File: name, Dir: ".", Raw: data}
				_, _ = run(src)
			}
		}
	})
}

// FuzzEnvAdapters feeds arbitrary dotenv content through the environment-based
// adapters. The checks must never panic on malformed or adversarial input.
func FuzzEnvAdapters(f *testing.F) {
	seeds := []string{
		"DOMAIN=https://vault.example.com\nADMIN_TOKEN=plaintext\n",
		"KC_HOSTNAME=https://auth.example.com\nKC_DB=postgres\n",
		"AUTHENTIK_SECRET_KEY=short\nAUTHENTIK_POSTGRESQL__PORT=99999\n",
		"ZITADEL_EXTERNALDOMAIN=auth.example.com\nZITADEL_EXTERNALSECURE=true\n",
		"GOIABADA_ADMIN_EMAIL=admin@example.com\nGOIABADA_DB_TYPE=postgres\n",
		"=broken\n\x00=\xff\n",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	runners := []func(Env) []Finding{
		CheckGoiabada,
		CheckVaultwarden,
		CheckKeycloak,
		CheckAuthentik,
		CheckZitadel,
		CheckOAuth2Proxy,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		env := Env{
			File:   ".env",
			Dir:    ".",
			Values: map[string]string{},
			Lines:  map[string]int{},
		}
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if key, value, ok := strings.Cut(line, "="); ok && key != "" {
				env.Values[key] = value
				env.Lines[key] = i + 1
			}
		}
		for _, run := range runners {
			_ = run(env)
		}
	})
}
