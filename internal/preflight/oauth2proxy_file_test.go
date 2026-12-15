package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const oauth2ProxyValidTOML = `
provider = "google"
client_id = "client-id"
client_secret = "client-secret"
cookie_secret = "0123456789abcdef0123456789abcdef"
email_domains = ["*"]
upstreams = ["http://127.0.0.1:8080"]
redirect_url = "https://proxy.example.com/oauth2/callback"
`

func opFileFindings(t *testing.T, src FileSource, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckOAuth2ProxyFile(src)
	if err != nil {
		t.Fatalf("CheckOAuth2ProxyFile: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestOAuth2ProxyTOMLValid(t *testing.T) {
	t.Parallel()
	if got := opFileFindings(t, FileSource{File: "oauth2-proxy.toml", Raw: []byte(oauth2ProxyValidTOML)}, ""); len(got) != 0 {
		t.Fatalf("valid TOML findings=%+v", got)
	}
	bad := strings.Replace(oauth2ProxyValidTOML, `cookie_secret = "0123456789abcdef0123456789abcdef"`, `cookie_secret = "short"`, 1)
	if got := opFileFindings(t, FileSource{File: "oauth2-proxy.toml", Raw: []byte(bad)}, "oauth2-proxy/cookie-secret"); len(got) != 1 {
		t.Fatalf("bad TOML findings=%+v, want one", got)
	}
	if _, err := CheckOAuth2ProxyFile(FileSource{File: "bad.toml", Raw: []byte("cookie_secret = [")}); err == nil {
		t.Fatal("expected TOML parse error")
	}
}

func oauth2AlphaValidYAML(dir, cert, key string) string {
	return `
providers:
  - id: google
    provider: google
    clientID: client-id
    clientSecret: client-secret
upstreamConfig:
  upstreams:
    - id: app
      path: /
      uri: http://127.0.0.1:8080
server:
  secureBindAddress: ":443"
  tls:
    cert:
      fromFile: ` + cert + `
    key:
      fromFile: ` + key + `
    minVersion: TLS1.3
`
}

func TestOAuth2ProxyAlphaValid(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := FileSource{File: "alpha-config.yaml", Dir: dir, Raw: []byte(oauth2AlphaValidYAML(dir, cert, key))}
	if got := opFileFindings(t, src, ""); len(got) != 0 {
		t.Fatalf("valid alpha findings=%+v", got)
	}
	badCert := strings.Replace(string(src.Raw), cert, filepath.Join(dir, "missing.pem"), 1)
	src.Raw = []byte(badCert)
	if got := opFileFindings(t, src, "oauth2-proxy/tls"); len(got) != 1 {
		t.Fatalf("missing cert findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyAlphaChecks(t *testing.T) {
	t.Parallel()
	base := oauth2AlphaValidYAML(".", "cert.pem", "key.pem")
	// Use value sources so temp files are not needed for most cases.
	base = strings.Replace(base, "      fromFile: cert.pem", "      value: Y2VydA==", 1)
	base = strings.Replace(base, "      fromFile: key.pem", "      value: a2V5", 1)
	src := FileSource{File: "alpha-config.yaml", Raw: []byte(base)}
	if got := opFileFindings(t, src, ""); len(got) != 0 {
		t.Fatalf("base value config findings=%+v", got)
	}

	noID := strings.Replace(base, "  - id: google\n", "", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(noID)}, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("no id findings=%+v, want one", got)
	}
	badType := strings.Replace(base, "    provider: google", "    provider: bogus", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(badType)}, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("bad type findings=%+v, want one", got)
	}
	noSecret := strings.Replace(base, "    clientSecret: client-secret\n", "", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(noSecret)}, "oauth2-proxy/client-credentials"); len(got) != 1 {
		t.Fatalf("no secret findings=%+v, want one", got)
	}
	oidcMissingIssuer := strings.Replace(base, "    provider: google", "    provider: oidc", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(oidcMissingIssuer)}, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("oidc missing issuer findings=%+v, want one", got)
	}
	badAlg := strings.Replace(base, "    clientSecret: client-secret\n", "    clientSecret: client-secret\n    oidcConfig:\n      enabledSigningAlgs: [RS256, BAD]\n", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(badAlg)}, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("bad alg findings=%+v, want one", got)
	}
	badUpstream := strings.Replace(base, "      uri: http://127.0.0.1:8080", "      uri: ftp://127.0.0.1:8080", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(badUpstream)}, "oauth2-proxy/upstreams"); len(got) != 1 {
		t.Fatalf("bad upstream findings=%+v, want one", got)
	}
	noPath := strings.Replace(base, "      path: /\n", "", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(noPath)}, "oauth2-proxy/upstreams"); len(got) != 1 {
		t.Fatalf("no upstream path findings=%+v, want one", got)
	}
	badTLS := strings.Replace(base, "    minVersion: TLS1.3", "    minVersion: TLS1.1", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(badTLS)}, "oauth2-proxy/tls"); len(got) != 1 {
		t.Fatalf("bad min version findings=%+v, want one", got)
	}
	noTLS := strings.Replace(base, "server:\n  secureBindAddress: \":443\"\n  tls:\n    cert:\n      value: Y2VydA==\n    key:\n      value: a2V5\n    minVersion: TLS1.3", "server:\n  secureBindAddress: \":443\"", 1)
	if got := opFileFindings(t, FileSource{File: "alpha-config.yaml", Raw: []byte(noTLS)}, "oauth2-proxy/tls"); len(got) != 1 {
		t.Fatalf("no TLS findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyAlphaHeaderClaimMinimal(t *testing.T) {
	dir := t.TempDir()
	base := oauth2AlphaValidYAML(".", "cert.pem", "key.pem")
	base = strings.Replace(base, "      fromFile: cert.pem", "      value: Y2VydA==", 1)
	base = strings.Replace(base, "      fromFile: key.pem", "      value: a2V5", 1)
	headers := base + `
injectRequestHeaders:
  - name: Authorization
    values:
      - claimSource:
          claim: access_token
          prefix: "Bearer "
`
	src := FileSource{File: "alpha-config.yaml", Dir: dir, Raw: []byte(headers)}
	if got := opFileFindings(t, src, "oauth2-proxy/session-cookie"); len(got) != 0 {
		t.Fatalf("without minimal findings=%+v", got)
	}
	t.Setenv(opSessionMinimal, "true")
	if got := opFileFindings(t, src, "oauth2-proxy/session-cookie"); len(got) != 1 {
		t.Fatalf("minimal with token claim findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyEnvOIDCProvider(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	env.Values[opProvider] = "oidc"
	if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("oidc missing issuer findings=%+v, want one", got)
	}
	env.Values[opOIDCIssuerURL] = "https://idp.example.com"
	if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
		t.Fatalf("oidc valid findings=%+v", got)
	}
	env = baseOAuth2ProxyEnv()
	env.Values[opProvider] = "oidc"
	env.Values[opSkipOIDCDiscovery] = "true"
	if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
		t.Fatalf("skip discovery missing endpoints findings=%+v, want one", got)
	}
	env.Values[opLoginURL] = "https://idp.example.com/auth"
	env.Values[opRedeemURL] = "https://idp.example.com/token"
	if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
		t.Fatalf("skip discovery valid findings=%+v", got)
	}
}
