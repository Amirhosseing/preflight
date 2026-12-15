package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseOAuth2ProxyEnv() Env {
	return Env{
		File: "test.env",
		Dir:  ".",
		Values: map[string]string{
			opCookieSecret: "0123456789abcdef0123456789abcdef",
			opClientID:     "client-id",
			opClientSecret: "client-secret",
			opEmailDomains: "*",
			opUpstreams:    "http://127.0.0.1:8080",
			opRedirectURL:  "https://proxy.example.com/oauth2/callback",
		},
		Lines: map[string]int{},
	}
}

func opFindings(t *testing.T, env Env, ruleID string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range CheckOAuth2Proxy(env) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestOAuth2ProxyValidEnvHasNoFindings(t *testing.T) {
	t.Parallel()
	if got := CheckOAuth2Proxy(baseOAuth2ProxyEnv()); len(got) != 0 {
		t.Fatalf("valid env produced findings: %+v", got)
	}
}

func TestOAuth2ProxyCookieSecret(t *testing.T) {
	t.Parallel()
	valid := []string{
		"0123456789abcdef0123456789abcdef",
		"c2VjcmV0dGhpcnR5dHdvYnl0ZXMrYWJjZGVmZ2hpams",
		"yHBw2lh2Cvo6aI_jn_qMTr-pRAjtq0nzVgDJNb36jgQ=",
	}
	for _, secret := range valid {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieSecret] = secret
		if got := opFindings(t, env, "oauth2-proxy/cookie-secret"); len(got) != 0 {
			t.Fatalf("secret %q findings=%+v", secret, got)
		}
	}
	for _, secret := range []string{"short", "YWJjZGVmCg", strings.Repeat("a", 33)} {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieSecret] = secret
		got := opFindings(t, env, "oauth2-proxy/cookie-secret")
		if len(got) != 1 || got[0].Severity != SeverityError {
			t.Fatalf("secret %q findings=%+v, want one error", secret, got)
		}
	}
	env := baseOAuth2ProxyEnv()
	delete(env.Values, opCookieSecret)
	if got := opFindings(t, env, "oauth2-proxy/cookie-secret"); len(got) != 1 {
		t.Fatalf("missing findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyCookieSecretFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cookie"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "short"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := baseOAuth2ProxyEnv()
	env.Dir = dir
	env.Values[opCookieSecret] = ""
	env.Values[opCookieSecretFile] = "cookie"
	if got := opFindings(t, env, "oauth2-proxy/cookie-secret"); len(got) != 0 {
		t.Fatalf("valid file findings=%+v", got)
	}
	env.Values[opCookieSecretFile] = "short"
	if got := opFindings(t, env, "oauth2-proxy/cookie-secret"); len(got) != 1 {
		t.Fatalf("short file findings=%+v, want one", got)
	}
	env.Values[opCookieSecretFile] = "missing"
	if got := opFindings(t, env, "oauth2-proxy/cookie-secret"); len(got) != 1 {
		t.Fatalf("missing file findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyCookieOptions(t *testing.T) {
	t.Parallel()
	t.Run("refresh less than expire", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieExpire] = "1h"
		env.Values[opCookieRefresh] = "30m"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("refresh equal to expire", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieExpire] = "1h"
		env.Values[opCookieRefresh] = "1h"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("expire zero disables comparison", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieExpire] = "0s"
		env.Values[opCookieRefresh] = "1h"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("invalid durations", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieExpire] = "soon"
		env.Values[opCookieRefresh] = "later"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 2 {
			t.Fatalf("findings=%+v, want two", got)
		}
	})
	t.Run("samesite", func(t *testing.T) {
		for _, valid := range []string{"", "lax", "strict", "none"} {
			env := baseOAuth2ProxyEnv()
			env.Values[opCookieSameSite] = valid
			if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 0 {
				t.Fatalf("samesite %q findings=%+v", valid, got)
			}
		}
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieSameSite] = "Lax"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 1 {
			t.Fatalf("invalid samesite findings=%+v, want one", got)
		}
	})
	t.Run("cookie name", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opCookieName] = "_oauth2;proxy"
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 1 {
			t.Fatalf("invalid name findings=%+v, want one", got)
		}
		env = baseOAuth2ProxyEnv()
		env.Values[opCookieName] = strings.Repeat("a", 260)
		if got := opFindings(t, env, "oauth2-proxy/cookie"); len(got) != 1 {
			t.Fatalf("long name findings=%+v, want one", got)
		}
	})
}

func TestOAuth2ProxyEmailValidation(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	delete(env.Values, opEmailDomains)
	if got := opFindings(t, env, "oauth2-proxy/email-validation"); len(got) != 1 {
		t.Fatalf("missing findings=%+v, want one", got)
	}
	env.Values[opAuthEmailsFile] = "emails.txt"
	if got := opFindings(t, env, "oauth2-proxy/email-validation"); len(got) != 0 {
		t.Fatalf("file findings=%+v", got)
	}
	delete(env.Values, opAuthEmailsFile)
	env.Values[opHtpasswdFile] = ".htpasswd"
	if got := opFindings(t, env, "oauth2-proxy/email-validation"); len(got) != 0 {
		t.Fatalf("htpasswd findings=%+v", got)
	}
}

func TestOAuth2ProxyClientCredentials(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret"), []byte("client-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("missing client id", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		delete(env.Values, opClientID)
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("missing secret", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		delete(env.Values, opClientSecret)
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("login.gov does not need secret", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		delete(env.Values, opClientSecret)
		env.Values[opProvider] = "login.gov"
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("entra federated does not need secret", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		delete(env.Values, opClientSecret)
		env.Values[opProvider] = "entra-id"
		env.Values[opEntraFederatedTokenAuth] = "true"
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("readable secret file", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Dir = dir
		env.Values[opClientSecret] = ""
		env.Values[opClientSecretFile] = "secret"
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
		env.Values[opClientSecretFile] = "missing"
		if got := opFindings(t, env, "oauth2-proxy/client-credentials"); len(got) != 1 {
			t.Fatalf("missing file findings=%+v, want one", got)
		}
	})
}

func TestOAuth2ProxyProvider(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("unknown provider", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opProvider] = "unknown"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("signing algorithms", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opOIDCEnabledSigningAlgs] = "RS256,EdDSA"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
		env.Values[opOIDCEnabledSigningAlgs] = "RS256,HS1"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("invalid alg findings=%+v, want one", got)
		}
	})
	t.Run("entra federated token file", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opProvider] = "entra-id"
		env.Values[opOIDCIssuerURL] = "https://login.microsoftonline.com/common/v2.0"
		env.Values[opEntraFederatedTokenAuth] = "true"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("missing path findings=%+v, want one", got)
		}
		env.Dir = dir
		env.Values[opEntraFederatedTokenFilePath] = "token"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
			t.Fatalf("valid file findings=%+v", got)
		}
		env.Values[opEntraFederatedTokenFilePath] = "missing"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("missing file findings=%+v, want one", got)
		}
	})
	t.Run("google credentials", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Dir = dir
		env.Values[opGoogleAdminEmail] = "admin@example.com"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("missing SAJSON findings=%+v, want one", got)
		}
		env.Values[opGoogleSAJSON] = "sa.json"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("missing SAJSON file findings=%+v, want one", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "sa.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
		env.Values[opGoogleUseADC] = "true"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("both ADC and SAJSON findings=%+v, want one", got)
		}
		env = baseOAuth2ProxyEnv()
		env.Values[opGoogleUseADC] = "true"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 1 {
			t.Fatalf("ADC missing admin email findings=%+v, want one", got)
		}
		env.Values[opGoogleAdminEmail] = "admin@example.com"
		if got := opFindings(t, env, "oauth2-proxy/provider"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
}

func TestOAuth2ProxyRedirectURL(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	delete(env.Values, opRedirectURL)
	if got := opFindings(t, env, "oauth2-proxy/redirect-url"); len(got) != 0 {
		t.Fatalf("secure default findings=%+v", got)
	}
	env.Values[opCookieSecure] = "false"
	got := opFindings(t, env, "oauth2-proxy/redirect-url")
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("insecure redirect findings=%+v, want one warning", got)
	}
	env.Values[opReverseProxy] = "true"
	if got := opFindings(t, env, "oauth2-proxy/redirect-url"); len(got) != 0 {
		t.Fatalf("reverse proxy findings=%+v", got)
	}
	env.Values[opRedirectURL] = "://bad"
	if got := opFindings(t, env, "oauth2-proxy/redirect-url"); len(got) != 1 {
		t.Fatalf("bad URL findings=%+v, want one", got)
	}
}

func TestOAuth2ProxyUpstreams(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{
		"http://127.0.0.1:8080",
		"https://app.example.com, http://127.0.0.1:9090",
		"static://202",
		"file:///var/www",
		"unix:///tmp/app.sock",
	} {
		env := baseOAuth2ProxyEnv()
		env.Values[opUpstreams] = valid
		if got := opFindings(t, env, "oauth2-proxy/upstreams"); len(got) != 0 {
			t.Fatalf("value %q findings=%+v", valid, got)
		}
	}
	for _, invalid := range []string{"ftp://app.example.com", "http://[::1"} {
		env := baseOAuth2ProxyEnv()
		env.Values[opUpstreams] = invalid
		if got := opFindings(t, env, "oauth2-proxy/upstreams"); len(got) != 1 {
			t.Fatalf("value %q findings=%+v, want one", invalid, got)
		}
	}
}

func TestOAuth2ProxyTrustedIPs(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	env.Values[opTrustedIPs] = "10.0.0.0/8,192.168.1.10"
	env.Values[opTrustedProxyIPs] = "127.0.0.1,::1/128"
	if got := opFindings(t, env, "oauth2-proxy/trusted-ips"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env.Values[opTrustedIPs] = "not-an-ip"
	if got := opFindings(t, env, "oauth2-proxy/trusted-ips"); len(got) != 1 {
		t.Fatalf("invalid IP findings=%+v, want one", got)
	}
	env = baseOAuth2ProxyEnv()
	env.Values[opTrustedIPs] = "192.168.1.0/24"
	env.Values[opReverseProxy] = "true"
	got := opFindings(t, env, "oauth2-proxy/trusted-ips")
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("trusted-ip with reverse proxy findings=%+v, want one warning", got)
	}
}

func TestOAuth2ProxyRoutes(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	env.Values[opSkipAuthRoutes] = "GET=^/api/status,POST=^/api/import$"
	env.Values[opSkipAuthRegex] = "^/health$,^/metrics$"
	env.Values[opAPIRoutes] = "^/api/"
	if got := opFindings(t, env, "oauth2-proxy/routes"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env.Values[opSkipAuthRoutes] = "GET=["
	env.Values[opSkipAuthRegex] = "^/ok$,["
	env.Values[opAPIRoutes] = "("
	if got := opFindings(t, env, "oauth2-proxy/routes"); len(got) != 3 {
		t.Fatalf("findings=%+v, want three", got)
	}
}

func TestOAuth2ProxyTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "proxy")
	otherCert, otherKey := writeSelfSignedPair(t, dir, "other")

	t.Run("valid app pair", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opTLSCertFile] = cert
		env.Values[opTLSKeyFile] = key
		env.Values[opTLSMinVersion] = "TLS1.3"
		env.Values[opTLSCipherSuites] = "TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("half app pair", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opTLSCertFile] = cert
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("mismatched pair", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opTLSCertFile] = cert
		env.Values[opTLSKeyFile] = otherKey
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
		_ = otherCert
	})
	t.Run("missing file", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opTLSCertFile] = filepath.Join(dir, "missing.pem")
		env.Values[opTLSKeyFile] = key
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("invalid min version and cipher", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opTLSCertFile] = cert
		env.Values[opTLSKeyFile] = key
		env.Values[opTLSMinVersion] = "TLS1.1"
		env.Values[opTLSCipherSuites] = "NOT_A_CIPHER"
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 2 {
			t.Fatalf("findings=%+v, want two", got)
		}
	})
	t.Run("metrics address needs TLS", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opMetricsSecure] = ":9443"
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
		env.Values[opMetricsTLSCert] = cert
		env.Values[opMetricsTLSKey] = key
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("metrics half pair", func(t *testing.T) {
		env := baseOAuth2ProxyEnv()
		env.Values[opMetricsTLSCert] = cert
		if got := opFindings(t, env, "oauth2-proxy/tls"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
}

func TestOAuth2ProxySessionCookie(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	env.Values[opSessionMinimal] = "true"
	env.Values[opCookieRefresh] = "1h"
	if got := opFindings(t, env, "oauth2-proxy/session-cookie"); len(got) != 1 {
		t.Fatalf("findings=%+v, want one", got)
	}
	env = baseOAuth2ProxyEnv()
	env.Values[opSessionMinimal] = "true"
	if got := opFindings(t, env, "oauth2-proxy/session-cookie"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env = baseOAuth2ProxyEnv()
	env.Values[opCookieRefresh] = "1h"
	if got := opFindings(t, env, "oauth2-proxy/session-cookie"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}

func TestOAuth2ProxyBooleans(t *testing.T) {
	t.Parallel()
	env := baseOAuth2ProxyEnv()
	env.Values[opCookieSecure] = "maybe"
	got := opFindings(t, env, "oauth2-proxy/booleans")
	if len(got) != 1 || got[0].Severity != SeverityError {
		t.Fatalf("findings=%+v, want one error", got)
	}
	env = baseOAuth2ProxyEnv()
	env.Values[opCookieSecure] = "FALSE"
	if got := opFindings(t, env, "oauth2-proxy/booleans"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}
