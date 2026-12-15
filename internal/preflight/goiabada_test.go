package preflight

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func baseGoiabadaEnv() Env {
	return Env{
		File: "test.env",
		Dir:  ".",
		Values: map[string]string{
			envAuthServerBaseURL:   "https://auth.example.com",
			envAdminConsoleBaseURL: "https://console.example.com",
			envAdminEmail:          "admin@example.com",
			envAdminPassword:       "SeedTest_p4ssword!",
			envClientSecret:        strings.Repeat("aB3xY7pQ", 7) + "aB3x",
			envAESKey:              strings.Repeat("ab", 32),
			envAuthSessionAuth:     strings.Repeat("ab", 64),
			envAuthSessionEnc:      strings.Repeat("cd", 32),
			envConsoleSessionAuth:  strings.Repeat("ef", 64),
			envConsoleSessionEnc:   strings.Repeat("01", 32),
		},
		Lines: map[string]int{},
	}
}

func findingsFor(t *testing.T, env Env, ruleID string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range CheckGoiabada(env) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestGoiabadaValidEnvHasNoFindings(t *testing.T) {
	t.Parallel()
	if got := CheckGoiabada(baseGoiabadaEnv()); len(got) != 0 {
		t.Fatalf("valid env produced findings: %+v", got)
	}
}

func TestGoiabadaClientSecretRule(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		secret   string
		unset    bool
		wantFind bool
	}{
		"60 chars":    {strings.Repeat("a", 60), false, false},
		"59 chars":    {strings.Repeat("a", 59), false, true},
		"256 chars":   {strings.Repeat("a", 256), false, true},
		"space":       {strings.Repeat("a", 59) + " ", false, true},
		"missing":     {"", true, true},
		"empty":       {"", false, true},
		"allowed set": {"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := baseGoiabadaEnv()
			if tc.unset {
				delete(env.Values, envClientSecret)
			} else {
				env.Values[envClientSecret] = tc.secret
			}
			got := findingsFor(t, env, "goiabada/admin-console-secret")
			if (len(got) > 0) != tc.wantFind {
				t.Fatalf("findings=%+v, wantFind=%v", got, tc.wantFind)
			}
		})
	}
}

func TestGoiabadaWeakClientSecret(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		secret string
		want   bool
	}{
		"diverse":              {strings.Repeat("aB3xY7pQ", 7) + "aB3x", false},
		"repeated character":   {strings.Repeat("a", 60), true},
		"seven distinct":       {strings.Repeat("abcdefg", 8) + "abcdefg", true},
		"placeholder in value": {"changeme" + strings.Repeat("aB3xY7pQ", 6) + "abcd", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := baseGoiabadaEnv()
			env.Values[envClientSecret] = tc.secret
			got := findingsFor(t, env, "goiabada/weak-client-secret")
			if (len(got) > 0) != tc.want {
				t.Fatalf("weak findings=%+v, want=%v", got, tc.want)
			}
			if len(got) > 0 && got[0].Severity != SeverityWarning {
				t.Fatalf("severity=%s, want warning", got[0].Severity)
			}
		})
	}
	t.Run("format failure only reports format rule", func(t *testing.T) {
		t.Parallel()
		env := baseGoiabadaEnv()
		env.Values[envClientSecret] = "short"
		if got := findingsFor(t, env, "goiabada/weak-client-secret"); len(got) != 0 {
			t.Fatalf("weak findings=%+v, want none", got)
		}
	})
}

func TestGoiabadaAdminPasswordRule(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		password string
		unset    bool
		want     Severity
	}{
		"valid":    {"SeedTest_p4ssword!", false, ""},
		"changeme": {"changeme", false, SeverityError},
		"short":    {"short", false, SeverityError},
		"over 72":  {strings.Repeat("a", 73), false, SeverityError},
		"missing":  {"", true, SeverityWarning},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := baseGoiabadaEnv()
			if tc.unset {
				delete(env.Values, envAdminPassword)
			} else {
				env.Values[envAdminPassword] = tc.password
			}
			got := findingsFor(t, env, "goiabada/admin-password")
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want {
				t.Fatalf("findings=%+v, want one %s", got, tc.want)
			}
		})
	}
}

func TestGoiabadaSessionKeys(t *testing.T) {
	t.Parallel()
	t.Run("missing current key", func(t *testing.T) {
		env := baseGoiabadaEnv()
		delete(env.Values, envAuthSessionAuth)
		if got := findingsFor(t, env, "goiabada/session-keys"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("wrong hex length", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envConsoleSessionEnc] = strings.Repeat("ab", 31)
		if got := findingsFor(t, env, "goiabada/session-keys"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("non hex", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envAuthSessionEnc] = strings.Repeat("zz", 32)
		if got := findingsFor(t, env, "goiabada/session-keys"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("previous pair half set", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envAuthSessionAuthPrev] = strings.Repeat("ab", 64)
		if got := findingsFor(t, env, "goiabada/session-keys"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("previous pair valid", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envAuthSessionAuthPrev] = strings.Repeat("ab", 64)
		env.Values[envAuthSessionEncPrev] = strings.Repeat("cd", 32)
		if got := findingsFor(t, env, "goiabada/session-keys"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
}

func TestGoiabadaAESKey(t *testing.T) {
	t.Parallel()
	env := baseGoiabadaEnv()
	delete(env.Values, envAESKey)
	if got := findingsFor(t, env, "goiabada/aes-key"); len(got) != 1 {
		t.Fatalf("missing key findings=%+v, want one", got)
	}
	env = baseGoiabadaEnv()
	env.Values[envAESKey] = strings.Repeat("ab", 16)
	if got := findingsFor(t, env, "goiabada/aes-key"); len(got) != 1 {
		t.Fatalf("short key findings=%+v, want one", got)
	}
}

func writeSelfSignedPair(t *testing.T, dir, prefix string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "auth.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"auth.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+"-cert.pem")
	keyPath := filepath.Join(dir, prefix+"-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestGoiabadaTLSPair(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "auth")
	otherCert, otherKey := writeSelfSignedPair(t, dir, "other")

	t.Run("valid pair", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envTLSCertFile] = cert
		env.Values[envTLSKeyFile] = key
		if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("half pair", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envTLSCertFile] = cert
		if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envTLSCertFile] = filepath.Join(dir, "nope.pem")
		env.Values[envTLSKeyFile] = key
		if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("mismatched pair", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envTLSCertFile] = cert
		env.Values[envTLSKeyFile] = otherKey
		if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
		_ = otherCert
	})
}

func TestGoiabadaBaseURLsAndIssuer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		url     string
		wantID  string
		wantSev Severity
	}{
		{"invalid scheme", "ftp://auth.example.com", "goiabada/base-url", SeverityError},
		{"user info", "https://user:pass@auth.example.com", "goiabada/base-url", SeverityError},
		{"query", "https://auth.example.com?x=1", "goiabada/base-url", SeverityError},
		{"trailing slash", "https://auth.example.com/", "goiabada/base-url", SeverityWarning},
		{"too long issuer", "https://" + strings.Repeat("a", 55) + ".example.com", "goiabada/issuer-length", SeverityWarning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := baseGoiabadaEnv()
			env.Values[envAuthServerBaseURL] = tc.url
			got := findingsFor(t, env, tc.wantID)
			if len(got) == 0 {
				t.Fatalf("no %s finding for %q", tc.wantID, tc.url)
			}
			found := false
			for _, f := range got {
				if f.Severity == tc.wantSev {
					found = true
				}
			}
			if !found {
				t.Fatalf("findings=%+v, want severity %s", got, tc.wantSev)
			}
		})
	}
}

func TestGoiabadaAdminEmail(t *testing.T) {
	t.Parallel()
	env := baseGoiabadaEnv()
	env.Values[envAdminEmail] = "not an email"
	if got := findingsFor(t, env, "goiabada/admin-email"); len(got) != 1 {
		t.Fatalf("findings=%+v, want one", got)
	}
	t.Run("display name is rejected", func(t *testing.T) {
		t.Parallel()
		env := baseGoiabadaEnv()
		env.Values[envAdminEmail] = "Admin <admin@example.com>"
		if got := findingsFor(t, env, "goiabada/admin-email"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("missing email is not reported", func(t *testing.T) {
		t.Parallel()
		env := baseGoiabadaEnv()
		delete(env.Values, envAdminEmail)
		if got := findingsFor(t, env, "goiabada/admin-email"); len(got) != 0 {
			t.Fatalf("findings=%+v, want none", got)
		}
	})
}

func TestGoiabadaDBTLS(t *testing.T) {
	t.Parallel()
	env := baseGoiabadaEnv()
	env.Values[envDBTLSClientCert] = "client.pem"
	if got := findingsFor(t, env, "goiabada/db-tls"); len(got) < 1 {
		t.Fatal("half database TLS pair was not reported")
	}
}

func TestGoiabadaBooleanProxiesInternalCA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, _ := writeSelfSignedPair(t, dir, "ca")
	t.Run("booleans", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values["GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS"] = "yes"
		if got := findingsFor(t, env, "goiabada/booleans"); len(got) != 1 {
			t.Fatalf("bad bool findings=%+v, want one", got)
		}
		env.Values["GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS"] = "true"
		if got := findingsFor(t, env, "goiabada/booleans"); len(got) != 0 {
			t.Fatalf("valid bool findings=%+v", got)
		}
	})
	t.Run("trusted proxies", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envAuthTrustedProxies] = "127.0.0.1,10.0.0.0/8,::1"
		if got := findingsFor(t, env, "goiabada/trusted-proxies"); len(got) != 0 {
			t.Fatalf("valid proxies findings=%+v", got)
		}
		env.Values[envAuthTrustedProxies] = "[::1]"
		if got := findingsFor(t, env, "goiabada/trusted-proxies"); len(got) != 1 {
			t.Fatalf("bracketed IPv6 proxy findings=%+v, want one", got)
		}
		env.Values[envAuthTrustedProxies] = "proxy.internal"
		if got := findingsFor(t, env, "goiabada/trusted-proxies"); len(got) != 1 {
			t.Fatalf("invalid proxies findings=%+v, want one", got)
		}
	})
	t.Run("internal CA", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envConsoleInternalCA] = "missing.pem"
		if got := findingsFor(t, env, "goiabada/internal-ca"); len(got) != 1 {
			t.Fatalf("missing CA findings=%+v, want one", got)
		}
		env.Values[envConsoleInternalCA] = cert
		if got := findingsFor(t, env, "goiabada/internal-ca"); len(got) != 0 {
			t.Fatalf("valid CA findings=%+v", got)
		}
	})
}

func TestGoiabadaDatabaseRule(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, _ := writeSelfSignedPair(t, dir, "dbtls")
	t.Run("invalid basics", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envDBType] = "oracle"
		env.Values[envDBPort] = "70000"
		env.Values[envDBMaxOpenConns] = "0"
		env.Values[envDBMaxIdleConns] = "50"
		env.Values[envDBConnMaxLifetime] = "forever"
		env.Values[envDBTLSMode] = "sometimes"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 6 {
			t.Fatalf("findings=%+v, want six", got)
		}
	})
	t.Run("valid sqlite", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envDBType] = "sqlite"
		env.Values[envDBPort] = "3306"
		env.Values[envDBMaxOpenConns] = "20"
		env.Values[envDBMaxIdleConns] = "10"
		env.Values[envDBConnMaxLifetime] = "30m"
		env.Values[envDBConnMaxIdleTime] = "5m"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 0 {
			t.Fatalf("findings=%+v", got)
		}
	})
	t.Run("server name needs verify-full", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envDBType] = "postgres"
		env.Values[envDBTLSServerName] = "db.example.com"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
		env.Values[envDBTLSMode] = "verify-full"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 0 {
			t.Fatalf("findings=%+v", got)
		}
	})
	t.Run("postgres libpq variables", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Values[envDBType] = "postgres"
		env.Values["PGSSLMODE"] = "require"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("CA file requires verification mode", func(t *testing.T) {
		env := baseGoiabadaEnv()
		env.Dir = dir
		env.Values[envDBType] = "postgres"
		env.Values[envDBTLSCAFile] = cert
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
		env.Values[envDBTLSMode] = "verify-full"
		if got := findingsFor(t, env, "goiabada/database"); len(got) != 0 {
			t.Fatalf("findings=%+v", got)
		}
	})
}

func TestGoiabadaAdminConsoleTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "console")
	env := baseGoiabadaEnv()
	env.Dir = dir
	env.Values[envConsoleTLSCert] = "console-cert.pem"
	if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 1 {
		t.Fatalf("half admin console pair findings=%+v, want one", got)
	}
	env.Values[envConsoleTLSKey] = "console-key.pem"
	if got := findingsFor(t, env, "goiabada/tls-pair"); len(got) != 0 {
		t.Fatalf("valid admin console pair findings=%+v", got)
	}
	_ = cert
	_ = key
}
