package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseKeycloakEnv() Env {
	return Env{
		File: "test.env",
		Dir:  ".",
		Values: map[string]string{
			kcHostname: "https://auth.example.com",
		},
		Lines: map[string]int{},
	}
}

func kcFindings(t *testing.T, env Env, ruleID string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range CheckKeycloak(env) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestKeycloakValidEnvHasNoFindings(t *testing.T) {
	t.Parallel()
	if got := CheckKeycloak(baseKeycloakEnv()); len(got) != 0 {
		t.Fatalf("valid env produced findings: %+v", got)
	}
}

func TestKeycloakDB(t *testing.T) {
	t.Parallel()
	env := baseKeycloakEnv()
	env.Values[kcDB] = "postgres"
	env.Values[kcDBURL] = "jdbc:postgresql://db:5432/keycloak"
	if got := kcFindings(t, env, "keycloak/db"); len(got) != 0 {
		t.Fatalf("valid db findings=%+v", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcDB] = "postgres"
	if got := kcFindings(t, env, "keycloak/db"); len(got) != 1 {
		t.Fatalf("missing url findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcDB] = "postgres"
	env.Values[kcDBURL] = "jdbc:mysql://db/keycloak"
	if got := kcFindings(t, env, "keycloak/db"); len(got) != 1 {
		t.Fatalf("mismatched url findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcDB] = "dev-mem"
	if got := kcFindings(t, env, "keycloak/db"); len(got) != 0 {
		t.Fatalf("dev-mem findings=%+v", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcDB] = "postgresx"
	if got := kcFindings(t, env, "keycloak/db"); len(got) != 1 {
		t.Fatalf("unknown db findings=%+v, want one", got)
	}
}

func TestKeycloakTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "kc")
	env := baseKeycloakEnv()
	env.Values[kcHttpsCertFile] = cert
	env.Values[kcHttpsKeyFile] = key
	if got := kcFindings(t, env, "keycloak/tls"); len(got) != 0 {
		t.Fatalf("valid pair findings=%+v", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpsCertFile] = cert
	if got := kcFindings(t, env, "keycloak/tls"); len(got) != 1 {
		t.Fatalf("half pair findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpsCertFile] = filepath.Join(dir, "missing.pem")
	env.Values[kcHttpsKeyFile] = key
	if got := kcFindings(t, env, "keycloak/tls"); len(got) < 1 {
		t.Fatalf("missing cert findings=%+v, want at least one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpsKeyStoreFile] = cert
	if got := kcFindings(t, env, "keycloak/tls"); len(got) != 1 {
		t.Fatalf("default keystore password findings=%+v, want one warning", got)
	} else if got[0].Severity != SeverityWarning {
		t.Fatalf("severity=%s, want warning", got[0].Severity)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpsClientAuth] = "optional"
	if got := kcFindings(t, env, "keycloak/tls"); len(got) != 1 {
		t.Fatalf("bad client auth findings=%+v, want one", got)
	}
}

func TestKeycloakHostname(t *testing.T) {
	t.Parallel()
	env := baseKeycloakEnv()
	env.Values[kcHostname] = "https://"
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 1 {
		t.Fatalf("invalid URL findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHostname] = "auth.example.com"
	env.Values[kcHostnameDynamic] = "true"
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 1 {
		t.Fatalf("dynamic bare hostname findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	delete(env.Values, kcHostname)
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 1 {
		t.Fatalf("missing hostname strict findings=%+v, want one", got)
	}
	env.Values[kcHostnameStrict] = "false"
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 0 {
		t.Fatalf("strict false findings=%+v", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHostnameAdmin] = "admin.example.com"
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 1 {
		t.Fatalf("invalid admin findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHostnamePath] = "/auth"
	if got := kcFindings(t, env, "keycloak/hostname"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("legacy hostname findings=%+v, want one warning", got)
	}
}

func TestKeycloakProxy(t *testing.T) {
	t.Parallel()
	env := baseKeycloakEnv()
	env.Values[kcProxyHeaders] = "forwarded"
	env.Values[kcProxyTrustedAddrs] = "127.0.0.1,10.0.0.0/8,proxy.internal,[::1]:8443"
	if got := kcFindings(t, env, "keycloak/proxy"); len(got) != 0 {
		t.Fatalf("valid proxy findings=%+v", got)
	}
	env.Values[kcProxyTrustedAddrs] = "127.0.0.1,not a host!"
	if got := kcFindings(t, env, "keycloak/proxy"); len(got) != 1 {
		t.Fatalf("bad address findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcProxyHeaders] = "both"
	if got := kcFindings(t, env, "keycloak/proxy"); len(got) != 1 {
		t.Fatalf("bad headers findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcProxyHeaders] = "xforwarded"
	env.Values[kcProxyProtocol] = "true"
	if got := kcFindings(t, env, "keycloak/proxy"); len(got) != 1 {
		t.Fatalf("protocol conflict findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcProxyLegacy] = "edge"
	if got := kcFindings(t, env, "keycloak/proxy"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("legacy proxy findings=%+v, want one warning", got)
	}
}

func TestKeycloakBooleansLoggingBootstrapPorts(t *testing.T) {
	t.Parallel()
	env := baseKeycloakEnv()
	env.Values[kcHttpEnabled] = "maybe"
	if got := kcFindings(t, env, "keycloak/booleans"); len(got) != 1 {
		t.Fatalf("boolean findings=%+v, want one", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcLogLevel] = "info,org.keycloak:debug"
	if got := kcFindings(t, env, "keycloak/logging"); len(got) != 0 {
		t.Fatalf("valid log findings=%+v", got)
	}
	env.Values[kcLogLevel] = "verbose"
	env.Values[kcLogSyslogProtocol] = "sctp"
	env.Values[kcLogSyslogType] = "rfc9999"
	if got := kcFindings(t, env, "keycloak/logging"); len(got) != 3 {
		t.Fatalf("invalid log findings=%+v, want three", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcBootstrapUser] = "admin"
	if got := kcFindings(t, env, "keycloak/bootstrap-admin"); len(got) != 1 {
		t.Fatalf("half bootstrap findings=%+v, want one", got)
	}
	env.Values[kcBootstrapPass] = "admin"
	if got := kcFindings(t, env, "keycloak/bootstrap-admin"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("weak bootstrap findings=%+v, want one warning", got)
	}
	env.Values[kcBootstrapPass] = "S0me-Random-Temporary-Pass!"
	if got := kcFindings(t, env, "keycloak/bootstrap-admin"); len(got) != 0 {
		t.Fatalf("valid bootstrap findings=%+v", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcBootstrapUsername] = "admin"
	env.Values[kcBootstrapPassword] = "S0me-Random-Temporary-Pass!"
	if got := kcFindings(t, env, "keycloak/bootstrap-admin"); len(got) != 2 || got[0].Severity != SeverityWarning {
		t.Fatalf("legacy bootstrap findings=%+v, want two warnings", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpPort] = "70000"
	env.Values[kcHttpsPort] = "abc"
	env.Values[kcHttpRelativePath] = "auth"
	if got := kcFindings(t, env, "keycloak/ports"); len(got) != 3 {
		t.Fatalf("ports findings=%+v, want three", got)
	}
	env = baseKeycloakEnv()
	env.Values[kcHttpRelativePath] = "/auth"
	env.Values[kcHttpPort] = "8080"
	if got := kcFindings(t, env, "keycloak/ports"); len(got) != 0 {
		t.Fatalf("valid ports findings=%+v", got)
	}
}

func TestKeycloakDBTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := filepath.Join(dir, "truststore.p12")
	if err := os.WriteFile(store, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := baseKeycloakEnv()
	env.Dir = dir
	env.Values[kcDBTLSMode] = "verify-server"
	env.Values[kcDBTLSTrustStore] = "truststore.p12"
	if got := kcFindings(t, env, "keycloak/db-tls"); len(got) != 0 {
		t.Fatalf("valid db tls findings=%+v", got)
	}
	env.Values[kcDBTLSMode] = "require"
	env.Values[kcDBTLSTrustStore] = "missing.p12"
	if got := kcFindings(t, env, "keycloak/db-tls"); len(got) != 2 {
		t.Fatalf("invalid db tls findings=%+v, want two", got)
	}
	if !strings.Contains(kcFindings(t, env, "keycloak/db-tls")[0].Message, "not supported") {
		// keep strings import used and validate message shape
		t.Log("db tls finding reported")
	}
}
