package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const autheliaValidYAML = `
access_control:
  default_policy: deny
  rules:
    - domain: example.com
      policy: one_factor
authentication_backend:
  file:
    path: /config/users.yml
session:
  secret: session-secret
  storage: internal
  same_site: lax
  cookies:
    - domain: example.com
      authelia_url: https://auth.example.com
storage:
  encryption_key: "0123456789abcdefghij"
  local:
    path: /config/db.sqlite3
notifier:
  filesystem:
    filename: /config/notifications.txt
`

func autheliaFindings(t *testing.T, dir, content string) []Finding {
	t.Helper()
	findings, err := CheckAuthelia(FileSource{File: "configuration.yml", Dir: dir, Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckAuthelia: %v", err)
	}
	return findings
}

func autheliaRule(t *testing.T, dir, content, ruleID string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range autheliaFindings(t, dir, content) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestAutheliaValidConfigHasNoFindings(t *testing.T) {
	t.Parallel()
	if got := autheliaFindings(t, ".", autheliaValidYAML); len(got) != 0 {
		t.Fatalf("valid config produced findings: %+v", got)
	}
}

func TestAutheliaAccessControl(t *testing.T) {
	t.Parallel()
	bad := strings.Replace(autheliaValidYAML, "default_policy: deny", "default_policy: invalid", 1)
	if got := autheliaRule(t, ".", bad, "authelia/access-control"); len(got) != 1 {
		t.Fatalf("bad default policy findings=%+v, want one", got)
	}
	noRules := strings.Replace(autheliaValidYAML, "  rules:\n    - domain: example.com\n      policy: one_factor\n", "", 1)
	if got := autheliaRule(t, ".", noRules, "authelia/access-control"); len(got) != 1 {
		t.Fatalf("no rules findings=%+v, want one", got)
	}
	badRule := strings.Replace(autheliaValidYAML, "    - domain: example.com\n      policy: one_factor", "    - policy: invalid", 1)
	if got := autheliaRule(t, ".", badRule, "authelia/access-control"); len(got) != 2 {
		t.Fatalf("bad rule findings=%+v, want two", got)
	}
}

func TestAutheliaAuthenticationBackendAndNotifierAndOIDC(t *testing.T) {
	t.Parallel()
	noBackend := strings.Replace(autheliaValidYAML, "authentication_backend:\n  file:\n    path: /config/users.yml\n", "", 1)
	if got := autheliaRule(t, ".", noBackend, "authelia/authentication-backend"); len(got) != 1 {
		t.Fatalf("missing backend findings=%+v, want one", got)
	}
	badAlg := strings.Replace(autheliaValidYAML, "  file:\n    path: /config/users.yml", "  file:\n    path: /config/users.yml\n    password:\n      algorithm: md5", 1)
	if got := autheliaRule(t, ".", badAlg, "authelia/authentication-backend"); len(got) != 1 {
		t.Fatalf("bad alg findings=%+v, want one", got)
	}
	bothNotifiers := strings.Replace(autheliaValidYAML, "notifier:\n  filesystem:\n    filename: /config/notifications.txt", "notifier:\n  filesystem:\n    filename: /config/notifications.txt\n  smtp:\n    address: submission://smtp.example.com:587\n    sender: authelia@example.com", 1)
	if got := autheliaRule(t, ".", bothNotifiers, "authelia/notifier"); len(got) != 1 {
		t.Fatalf("both notifier findings=%+v, want one", got)
	}
	smtpNoSender := strings.Replace(autheliaValidYAML, "notifier:\n  filesystem:\n    filename: /config/notifications.txt", "notifier:\n  smtp:\n    address: submission://smtp.example.com:587", 1)
	if got := autheliaRule(t, ".", smtpNoSender, "authelia/notifier"); len(got) != 1 {
		t.Fatalf("smtp no sender findings=%+v, want one", got)
	}
	oidc := autheliaValidYAML + `
identity_providers:
  oidc:
    clients:
      - client_id: web
        client_name: Web
        client_secret: hashed
        redirect_uris: [https://app.example.com/callback]
        authorization_policy: one_factor
    jwks:
      - key_id: key1
        use: sig
        algorithm: RS256
        key: abc
`
	// The above is minimal for our structural rule; issuer key present via jwks.
	if got := autheliaRule(t, ".", oidc, "authelia/oidc"); len(got) != 0 {
		t.Fatalf("valid oidc findings=%+v", got)
	}
	noClients := strings.Replace(oidc, "    clients:\n      - client_id: web\n        client_name: Web\n        client_secret: hashed\n        redirect_uris: [https://app.example.com/callback]\n        authorization_policy: one_factor\n", "", 1)
	if got := autheliaRule(t, ".", noClients, "authelia/oidc"); len(got) != 1 {
		t.Fatalf("no oidc clients findings=%+v, want one", got)
	}
	noKeys := strings.Replace(oidc, "    jwks:\n      - key_id: key1\n        use: sig\n        algorithm: RS256\n        key: abc\n", "", 1)
	if got := autheliaRule(t, ".", noKeys, "authelia/oidc"); len(got) != 1 {
		t.Fatalf("no oidc keys findings=%+v, want one", got)
	}
	badPKCE := strings.Replace(oidc, "  oidc:\n", "  oidc:\n    enforce_pkce: sometimes\n", 1)
	if got := autheliaRule(t, ".", badPKCE, "authelia/oidc"); len(got) != 1 {
		t.Fatalf("bad pkce findings=%+v, want one", got)
	}
}

func TestAutheliaSessionStorageTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "authelia")
	tlsYAML := autheliaValidYAML + `
server:
  tls:
    certificate: ` + cert + `
    key: ` + key + `
`
	if got := autheliaFindings(t, dir, tlsYAML); len(got) != 0 {
		t.Fatalf("valid tls findings=%+v", got)
	}
	halfTLS := strings.Replace(tlsYAML, "    key: "+key+"\n", "", 1)
	if got := autheliaRule(t, dir, halfTLS, "authelia/tls"); len(got) != 1 {
		t.Fatalf("half tls findings=%+v, want one", got)
	}
	missingTLS := strings.Replace(tlsYAML, key, filepath.Join(dir, "nope.pem"), 1)
	if got := autheliaRule(t, dir, missingTLS, "authelia/tls"); len(got) != 1 {
		t.Fatalf("missing tls findings=%+v, want one", got)
	}
	badCookie := strings.Replace(autheliaValidYAML, "      authelia_url: https://auth.example.com", "      authelia_url: http://auth.example.com", 1)
	if got := autheliaRule(t, ".", badCookie, "authelia/session"); len(got) != 1 {
		t.Fatalf("insecure cookie url findings=%+v, want one", got)
	}
	noCookies := strings.Replace(autheliaValidYAML, "    - domain: example.com\n      authelia_url: https://auth.example.com\n", "", 1)
	if got := autheliaRule(t, ".", noCookies, "authelia/session"); len(got) != 1 {
		t.Fatalf("no cookies findings=%+v, want one", got)
	}
	shortKey := strings.Replace(autheliaValidYAML, `encryption_key: "0123456789abcdefghij"`, `encryption_key: "short"`, 1)
	if got := autheliaRule(t, ".", shortKey, "authelia/storage"); len(got) != 1 {
		t.Fatalf("short key findings=%+v, want one", got)
	}
	noStorage := strings.Replace(autheliaValidYAML, "  local:\n    path: /config/db.sqlite3\n", "", 1)
	if got := autheliaRule(t, ".", noStorage, "authelia/storage"); len(got) != 1 {
		t.Fatalf("no storage findings=%+v, want one", got)
	}
}

func TestAutheliaParseError(t *testing.T) {
	t.Parallel()
	_, err := CheckAuthelia(FileSource{File: "bad.yml", Raw: []byte("access_control: [")})
	if err == nil {
		t.Fatal("expected parse error")
	}
}

var _ = os.Stat
