package preflight

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Goiabada environment keys this adapter reads.
const (
	envAuthServerBaseURL   = "GOIABADA_AUTHSERVER_BASEURL"
	envAdminConsoleBaseURL = "GOIABADA_ADMINCONSOLE_BASEURL"
	envInternalBaseURL     = "GOIABADA_AUTHSERVER_INTERNALBASEURL"
	envAdminEmail          = "GOIABADA_ADMIN_EMAIL"
	envAdminPassword       = "GOIABADA_ADMIN_PASSWORD"
	envClientSecret        = "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET"
	envAESKey              = "GOIABADA_AES_ENCRYPTION_KEY"
	envAESKeyPrevious      = "GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS"
	envAuthSessionAuth     = "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY"
	envAuthSessionEnc      = "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY"
	envAuthSessionAuthPrev = "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS"
	envAuthSessionEncPrev  = "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS"
	envConsoleSessionAuth  = "GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY"
	envConsoleSessionEnc   = "GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY"
	envConsoleSessionAuthP = "GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS"
	envConsoleSessionEncP  = "GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS"
	envTLSCertFile         = "GOIABADA_AUTHSERVER_CERTFILE"
	envTLSKeyFile          = "GOIABADA_AUTHSERVER_KEYFILE"
	envDBTLSCAFile         = "GOIABADA_DB_TLS_CA_FILE"
	envDBTLSClientCert     = "GOIABADA_DB_TLS_CLIENT_CERT_FILE"
	envDBTLSClientKey      = "GOIABADA_DB_TLS_CLIENT_KEY_FILE"
)

const (
	clientSecretMin       = 60
	clientSecretMax       = 255
	adminPasswordMin      = 15
	adminPasswordMaxBytes = 72
	issuerMaxUnits        = 60
)

var goiabadaRules = []Rule{
	{ID: "goiabada/admin-console-secret", Title: "Admin console client secret meets the client secret rule", Description: "The secret must be 60 to 255 characters, each an ASCII letter, digit, '-', '_' or '.', as the auth server's Admin API and recovery action require.", DefaultSeverity: SeverityError},
	{ID: "goiabada/weak-client-secret", Title: "Admin console client secret is not a placeholder or low-variety value", Description: "A secret that passes the 60-character format rule can still be guessable when it repeats one character or contains a placeholder word. Use a randomly generated secret.", DefaultSeverity: SeverityWarning},
	{ID: "goiabada/admin-password", Title: "First administrator password is usable", Description: "The first start refuses a password shorter than 15 characters, longer than bcrypt's 72 bytes, or the published 'changeme'.", DefaultSeverity: SeverityError},
	{ID: "goiabada/session-keys", Title: "Session keys are present and well formed", Description: "Each server's current pair is required: a 64-byte authentication key and a 32-byte encryption key, hex-encoded. A previous pair is both present or both absent.", DefaultSeverity: SeverityError},
	{ID: "goiabada/aes-key", Title: "Data encryption key is a 32-byte hex key", Description: "The auth server encrypts stored secrets with GOIABADA_AES_ENCRYPTION_KEY, a 32-byte hex value; the previous key, when set, must be one too.", DefaultSeverity: SeverityError},
	{ID: "goiabada/tls-pair", Title: "TLS certificate and key are a pair that loads", Description: "GOIABADA_AUTHSERVER_CERTFILE and GOIABADA_AUTHSERVER_KEYFILE are both set or both empty, the files exist, and they form a loadable pair.", DefaultSeverity: SeverityError},
	{ID: "goiabada/base-url", Title: "Configured base URLs are valid", Description: "A base URL is an absolute http or https URL with a host, no user info, query, fragment or trailing slash.", DefaultSeverity: SeverityError},
	{ID: "goiabada/issuer-length", Title: "Issuer (auth server base URL) fits the settings column", Description: "The first start seeds the auth server base URL as the issuer, which allows at most 60 UTF-16 code units.", DefaultSeverity: SeverityWarning},
	{ID: "goiabada/admin-email", Title: "First administrator email is a single address", Description: "GOIABADA_ADMIN_EMAIL, when set, must be one bare email address; it is seeded with the first administrator.", DefaultSeverity: SeverityError},
	{ID: "goiabada/db-tls", Title: "Database TLS files are consistent", Description: "A client certificate without its key, a key without its certificate, or a missing CA file is a configuration error the database driver refuses.", DefaultSeverity: SeverityWarning},
}

// GoiabadaRules returns the adapter's rule catalog.
func GoiabadaRules() []Rule { return append([]Rule(nil), goiabadaRules...) }

func rule(id string) Rule {
	for _, r := range goiabadaRules {
		if r.ID == id {
			return r
		}
	}
	panic("unknown rule " + id)
}

func newFinding(id string, env Env, key string, severity Severity, message, suggestion string) Finding {
	r := rule(id)
	if severity == "" {
		severity = r.DefaultSeverity
	}
	return Finding{
		RuleID:     r.ID,
		Title:      r.Title,
		Severity:   severity,
		Message:    message,
		Suggestion: suggestion,
		File:       env.File,
		Line:       env.Line(key),
	}
}

// CheckGoiabada runs every goiabada rule over env.
func CheckGoiabada(env Env) []Finding {
	var findings []Finding
	findings = append(findings, checkClientSecret(env)...)
	findings = append(findings, checkAdminPassword(env)...)
	findings = append(findings, checkSessionKeys(env)...)
	findings = append(findings, checkAESKey(env)...)
	findings = append(findings, checkTLSPair(env)...)
	findings = append(findings, checkBaseURLs(env)...)
	findings = append(findings, checkAdminEmail(env)...)
	findings = append(findings, checkDBTLS(env)...)
	return findings
}

func checkClientSecret(env Env) []Finding {
	secret, ok := env.Lookup(envClientSecret)
	if !ok || secret == "" {
		return []Finding{newFinding("goiabada/admin-console-secret", env, envClientSecret, SeverityError,
			envClientSecret+" is empty; the admin console refuses to start without it",
			"set it to the 60-character secret admin-console-client holds in the auth server's database")}
	}
	if len(secret) < clientSecretMin || len(secret) > clientSecretMax {
		return []Finding{newFinding("goiabada/admin-console-secret", env, envClientSecret, SeverityError,
			fmt.Sprintf("%s is %d characters; the client secret rule allows %d to %d", envClientSecret, len(secret), clientSecretMin, clientSecretMax),
			"reissue a 60-character secret and rotate it with goiabada-authserver rotate-admin-console-secret")}
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return []Finding{newFinding("goiabada/admin-console-secret", env, envClientSecret, SeverityError,
			envClientSecret+" contains a character outside letters, digits, '-', '_' and '.'",
			"reissue the secret with only the allowed characters and rotate it")}
	}
	if weakClientSecret(secret) {
		return []Finding{newFinding("goiabada/weak-client-secret", env, envClientSecret, SeverityWarning,
			envClientSecret+" passes the format rule but looks like a placeholder or has very little variety",
			"generate a random secret, for example: openssl rand -base64 48")}
	}
	return nil
}

func weakClientSecret(secret string) bool {
	distinct := map[byte]struct{}{}
	for i := 0; i < len(secret); i++ {
		distinct[secret[i]] = struct{}{}
	}
	if len(distinct) < 8 {
		return true
	}
	lower := strings.ToLower(secret)
	for _, word := range []string{"changeme", "change-me", "password", "secret", "placeholder", "example"} {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

func checkAdminPassword(env Env) []Finding {
	password, ok := env.Lookup(envAdminPassword)
	if !ok || password == "" {
		return []Finding{newFinding("goiabada/admin-password", env, envAdminPassword, SeverityWarning,
			envAdminPassword+" is empty; a first start cannot seed an administrator without it",
			"set it for the first start, then remove it once the administrator exists")}
	}
	if password == "changeme" {
		return []Finding{newFinding("goiabada/admin-password", env, envAdminPassword, SeverityError,
			envAdminPassword+" is 'changeme', the password this project published in its samples",
			"choose another password of at least 15 characters")}
	}
	if n := utf8.RuneCountInString(password); n < adminPasswordMin {
		return []Finding{newFinding("goiabada/admin-password", env, envAdminPassword, SeverityError,
			fmt.Sprintf("%s is %d characters; the first administrator needs at least %d", envAdminPassword, n, adminPasswordMin),
			"use a longer password")}
	}
	if len(password) > adminPasswordMaxBytes {
		return []Finding{newFinding("goiabada/admin-password", env, envAdminPassword, SeverityError,
			fmt.Sprintf("%s is %d bytes; bcrypt accepts at most %d", envAdminPassword, len(password), adminPasswordMaxBytes),
			"shorten it, counting two to four bytes for each non-ASCII character")}
	}
	return nil
}

type sessionKeySpec struct {
	env   string
	name  string
	bytes int
}

func checkSessionKeys(env Env) []Finding {
	var findings []Finding
	current := []sessionKeySpec{
		{envAuthSessionAuth, "auth server session authentication key", 64},
		{envAuthSessionEnc, "auth server session encryption key", 32},
		{envConsoleSessionAuth, "admin console session authentication key", 64},
		{envConsoleSessionEnc, "admin console session encryption key", 32},
	}
	for _, spec := range current {
		if f := checkHexKey(env, "goiabada/session-keys", spec, true); f != nil {
			findings = append(findings, *f)
		}
	}
	for _, service := range []struct {
		name      string
		auth, enc string
	}{
		{"auth server", envAuthSessionAuthPrev, envAuthSessionEncPrev},
		{"admin console", envConsoleSessionAuthP, envConsoleSessionEncP},
	} {
		auth, aok := env.Lookup(service.auth)
		enc, eok := env.Lookup(service.enc)
		authSet, encSet := aok && auth != "", eok && enc != ""
		if authSet != encSet {
			findings = append(findings, newFinding("goiabada/session-keys", env, service.auth, SeverityError,
				service.name+" previous session keys are half set; set both or neither",
				"remove the previous pair once key rotation is complete, or set both previous keys"))
			continue
		}
		if !authSet {
			continue
		}
		for _, spec := range []sessionKeySpec{
			{service.auth, service.name + " previous session authentication key", 64},
			{service.enc, service.name + " previous session encryption key", 32},
		} {
			if f := checkHexKey(env, "goiabada/session-keys", spec, true); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	return findings
}

func checkHexKey(env Env, ruleID string, spec sessionKeySpec, required bool) *Finding {
	raw, ok := env.Lookup(spec.env)
	if !ok || raw == "" {
		if !required {
			return nil
		}
		f := newFinding(ruleID, env, spec.env, SeverityError,
			spec.env+" is missing; the server refuses to start without it",
			fmt.Sprintf("generate one with: openssl rand -hex %d", spec.bytes))
		return &f
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != spec.bytes {
		f := newFinding(ruleID, env, spec.env, SeverityError,
			fmt.Sprintf("%s must be %d bytes (%d hex chars)", spec.env, spec.bytes, spec.bytes*2),
			fmt.Sprintf("generate one with: openssl rand -hex %d", spec.bytes))
		return &f
	}
	return nil
}

func checkAESKey(env Env) []Finding {
	var findings []Finding
	spec := sessionKeySpec{envAESKey, "data encryption key", 32}
	if f := checkHexKey(env, "goiabada/aes-key", spec, true); f != nil {
		findings = append(findings, *f)
	}
	if raw, ok := env.Lookup(envAESKeyPrevious); ok && raw != "" {
		spec := sessionKeySpec{envAESKeyPrevious, "previous data encryption key", 32}
		if f := checkHexKey(env, "goiabada/aes-key", spec, false); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

func resolvePath(env Env, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(env.Dir, path)
}

func checkTLSPair(env Env) []Finding {
	cert, certOK := env.Lookup(envTLSCertFile)
	key, keyOK := env.Lookup(envTLSKeyFile)
	certSet, keySet := certOK && cert != "", keyOK && key != ""
	if !certSet && !keySet {
		return nil
	}
	if certSet != keySet {
		return []Finding{newFinding("goiabada/tls-pair", env, envTLSCertFile, SeverityError,
			"only one of the auth server TLS certificate and key is set; set both or neither",
			"set both GOIABADA_AUTHSERVER_CERTFILE and GOIABADA_AUTHSERVER_KEYFILE, or remove both")}
	}
	certPath := resolvePath(env, cert)
	keyPath := resolvePath(env, key)
	if _, err := os.Stat(certPath); err != nil {
		return []Finding{newFinding("goiabada/tls-pair", env, envTLSCertFile, SeverityError,
			"the configured TLS certificate file does not exist: "+certPath,
			"point GOIABADA_AUTHSERVER_CERTFILE at the certificate file")}
	}
	if _, err := os.Stat(keyPath); err != nil {
		return []Finding{newFinding("goiabada/tls-pair", env, envTLSKeyFile, SeverityError,
			"the configured TLS key file does not exist: "+keyPath,
			"point GOIABADA_AUTHSERVER_KEYFILE at the key file")}
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return []Finding{newFinding("goiabada/tls-pair", env, envTLSCertFile, SeverityError,
			"the TLS certificate and key do not form a loadable pair: "+err.Error(),
			"replace the certificate/key pair with a matching one")}
	}
	return nil
}

func checkBaseURLs(env Env) []Finding {
	var findings []Finding
	for _, spec := range []struct {
		key      string
		required bool
		issuer   bool
	}{
		{envAuthServerBaseURL, false, true},
		{envAdminConsoleBaseURL, false, false},
		{envInternalBaseURL, false, false},
	} {
		raw, ok := env.Lookup(spec.key)
		if !ok || raw == "" {
			continue
		}
		if reason, trailing := baseURLProblem(raw); reason != "" {
			findings = append(findings, newFinding("goiabada/base-url", env, spec.key, SeverityError,
				spec.key+": "+reason,
				"use an absolute http or https URL with a host and no query, fragment or credentials"))
			continue
		} else if trailing {
			findings = append(findings, newFinding("goiabada/base-url", env, spec.key, SeverityWarning,
				spec.key+" ends in a trailing slash",
				"remove the trailing slash; the issuer rule accepts it but the base URL rule does not"))
		}
		if spec.issuer {
			if units := utf16Length(raw); units > issuerMaxUnits {
				findings = append(findings, newFinding("goiabada/issuer-length", env, spec.key, SeverityWarning,
					fmt.Sprintf("%s is %d UTF-16 code units; the issuer allows at most %d", spec.key, units, issuerMaxUnits),
					"use a shorter auth server base URL before the first start seeds it as the issuer"))
			}
		}
	}
	return findings
}

// baseURLProblem returns a reason and whether the value only fails on a
// trailing slash. It mirrors the parts of the product's base-URL rule that can
// be checked without the setup wizard.
func baseURLProblem(raw string) (reason string, trailing bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "it is not a valid URL", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "its scheme must be http or https", false
	}
	if u.Host == "" {
		return "it has no host", false
	}
	if u.User != nil {
		return "it has user info before '@'", false
	}
	if u.RawQuery != "" {
		return "it has a query", false
	}
	if u.Fragment != "" {
		return "it has a fragment", false
	}
	if strings.HasSuffix(raw, "/") {
		return "", true
	}
	return "", false
}

func utf16Length(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

func checkAdminEmail(env Env) []Finding {
	raw, ok := env.Lookup(envAdminEmail)
	if !ok || raw == "" {
		return nil
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Name != "" || parsed.Address != raw {
		return []Finding{newFinding("goiabada/admin-email", env, envAdminEmail, SeverityError,
			envAdminEmail+" is not a single bare email address",
			"set it to one address such as admin@example.com")}
	}
	return nil
}

func checkDBTLS(env Env) []Finding {
	var findings []Finding
	cert, certOK := env.Lookup(envDBTLSClientCert)
	key, keyOK := env.Lookup(envDBTLSClientKey)
	certSet, keySet := certOK && cert != "", keyOK && key != ""
	if certSet != keySet {
		findings = append(findings, newFinding("goiabada/db-tls", env, envDBTLSClientCert, SeverityWarning,
			"only one of the database TLS client certificate and key is set",
			"set both GOIABADA_DB_TLS_CLIENT_CERT_FILE and GOIABADA_DB_TLS_CLIENT_KEY_FILE, or neither"))
	}
	for _, spec := range []struct{ key, label string }{
		{envDBTLSCAFile, "database TLS CA file"},
		{envDBTLSClientCert, "database TLS client certificate"},
		{envDBTLSClientKey, "database TLS client key"},
	} {
		raw, ok := env.Lookup(spec.key)
		if !ok || raw == "" {
			continue
		}
		if _, err := os.Stat(resolvePath(env, raw)); err != nil {
			findings = append(findings, newFinding("goiabada/db-tls", env, spec.key, SeverityWarning,
				spec.label+" does not exist: "+resolvePath(env, raw),
				"point "+spec.key+" at an existing file, or remove it"))
		}
	}
	return findings
}
