package preflight

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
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
	envDBTLSServerName     = "GOIABADA_DB_TLS_SERVER_NAME"
	envAuthTLSCert         = envTLSCertFile
	envConsoleTLSCert      = "GOIABADA_ADMINCONSOLE_CERTFILE"
	envConsoleTLSKey       = "GOIABADA_ADMINCONSOLE_KEYFILE"
	envConsoleInternalCA   = "GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE"
	envDBType              = "GOIABADA_DB_TYPE"
	envDBPort              = "GOIABADA_DB_PORT"
	envDBMaxOpenConns      = "GOIABADA_DB_MAX_OPEN_CONNS"
	envDBMaxIdleConns      = "GOIABADA_DB_MAX_IDLE_CONNS"
	envDBConnMaxLifetime   = "GOIABADA_DB_CONN_MAX_LIFETIME"
	envDBConnMaxIdleTime   = "GOIABADA_DB_CONN_MAX_IDLE_TIME"
	envDBTLSMode           = "GOIABADA_DB_TLS_MODE"
	envAuthTrustedProxies  = "GOIABADA_AUTHSERVER_TRUSTED_PROXIES"
	envConsoleTrustedProx  = "GOIABADA_ADMINCONSOLE_TRUSTED_PROXIES"
)

const (
	clientSecretMin       = 60
	clientSecretMax       = 255
	adminPasswordMin      = 15
	adminPasswordMaxBytes = 72
	issuerMaxUnits        = 60
)

var goiabadaRules = []Rule{
	{ID: "goiabada/admin-console-secret", Title: "Admin console client secret meets the client secret rule", Description: "The secret must be 60 to 255 characters, each an ASCII letter, digit, '-', '_' or '.', as the auth server's Admin API and recovery action require.", DefaultSeverity: SeverityError, Reference: "adminconsole/cmd/goiabada-adminconsole/client_secret_check.go; authserver client secret validation"},
	{ID: "goiabada/weak-client-secret", Title: "Admin console client secret is not a placeholder or low-variety value", Description: "A secret that passes the 60-character format rule can still be guessable when it repeats one character or contains a placeholder word. Use a randomly generated secret.", DefaultSeverity: SeverityWarning, Reference: "security hardening layered on admin-console-secret"},
	{ID: "goiabada/admin-password", Title: "First administrator password is usable", Description: "The first start refuses a password shorter than 15 characters, longer than bcrypt's 72 bytes, or the published 'changeme'.", DefaultSeverity: SeverityError, Reference: "authserver cmd/goiabada-authserver seed admin validation"},
	{ID: "goiabada/session-keys", Title: "Session keys are present and well formed", Description: "Each server's current pair is required: a 64-byte authentication key and a 32-byte encryption key, hex-encoded. A previous pair is both present or both absent.", DefaultSeverity: SeverityError, Reference: "authserver and adminconsole session key validation"},
	{ID: "goiabada/aes-key", Title: "Data encryption key is a 32-byte hex key", Description: "The auth server encrypts stored secrets with GOIABADA_AES_ENCRYPTION_KEY, a 32-byte hex value; the previous key, when set, must be one too.", DefaultSeverity: SeverityError, Reference: "authserver cmd/goiabada-authserver AES key validation"},
	{ID: "goiabada/tls-pair", Title: "TLS certificate and key are a pair that loads", Description: "GOIABADA_AUTHSERVER_CERTFILE and GOIABADA_AUTHSERVER_KEYFILE are both set or both empty, the files exist, and they form a loadable pair.", DefaultSeverity: SeverityError, Reference: "adminconsole and authserver internal/config TLS file loading"},
	{ID: "goiabada/base-url", Title: "Configured base URLs are valid", Description: "A base URL is an absolute http or https URL with a host, no user info, query, fragment or trailing slash.", DefaultSeverity: SeverityError, Reference: "core/baseurl; adminconsole and authserver config.go checkBaseURL"},
	{ID: "goiabada/issuer-length", Title: "Issuer (auth server base URL) fits the settings column", Description: "The first start seeds the auth server base URL as the issuer, which allows at most 60 UTF-16 code units.", DefaultSeverity: SeverityWarning, Reference: "authserver issuer settings storage limit"},
	{ID: "goiabada/admin-email", Title: "First administrator email is a single address", Description: "GOIABADA_ADMIN_EMAIL, when set, must be one bare email address; it is seeded with the first administrator.", DefaultSeverity: SeverityError, Reference: "authserver internal/config AdminEmail"},
	{ID: "goiabada/db-tls", Title: "Database TLS files are consistent", Description: "A client certificate without its key, a key without its certificate, or a missing CA file is a configuration error the database driver refuses.", DefaultSeverity: SeverityWarning, Reference: "authserver internal/config checkDatabaseTLS file checks"},
	{ID: "goiabada/database", Title: "Database type, pool, TLS mode and driver options are valid", Description: "DB_TYPE is sqlite, mysql, postgres or mssql; DB_PORT is a valid TCP port; pool bounds and durations are non-negative and idle <= open; DB_TLS_MODE is one of the five known modes; PostgreSQL refuses libpq PGSSL* variables.", DefaultSeverity: SeverityError, Reference: "authserver internal/config DatabaseConfig, checkDatabaseFlags, checkDatabaseTLS"},
	{ID: "goiabada/booleans", Title: "Boolean environment variables parse as booleans", Description: "Boolean settings are parsed with strconv.ParseBool by both binaries; a malformed boolean makes configuration loading fail.", DefaultSeverity: SeverityError, Reference: "adminconsole and authserver internal/config getEnvAsBool"},
	{ID: "goiabada/trusted-proxies", Title: "Trusted proxy entries are IPs or CIDRs", Description: "Both binaries parse the trusted proxy list at startup regardless of TRUST_PROXY_HEADERS; every non-empty entry must be an IP address or CIDR range.", DefaultSeverity: SeverityError, Reference: "core/httpmw/middleware_realip.go ParseTrustedProxies"},
	{ID: "goiabada/internal-ca", Title: "Admin console internal CA file is readable and holds certificates", Description: "GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE, when set, is read at startup and must be readable and contain at least one PEM certificate.", DefaultSeverity: SeverityError, Reference: "adminconsole internal/config config.go readInternalRoots"},
}

// GoiabadaRules returns the adapter's rule catalog.
func GoiabadaRules() []Rule { return append([]Rule(nil), goiabadaRules...) }

func newFinding(id string, env Env, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(goiabadaRules, id, env, key, severity, message, suggestion)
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
	findings = append(findings, checkGoiabadaDatabase(env)...)
	findings = append(findings, checkGoiabadaBooleans(env)...)
	findings = append(findings, checkGoiabadaTrustedProxies(env)...)
	findings = append(findings, checkGoiabadaInternalCA(env)...)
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
	var findings []Finding
	for _, service := range []struct {
		name, certKey, keyKey string
	}{
		{"auth server", envAuthTLSCert, envTLSKeyFile},
		{"admin console", envConsoleTLSCert, envConsoleTLSKey},
	} {
		cert, certOK := env.Lookup(service.certKey)
		key, keyOK := env.Lookup(service.keyKey)
		certSet, keySet := certOK && cert != "", keyOK && key != ""
		if !certSet && !keySet {
			continue
		}
		if certSet != keySet {
			findings = append(findings, newFinding("goiabada/tls-pair", env, service.certKey, SeverityError,
				fmt.Sprintf("only one of the %s TLS certificate and key is set; set both or neither", service.name),
				fmt.Sprintf("set both %s and %s, or remove both", service.certKey, service.keyKey)))
			continue
		}
		certPath := resolvePath(env, cert)
		keyPath := resolvePath(env, key)
		if _, err := os.Stat(certPath); err != nil {
			findings = append(findings, newFinding("goiabada/tls-pair", env, service.certKey, SeverityError,
				"the configured TLS certificate file does not exist: "+certPath,
				"point "+service.certKey+" at the certificate file"))
			continue
		}
		if _, err := os.Stat(keyPath); err != nil {
			findings = append(findings, newFinding("goiabada/tls-pair", env, service.keyKey, SeverityError,
				"the configured TLS key file does not exist: "+keyPath,
				"point "+service.keyKey+" at the key file"))
			continue
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			findings = append(findings, newFinding("goiabada/tls-pair", env, service.certKey, SeverityError,
				"the TLS certificate and key do not form a loadable pair: "+err.Error(),
				"replace the certificate/key pair with a matching one"))
		}
	}
	return findings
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

var goiabadaBoolKeys = []string{
	"GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS",
	"GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS",
	"GOIABADA_ADMINCONSOLE_METRICS_ENABLED",
	"GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED",
	"GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS",
	"GOIABADA_AUTHSERVER_LOG_HTTP_REQUESTS",
	"GOIABADA_AUTHSERVER_LOG_SQL",
	"GOIABADA_AUTHSERVER_DEBUG_API_REQUESTS",
	"GOIABADA_AUTHSERVER_RATELIMITER_ENABLED",
	"GOIABADA_AUTHSERVER_BRAND_SAFE_MODE",
	"GOIABADA_AUTHSERVER_METRICS_ENABLED",
	"GOIABADA_DB_CREATE",
}

func checkGoiabadaBooleans(env Env) []Finding {
	var findings []Finding
	for _, key := range goiabadaBoolKeys {
		raw, ok := env.Lookup(key)
		if !ok {
			continue
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, err := strconv.ParseBool(raw); err != nil {
			findings = append(findings, newFinding("goiabada/booleans", env, key, SeverityError,
				fmt.Sprintf("%s value %q is not a boolean (true or false)", key, raw),
				"use true or false"))
		}
	}
	return findings
}

func checkGoiabadaTrustedProxies(env Env) []Finding {
	var findings []Finding
	for _, key := range []string{envAuthTrustedProxies, envConsoleTrustedProx} {
		raw, ok := env.Lookup(key)
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		for _, entry := range strings.Split(raw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if net.ParseIP(entry) != nil {
				continue
			}
			if _, _, err := net.ParseCIDR(entry); err == nil {
				continue
			}
			findings = append(findings, newFinding("goiabada/trusted-proxies", env, key, SeverityError,
				fmt.Sprintf("%s contains %q, which is neither an IP address nor a CIDR range", key, entry),
				"use comma-separated IP addresses or CIDR ranges"))
		}
	}
	return findings
}

func checkGoiabadaInternalCA(env Env) []Finding {
	raw, ok := env.Lookup(envConsoleInternalCA)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	path := resolvePath(env, strings.TrimSpace(raw))
	data, err := os.ReadFile(path)
	if err != nil {
		return []Finding{newFinding("goiabada/internal-ca", env, envConsoleInternalCA, SeverityError,
			fmt.Sprintf("%s %q cannot be read", envConsoleInternalCA, raw),
			"point it at a readable PEM certificate bundle")}
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return []Finding{newFinding("goiabada/internal-ca", env, envConsoleInternalCA, SeverityError,
			"the system certificate pool cannot be loaded while reading "+envConsoleInternalCA,
			"fix the system trust store or unset "+envConsoleInternalCA)}
	}
	if !roots.AppendCertsFromPEM(data) {
		return []Finding{newFinding("goiabada/internal-ca", env, envConsoleInternalCA, SeverityError,
			fmt.Sprintf("%s %q holds no PEM certificate", envConsoleInternalCA, raw),
			"point it at a PEM file containing at least one certificate")}
	}
	return nil
}

var goiabadaTLSModes = map[string]bool{
	"": true, "disable": true, "prefer": true, "require": true,
	"verify-ca": true, "verify-full": true,
}

func checkGoiabadaDatabase(env Env) []Finding {
	var findings []Finding
	dbType := strings.TrimSpace(env.Value(envDBType))
	if dbType == "" {
		dbType = "sqlite"
	} else {
		switch dbType {
		case "sqlite", "mysql", "postgres", "mssql":
		default:
			findings = append(findings, newFinding("goiabada/database", env, envDBType, SeverityError,
				fmt.Sprintf("%s value %q is not supported", envDBType, dbType),
				"use sqlite, mysql, postgres or mssql"))
		}
	}
	if raw, ok := env.Lookup(envDBPort); ok && strings.TrimSpace(raw) != "" {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			findings = append(findings, newFinding("goiabada/database", env, envDBPort, SeverityError,
				fmt.Sprintf("%s value %q is not a valid TCP port", envDBPort, raw),
				"use an integer between 1 and 65535"))
		}
	}
	maxOpen := 20
	if raw, ok := env.Lookup(envDBMaxOpenConns); ok && strings.TrimSpace(raw) != "" {
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || value < 1 {
			findings = append(findings, newFinding("goiabada/database", env, envDBMaxOpenConns, SeverityError,
				fmt.Sprintf("%s value %q must be an integer of at least 1", envDBMaxOpenConns, raw),
				"set at least 1"))
		} else {
			maxOpen = value
		}
	}
	if raw, ok := env.Lookup(envDBMaxIdleConns); ok && strings.TrimSpace(raw) != "" {
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || value < 0 {
			findings = append(findings, newFinding("goiabada/database", env, envDBMaxIdleConns, SeverityError,
				fmt.Sprintf("%s value %q must be an integer of at least 0", envDBMaxIdleConns, raw),
				"set at least 0"))
		} else if value > maxOpen {
			findings = append(findings, newFinding("goiabada/database", env, envDBMaxIdleConns, SeverityError,
				fmt.Sprintf("%s value %d is greater than %s (%d)", envDBMaxIdleConns, value, envDBMaxOpenConns, maxOpen),
				"lower max idle connections to at most max open connections"))
		}
	}
	for _, key := range []string{envDBConnMaxLifetime, envDBConnMaxIdleTime} {
		if raw, ok := env.Lookup(key); ok && strings.TrimSpace(raw) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(raw))
			if err != nil || d < 0 {
				findings = append(findings, newFinding("goiabada/database", env, key, SeverityError,
					fmt.Sprintf("%s value %q is not a valid non-negative duration", key, raw),
					"use a Go duration such as 30m, or 0 for no limit"))
			}
		}
	}
	tlsMode := strings.TrimSpace(env.Value(envDBTLSMode))
	if !goiabadaTLSModes[tlsMode] {
		findings = append(findings, newFinding("goiabada/database", env, envDBTLSMode, SeverityError,
			fmt.Sprintf("%s value %q is not a known TLS mode", envDBTLSMode, tlsMode),
			"use disable, prefer, require, verify-ca or verify-full"))
	}
	effectiveMode := tlsMode
	if effectiveMode == "" {
		effectiveMode = "prefer"
	}
	if serverName, ok := env.Lookup(envDBTLSServerName); ok && strings.TrimSpace(serverName) != "" && effectiveMode != "verify-full" {
		findings = append(findings, newFinding("goiabada/database", env, envDBTLSServerName, SeverityError,
			fmt.Sprintf("%s is set but the effective TLS mode %q does not verify the certificate host name", envDBTLSServerName, effectiveMode),
			"use GOIABADA_DB_TLS_MODE=verify-full, or remove the server name override"))
	}
	if dbType == "postgres" {
		for _, key := range []string{"PGSSLMODE", "PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY", "PGSSLPASSWORD", "PGSSLSNI", "PGSSLNEGOTIATION"} {
			if value, ok := env.Lookup(key); ok && strings.TrimSpace(value) != "" {
				findings = append(findings, newFinding("goiabada/database", env, key, SeverityError,
					key+" is set but the PostgreSQL connection only reads Goiabada's GOIABADA_DB_TLS_* settings",
					"unset "+key+" and use GOIABADA_DB_TLS_MODE and GOIABADA_DB_TLS_CA_FILE"))
			}
		}
	}
	if ca, ok := env.Lookup(envDBTLSCAFile); ok && strings.TrimSpace(ca) != "" && dbType != "sqlite" && goiabadaTLSModes[tlsMode] {
		if effectiveMode != "verify-ca" && effectiveMode != "verify-full" {
			findings = append(findings, newFinding("goiabada/database", env, envDBTLSCAFile, SeverityError,
				fmt.Sprintf("%s is set while the effective TLS mode %q checks no certificate", envDBTLSCAFile, effectiveMode),
				"use GOIABADA_DB_TLS_MODE=verify-ca or verify-full, or remove the CA file"))
		} else {
			path := resolvePath(env, strings.TrimSpace(ca))
			data, err := os.ReadFile(path)
			if err != nil {
				findings = append(findings, newFinding("goiabada/database", env, envDBTLSCAFile, SeverityError,
					fmt.Sprintf("%s %q cannot be read", envDBTLSCAFile, ca),
					"point it at a readable PEM CA file"))
			} else if roots := x509.NewCertPool(); !roots.AppendCertsFromPEM(data) {
				findings = append(findings, newFinding("goiabada/database", env, envDBTLSCAFile, SeverityError,
					fmt.Sprintf("%s %q holds no PEM certificate", envDBTLSCAFile, ca),
					"point it at a PEM file containing at least one CA certificate"))
			}
		}
	}
	if dbType == "mssql" {
		for _, key := range []string{envDBTLSClientCert, envDBTLSClientKey} {
			if value, ok := env.Lookup(key); ok && strings.TrimSpace(value) != "" {
				findings = append(findings, newFinding("goiabada/database", env, key, SeverityError,
					key+" is set but the mssql driver takes no client certificate",
					"remove the client certificate settings for mssql"))
			}
		}
	}
	return findings
}
