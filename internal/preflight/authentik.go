package preflight

import (
	"fmt"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
)

// authentik configuration keys this adapter reads.
const (
	akSecretKey         = "AUTHENTIK_SECRET_KEY"
	akPGHost            = "AUTHENTIK_POSTGRESQL__HOST"
	akPGPort            = "AUTHENTIK_POSTGRESQL__PORT"
	akPGUser            = "AUTHENTIK_POSTGRESQL__USER"
	akPGPassword        = "AUTHENTIK_POSTGRESQL__PASSWORD"
	akPGName            = "AUTHENTIK_POSTGRESQL__NAME"
	akPGSSLMode         = "AUTHENTIK_POSTGRESQL__SSLMODE"
	akPGRootCert        = "AUTHENTIK_POSTGRESQL__SSLROOTCERT"
	akPGSSLCert         = "AUTHENTIK_POSTGRESQL__SSLCERT"
	akPGSSLKey          = "AUTHENTIK_POSTGRESQL__SSLKEY"
	akWebPath           = "AUTHENTIK_WEB__PATH"
	akWebBaseURL        = "AUTHENTIK_WEB__BASE_URL"
	akBootstrapPassword = "AUTHENTIK_BOOTSTRAP_PASSWORD"
	akBootstrapHash     = "AUTHENTIK_BOOTSTRAP_PASSWORD_HASH"
	akBootstrapToken    = "AUTHENTIK_BOOTSTRAP_TOKEN"
	akBootstrapEmail    = "AUTHENTIK_BOOTSTRAP_EMAIL"
	akLogLevel          = "AUTHENTIK_LOG_LEVEL"
	akCookieDomain      = "AUTHENTIK_COOKIE_DOMAIN"
	akEmailHost         = "AUTHENTIK_EMAIL__HOST"
	akEmailPort         = "AUTHENTIK_EMAIL__PORT"
	akEmailTLS          = "AUTHENTIK_EMAIL__USE_TLS"
	akEmailSSL          = "AUTHENTIK_EMAIL__USE_SSL"
	akEmailFrom         = "AUTHENTIK_EMAIL__FROM"
	akPostgresPassword  = "POSTGRES_PASSWORD"
)

var authentikRules = []Rule{
	{
		ID:              "authentik/secret-key",
		Title:           "Secret key is set",
		Description:     "AUTHENTIK_SECRET_KEY signs sessions and cookies; when it is missing or empty Django refuses to start with an empty SECRET_KEY.",
		DefaultSeverity: SeverityError,
		Reference:       "authentik/root/settings.py SECRET_KEY = CONFIG.get(\"secret_key\"); authentik/lib/default.yml (no default secret_key)",
	},
	{
		ID:              "authentik/secret-key-strength",
		Title:           "Secret key has enough length and variety",
		Description:     "Django's security check warns when SECRET_KEY is shorter than 50 characters or has fewer than five unique characters; authentik's installer generates a 60-byte base64 key with openssl rand -base64 60.",
		DefaultSeverity: SeverityWarning,
		Reference:       "django.core.checks.security.base.check_secret_key; website/docs/install-config/install/docker-compose.mdx",
	},
	{
		ID:              "authentik/postgresql",
		Title:           "PostgreSQL connection settings are valid",
		Description:     "AUTHENTIK_POSTGRESQL__PASSWORD (or the POSTGRES_PASSWORD fallback) must be set, the port must be a valid TCP port and the SSL mode must be one of disable, allow, prefer, require, verify-ca or verify-full.",
		DefaultSeverity: SeverityError,
		Reference:       "authentik/lib/default.yml postgresql; authentik/lib/config.py django_db_config; website/docs/install-config/configuration/configuration.mdx",
	},
	{
		ID:              "authentik/postgresql-tls",
		Title:           "PostgreSQL TLS options are consistent",
		Description:     "verify-ca and verify-full require AUTHENTIK_POSTGRESQL__SSLROOTCERT; AUTHENTIK_POSTGRESQL__SSLCERT and SSLKEY must be set together; TLS files are ignored when sslmode is disable.",
		DefaultSeverity: SeverityError,
		Reference:       "website/docs/install-config/configuration/configuration.mdx PostgreSQL TLS/SSL settings",
	},
	{
		ID:              "authentik/web-path",
		Title:           "Web path has leading and trailing slashes",
		Description:     "AUTHENTIK_WEB__PATH must contain both a leading and a trailing slash (default is /); it is used for session, CSRF and language cookie paths as well as generated URLs.",
		DefaultSeverity: SeverityError,
		Reference:       "website/docs/install-config/configuration/configuration.mdx AUTHENTIK_WEB__PATH; authentik/root/settings.py CSRF_COOKIE_PATH",
	},
	{
		ID:              "authentik/web-base-url",
		Title:           "Web base URL is a valid scheme and host",
		Description:     "AUTHENTIK_WEB__BASE_URL must be an http(s) URL with only a host (and optional trailing slash), no path, query, fragment or user info; automated installs fail when it is not set; plain http is warned about.",
		DefaultSeverity: SeverityError,
		Reference:       "website/docs/install-config/automated-install.mdx; website/docs/install-config/configuration/configuration.mdx AUTHENTIK_WEB__BASE_URL",
	},
	{
		ID:              "authentik/bootstrap",
		Title:           "Bootstrap credentials are mutually exclusive and well formed",
		Description:     "Setting both AUTHENTIK_BOOTSTRAP_PASSWORD and AUTHENTIK_BOOTSTRAP_PASSWORD_HASH is a configuration error; a password hash must use a supported Django hasher prefix and be a complete encoded hash.",
		DefaultSeverity: SeverityError,
		Reference:       "website/docs/install-config/automated-install.mdx; authentik/root/settings.py PASSWORD_HASHERS_IMPORT_ALLOWED",
	},
	{
		ID:              "authentik/bootstrap-hardening",
		Title:           "Bootstrap secrets and email are safe",
		Description:     "A plaintext AUTHENTIK_BOOTSTRAP_PASSWORD is warned about in favor of a password hash; a short or placeholder AUTHENTIK_BOOTSTRAP_TOKEN is warned about; AUTHENTIK_BOOTSTRAP_EMAIL should be a valid address.",
		DefaultSeverity: SeverityWarning,
		Reference:       "website/docs/install-config/automated-install.mdx; website/docs/install-config/configuration/configuration.mdx AUTHENTIK_BOOTSTRAP_EMAIL",
	},
	{
		ID:              "authentik/logging",
		Title:           "Log level is supported and safe",
		Description:     "AUTHENTIK_LOG_LEVEL should be debug, info, warning or error; trace logs can include sensitive details such as session cookies and is warned about.",
		DefaultSeverity: SeverityWarning,
		Reference:       "website/docs/install-config/configuration/configuration.mdx AUTHENTIK_LOG_LEVEL",
	},
	{
		ID:              "authentik/email",
		Title:           "Global email settings are usable",
		Description:     "AUTHENTIK_EMAIL__USE_TLS and USE_SSL are mutually exclusive; the port must be a valid TCP port; AUTHENTIK_EMAIL__FROM should be a valid email address or Name <address>.",
		DefaultSeverity: SeverityError,
		Reference:       "website/docs/install-config/configuration/configuration.mdx AUTHENTIK_EMAIL; authentik/root/settings.py EMAIL_*",
	},
	{
		ID:              "authentik/cookie-domain",
		Title:           "Cookie domain is a bare domain",
		Description:     "AUTHENTIK_COOKIE_DOMAIN is passed to Django as SESSION_COOKIE_DOMAIN and must not include a scheme, path or port.",
		DefaultSeverity: SeverityWarning,
		Reference:       "website/docs/install-config/configuration/configuration.mdx AUTHENTIK_COOKIE_DOMAIN; authentik/root/settings.py SESSION_COOKIE_DOMAIN",
	},
	{
		ID:              "authentik/booleans",
		Title:           "Boolean settings are true or false",
		Description:     "authentik's ConfigLoader.get_bool treats only the string 'true' (case-insensitive) as true and every other value as false, so typos such as yes or on silently disable a setting.",
		DefaultSeverity: SeverityWarning,
		Reference:       "authentik/lib/config.py ConfigLoader.get_bool; authentik/lib/default.yml",
	},
}

// AuthentikRules returns the adapter's rule catalog.
func AuthentikRules() []Rule { return append([]Rule(nil), authentikRules...) }

func newAuthentikFinding(env Env, id, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(authentikRules, id, env, key, severity, message, suggestion)
}

// akIsDynamic reports whether raw uses authentik's env:// or file:// URI
// syntax. Such values cannot always be resolved while checking a config file
// offline, so format checks treat them as opaque instead of false positives.
func akIsDynamic(raw string) bool {
	return strings.HasPrefix(raw, "env://") || strings.HasPrefix(raw, "file://")
}

// CheckAuthentik runs every authentik rule over env.
func CheckAuthentik(env Env) []Finding {
	var findings []Finding
	findings = append(findings, checkAKSecretKey(env)...)
	findings = append(findings, checkAKPostgreSQL(env)...)
	findings = append(findings, checkAKPostgreSQLTLS(env)...)
	findings = append(findings, checkAKWebPath(env)...)
	findings = append(findings, checkAKWebBaseURL(env)...)
	findings = append(findings, checkAKBootstrap(env)...)
	findings = append(findings, checkAKBootstrapHardening(env)...)
	findings = append(findings, checkAKLogging(env)...)
	findings = append(findings, checkAKEmail(env)...)
	findings = append(findings, checkAKCookieDomain(env)...)
	findings = append(findings, checkAKBooleans(env)...)
	return findings
}

func checkAKSecretKey(env Env) []Finding {
	raw, _ := env.Lookup(akSecretKey)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []Finding{newAuthentikFinding(env, "authentik/secret-key", akSecretKey, SeverityError,
			"AUTHENTIK_SECRET_KEY is missing or empty; Django refuses to start without a secret key",
			"generate one with: openssl rand -base64 60")}
	}
	if akIsDynamic(raw) {
		return nil
	}
	distinct := map[rune]struct{}{}
	for _, r := range raw {
		distinct[r] = struct{}{}
	}
	weak := len(raw) < 50 || len(distinct) < 5
	lower := strings.ToLower(raw)
	for _, word := range []string{"changeme", "change-me", "password", "secret", "placeholder", "example", "django-insecure"} {
		if strings.Contains(lower, word) {
			weak = true
			break
		}
	}
	if weak {
		return []Finding{newAuthentikFinding(env, "authentik/secret-key-strength", akSecretKey, SeverityWarning,
			fmt.Sprintf("AUTHENTIK_SECRET_KEY is weak (%d characters, %d unique); use a long random value", len(raw), len(distinct)),
			"generate one with: openssl rand -base64 60")}
	}
	return nil
}

var akValidSSLModes = map[string]bool{
	"disable": true, "allow": true, "prefer": true, "require": true, "verify-ca": true, "verify-full": true,
}

func checkAKPostgreSQL(env Env) []Finding {
	var findings []Finding
	// Port
	if raw, ok := env.Lookup(akPGPort); ok && strings.TrimSpace(raw) != "" && !akIsDynamic(raw) {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			findings = append(findings, newAuthentikFinding(env, "authentik/postgresql", akPGPort, SeverityError,
				fmt.Sprintf("AUTHENTIK_POSTGRESQL__PORT %q is not a TCP port between 1 and 65535", raw),
				"set AUTHENTIK_POSTGRESQL__PORT to the PostgreSQL port, usually 5432"))
		}
	}
	// SSL mode
	if raw, ok := env.Lookup(akPGSSLMode); ok && strings.TrimSpace(raw) != "" && !akIsDynamic(raw) {
		mode := strings.ToLower(strings.TrimSpace(raw))
		if !akValidSSLModes[mode] {
			findings = append(findings, newAuthentikFinding(env, "authentik/postgresql", akPGSSLMode, SeverityError,
				fmt.Sprintf("AUTHENTIK_POSTGRESQL__SSLMODE %q is not supported", raw),
				"use disable, allow, prefer, require, verify-ca or verify-full"))
		}
	}
	// Host, user and database: only reject explicitly empty values.
	for _, key := range []string{akPGHost, akPGUser, akPGName} {
		if raw, ok := env.Lookup(key); ok && strings.TrimSpace(raw) == "" {
			findings = append(findings, newAuthentikFinding(env, "authentik/postgresql", key, SeverityError,
				key+" is set but empty", "set a value or remove it to use the default"))
		}
	}
	// Password, with the documented POSTGRES_PASSWORD fallback.
	pass, _ := env.Lookup(akPGPassword)
	pass = strings.TrimSpace(pass)
	fallback, _ := env.Lookup(akPostgresPassword)
	fallback = strings.TrimSpace(fallback)
	if pass == "" && fallback == "" {
		findings = append(findings, newAuthentikFinding(env, "authentik/postgresql", akPGPassword, SeverityError,
			"no PostgreSQL password is set (AUTHENTIK_POSTGRESQL__PASSWORD or POSTGRES_PASSWORD fallback)",
			"set AUTHENTIK_POSTGRESQL__PASSWORD; PostgreSQL normally rejects an empty password"))
	}
	return findings
}

func checkAKPostgreSQLTLS(env Env) []Finding {
	var findings []Finding
	mode := strings.ToLower(strings.TrimSpace(env.Value(akPGSSLMode)))
	root, hasRoot := env.Lookup(akPGRootCert)
	root = strings.TrimSpace(root)
	cert, hasCert := env.Lookup(akPGSSLCert)
	cert = strings.TrimSpace(cert)
	key, hasKey := env.Lookup(akPGSSLKey)
	key = strings.TrimSpace(key)

	if mode == "verify-ca" || mode == "verify-full" {
		if !hasRoot || root == "" {
			findings = append(findings, newAuthentikFinding(env, "authentik/postgresql-tls", akPGRootCert, SeverityError,
				fmt.Sprintf("AUTHENTIK_POSTGRESQL__SSLMODE=%s requires AUTHENTIK_POSTGRESQL__SSLROOTCERT", mode),
				"set AUTHENTIK_POSTGRESQL__SSLROOTCERT to the CA certificate that signed the PostgreSQL server certificate"))
		}
	}
	certSet := hasCert && cert != ""
	keySet := hasKey && key != ""
	if certSet != keySet {
		findings = append(findings, newAuthentikFinding(env, "authentik/postgresql-tls", akPGSSLCert, SeverityError,
			"AUTHENTIK_POSTGRESQL__SSLCERT and AUTHENTIK_POSTGRESQL__SSLKEY must be set together",
			"set both the client certificate and its private key, or remove both"))
	}
	if mode == "disable" && (root != "" || certSet || keySet) {
		findings = append(findings, newAuthentikFinding(env, "authentik/postgresql-tls", akPGSSLMode, SeverityWarning,
			"AUTHENTIK_POSTGRESQL__SSLMODE=disable ignores the configured TLS certificate files",
			"use sslmode=verify-full with SSLROOTCERT, or remove the unused TLS file settings"))
	}
	return findings
}

func checkAKWebPath(env Env) []Finding {
	raw, ok := env.Lookup(akWebPath)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" || akIsDynamic(raw) {
		return nil
	}
	if !strings.HasPrefix(raw, "/") || !strings.HasSuffix(raw, "/") {
		return []Finding{newAuthentikFinding(env, "authentik/web-path", akWebPath, SeverityError,
			fmt.Sprintf("AUTHENTIK_WEB__PATH %q must contain both a leading and a trailing slash", raw),
			`use "/" or a subpath such as "/authentik/"`)}
	}
	return nil
}

func akBootstrapConfigured(env Env) bool {
	for _, key := range []string{akBootstrapPassword, akBootstrapHash, akBootstrapToken, akBootstrapEmail} {
		if raw, ok := env.Lookup(key); ok && strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}

func checkAKWebBaseURL(env Env) []Finding {
	raw, ok := env.Lookup(akWebBaseURL)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		if akBootstrapConfigured(env) {
			return []Finding{newAuthentikFinding(env, "authentik/web-base-url", akWebBaseURL, SeverityError,
				"AUTHENTIK_WEB__BASE_URL is not set; automated installs fail without a base URL",
				"set AUTHENTIK_WEB__BASE_URL to https://authentik.example.com (scheme and host only)")}
		}
		return nil
	}
	if akIsDynamic(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return []Finding{newAuthentikFinding(env, "authentik/web-base-url", akWebBaseURL, SeverityError,
			fmt.Sprintf("AUTHENTIK_WEB__BASE_URL %q must be an http(s) URL with only a scheme and host", raw),
			"use the scheme and host only, without a path, e.g. https://authentik.example.com")}
	}
	if u.Scheme == "http" {
		return []Finding{newAuthentikFinding(env, "authentik/web-base-url", akWebBaseURL, SeverityWarning,
			"AUTHENTIK_WEB__BASE_URL uses plain http", "serve authentik over https and set the base URL to https://...")}
	}
	return nil
}

var akAllowedHashPrefixes = map[string]bool{
	"pbkdf2_sha256": true, "argon2": true, "bcrypt_sha256": true, "scrypt": true,
}

func checkAKBootstrap(env Env) []Finding {
	var findings []Finding
	pass, _ := env.Lookup(akBootstrapPassword)
	pass = strings.TrimSpace(pass)
	hash, _ := env.Lookup(akBootstrapHash)
	hash = strings.TrimSpace(hash)
	if pass != "" && hash != "" {
		findings = append(findings, newAuthentikFinding(env, "authentik/bootstrap", akBootstrapHash, SeverityError,
			"AUTHENTIK_BOOTSTRAP_PASSWORD and AUTHENTIK_BOOTSTRAP_PASSWORD_HASH are both set; bootstrap fails with a configuration error",
			"keep AUTHENTIK_BOOTSTRAP_PASSWORD_HASH and remove AUTHENTIK_BOOTSTRAP_PASSWORD"))
	}
	if hash != "" && !akIsDynamic(hash) {
		parts := strings.Split(hash, "$")
		prefix := parts[0]
		valid := akAllowedHashPrefixes[prefix] && len(parts) >= 4 && len(hash) >= 20
		if valid {
			for _, p := range parts {
				if p == "" {
					valid = false
					break
				}
			}
		}
		if !valid {
			findings = append(findings, newAuthentikFinding(env, "authentik/bootstrap", akBootstrapHash, SeverityError,
				"AUTHENTIK_BOOTSTRAP_PASSWORD_HASH is not a complete supported Django password hash",
				"generate a complete hash with the authentik hash_password command (pbkdf2_sha256, argon2, bcrypt_sha256 or scrypt) and quote '$' in compose/.env files"))
		}
	}
	return findings
}

func checkAKBootstrapHardening(env Env) []Finding {
	var findings []Finding
	if pass, ok := env.Lookup(akBootstrapPassword); ok && strings.TrimSpace(pass) != "" && !akIsDynamic(strings.TrimSpace(pass)) {
		findings = append(findings, newAuthentikFinding(env, "authentik/bootstrap-hardening", akBootstrapPassword, SeverityWarning,
			"AUTHENTIK_BOOTSTRAP_PASSWORD stores the initial admin password in plaintext",
			"use AUTHENTIK_BOOTSTRAP_PASSWORD_HASH generated by the authentik hash_password command instead"))
	}
	if token, ok := env.Lookup(akBootstrapToken); ok {
		token = strings.TrimSpace(token)
		if token != "" && !akIsDynamic(token) {
			lower := strings.ToLower(token)
			weak := len(token) < 20
			for _, word := range []string{"changeme", "change-me", "password", "secret", "token", "example"} {
				if strings.Contains(lower, word) {
					weak = true
					break
				}
			}
			if weak {
				findings = append(findings, newAuthentikFinding(env, "authentik/bootstrap-hardening", akBootstrapToken, SeverityWarning,
					"AUTHENTIK_BOOTSTRAP_TOKEN is short or looks like a placeholder; it is an API token for akadmin",
					"generate a long random token with: openssl rand -hex 32"))
			}
		}
	}
	if email, ok := env.Lookup(akBootstrapEmail); ok {
		email = strings.TrimSpace(email)
		if email != "" && !akIsDynamic(email) {
			if _, err := mail.ParseAddress(email); err != nil {
				findings = append(findings, newAuthentikFinding(env, "authentik/bootstrap-hardening", akBootstrapEmail, SeverityWarning,
					fmt.Sprintf("AUTHENTIK_BOOTSTRAP_EMAIL %q is not a valid email address", email),
					"set AUTHENTIK_BOOTSTRAP_EMAIL to the administrator's email address"))
			}
		}
	}
	return findings
}

func checkAKLogging(env Env) []Finding {
	raw, ok := env.Lookup(akLogLevel)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" || akIsDynamic(raw) {
		return nil
	}
	switch strings.ToLower(raw) {
	case "debug", "info", "warning", "error":
		return nil
	case "trace":
		return []Finding{newAuthentikFinding(env, "authentik/logging", akLogLevel, SeverityWarning,
			"AUTHENTIK_LOG_LEVEL=trace can include sensitive details such as session cookies in logs",
			"use info or debug; only enable trace temporarily while troubleshooting")}
	default:
		return []Finding{newAuthentikFinding(env, "authentik/logging", akLogLevel, SeverityWarning,
			fmt.Sprintf("AUTHENTIK_LOG_LEVEL %q is not a documented log level", raw),
			"use debug, info, warning or error (trace is supported but logs sensitive details)")}
	}
}

func checkAKEmail(env Env) []Finding {
	var findings []Finding
	tls, tlsOK := env.Lookup(akEmailTLS)
	ssl, sslOK := env.Lookup(akEmailSSL)
	tlsTrue := tlsOK && strings.EqualFold(strings.TrimSpace(tls), "true")
	sslTrue := sslOK && strings.EqualFold(strings.TrimSpace(ssl), "true")
	if tlsTrue && sslTrue {
		findings = append(findings, newAuthentikFinding(env, "authentik/email", akEmailTLS, SeverityError,
			"AUTHENTIK_EMAIL__USE_TLS and AUTHENTIK_EMAIL__USE_SSL are mutually exclusive",
			"use USE_TLS=true with port 587 (STARTTLS) or USE_SSL=true with port 465 (implicit TLS), not both"))
	}
	if raw, ok := env.Lookup(akEmailPort); ok && strings.TrimSpace(raw) != "" && !akIsDynamic(raw) {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			findings = append(findings, newAuthentikFinding(env, "authentik/email", akEmailPort, SeverityError,
				fmt.Sprintf("AUTHENTIK_EMAIL__PORT %q is not a TCP port between 1 and 65535", raw),
				"use 25, 587 for STARTTLS or 465 for implicit TLS"))
		}
	}
	if from, ok := env.Lookup(akEmailFrom); ok {
		from = strings.TrimSpace(from)
		if from != "" && !akIsDynamic(from) {
			if _, err := mail.ParseAddress(from); err != nil {
				findings = append(findings, newAuthentikFinding(env, "authentik/email", akEmailFrom, SeverityError,
					fmt.Sprintf("AUTHENTIK_EMAIL__FROM %q is not a valid email address", from),
					"set AUTHENTIK_EMAIL__FROM to an address such as authentik@example.com or Name <authentik@example.com>"))
			}
		}
	}
	_ = akEmailHost
	return findings
}

func checkAKCookieDomain(env Env) []Finding {
	raw, ok := env.Lookup(akCookieDomain)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" || akIsDynamic(raw) {
		return nil
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/: \t") {
		return []Finding{newAuthentikFinding(env, "authentik/cookie-domain", akCookieDomain, SeverityWarning,
			fmt.Sprintf("AUTHENTIK_COOKIE_DOMAIN %q must be a bare domain", raw),
			"use a domain such as example.com or .example.com, without scheme, path or port")}
	}
	return nil
}

var akBooleanKeys = []string{
	"AUTHENTIK_DEBUG",
	"AUTHENTIK_DEBUGGER",
	"AUTHENTIK_DISABLE_UPDATE_CHECK",
	"AUTHENTIK_DISABLE_STARTUP_ANALYTICS",
	"AUTHENTIK_ERROR_REPORTING__ENABLED",
	"AUTHENTIK_ERROR_REPORTING__SEND_PII",
	"AUTHENTIK_EMAIL__USE_TLS",
	"AUTHENTIK_EMAIL__USE_SSL",
	"AUTHENTIK_OUTPOSTS__DISCOVER",
	"AUTHENTIK_OUTPOSTS__DISABLE_EMBEDDED_OUTPOST",
	"AUTHENTIK_COMPLIANCE__FIPS__ENABLED",
	"AUTHENTIK_POSTGRESQL__USE_POOL",
	"AUTHENTIK_POSTGRESQL__CONN_HEALTH_CHECKS",
	"AUTHENTIK_POSTGRESQL__DISABLE_SERVER_SIDE_CURSORS",
	"AUTHENTIK_SKIP_MIGRATIONS",
}

func checkAKBooleans(env Env) []Finding {
	var findings []Finding
	for _, key := range akBooleanKeys {
		raw, ok := env.Lookup(key)
		if !ok {
			continue
		}
		raw = strings.TrimSpace(raw)
		if raw == "" || akIsDynamic(raw) {
			continue
		}
		if strings.EqualFold(raw, "true") || strings.EqualFold(raw, "false") {
			continue
		}
		findings = append(findings, newAuthentikFinding(env, "authentik/booleans", key, SeverityWarning,
			fmt.Sprintf("%s=%q is not true or false; authentik silently treats it as false", key, raw),
			"use true or false"))
	}
	return findings
}
