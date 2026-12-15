package preflight

import (
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Vaultwarden environment keys this adapter reads.
const (
	vwDomain = "DOMAIN"

	vwAdminToken        = "ADMIN_TOKEN"
	vwDisableAdminToken = "DISABLE_ADMIN_TOKEN"

	vwDatabaseURL         = "DATABASE_URL"
	vwDatabaseMaxConns    = "DATABASE_MAX_CONNS"
	vwDatabaseMinConns    = "DATABASE_MIN_CONNS"
	vwDatabaseTimeout     = "DATABASE_TIMEOUT"
	vwDatabaseIdleTimeout = "DATABASE_IDLE_TIMEOUT"

	vwPasswordIterations = "PASSWORD_ITERATIONS"

	vwFillAssistRulesURL = "FILL_ASSIST_RULES_URL"
	vwAllowedConnectSrc  = "ALLOWED_CONNECT_SRC"

	vwSignupsDomainsWhitelist = "SIGNUPS_DOMAINS_WHITELIST"
	vwPasskeyExtraOrigins     = "PASSKEY_LOGIN_EXTRA_ORIGINS"
	vwOrgCreationUsers        = "ORG_CREATION_USERS"

	vwPushEnabled         = "PUSH_ENABLED"
	vwPushInstallationID  = "PUSH_INSTALLATION_ID"
	vwPushInstallationKey = "PUSH_INSTALLATION_KEY"
	vwPushRelayURI        = "PUSH_RELAY_URI"
	vwPushIdentityURI     = "PUSH_IDENTITY_URI"

	vwSsoEnabled      = "SSO_ENABLED"
	vwSsoClientID     = "SSO_CLIENT_ID"
	vwSsoClientSecret = "SSO_CLIENT_SECRET"
	vwSsoAuthority    = "SSO_AUTHORITY"

	vwEnableDuo = "_ENABLE_DUO"
	vwDuoHost   = "DUO_HOST"
	vwDuoIkey   = "DUO_IKEY"
	vwDuoSkey   = "DUO_SKEY"

	vwEnableYubico    = "_ENABLE_YUBICO"
	vwYubicoClientID  = "YUBICO_CLIENT_ID"
	vwYubicoSecretKey = "YUBICO_SECRET_KEY"
	vwYubicoServer    = "YUBICO_SERVER"

	vwEnableSMTP            = "_ENABLE_SMTP"
	vwSmtpHost              = "SMTP_HOST"
	vwSmtpFrom              = "SMTP_FROM"
	vwSmtpUsername          = "SMTP_USERNAME"
	vwSmtpPassword          = "SMTP_PASSWORD"
	vwSmtpSecurity          = "SMTP_SECURITY"
	vwSmtpSSL               = "SMTP_SSL"
	vwSmtpExplicitTLS       = "SMTP_EXPLICIT_TLS"
	vwUseSendmail           = "USE_SENDMAIL"
	vwEnableEmail2FA        = "_ENABLE_EMAIL_2FA"
	vwEmailTokenSize        = "EMAIL_TOKEN_SIZE"
	vwEmail2FAEnforceInvite = "EMAIL_2FA_ENFORCE_ON_VERIFIED_INVITE"
	vwEmail2FAAutoFallback  = "EMAIL_2FA_AUTO_FALLBACK"

	vwIconService       = "ICON_SERVICE"
	vwIconRedirectCode  = "ICON_REDIRECT_CODE"
	vwLoginRateSeconds  = "LOGIN_RATELIMIT_SECONDS"
	vwLoginRateBurst    = "LOGIN_RATELIMIT_MAX_BURST"
	vwUnauthRateSeconds = "UNAUTHENTICATED_RATELIMIT_SECONDS"
	vwUnauthRateBurst   = "UNAUTHENTICATED_RATELIMIT_MAX_BURST"
	vwAdminRateSeconds  = "ADMIN_RATELIMIT_SECONDS"
	vwAdminRateBurst    = "ADMIN_RATELIMIT_MAX_BURST"
	vwInvitationExpire  = "INVITATION_EXPIRATION_HOURS"
	vwTwoFactorRemember = "TWO_FACTOR_REMEMBER_DAYS"

	vwTrustedProxies = "IP_HEADER_TRUSTED_PROXIES"
)

var vaultwardenRules = []Rule{
	{ID: "vaultwarden/domain", Title: "DOMAIN is an http(s) URL", Description: "Vaultwarden rejects a DOMAIN that does not start with http:// or https://; it trims trailing slashes automatically. An unset DOMAIN falls back to http://localhost, which is rarely intended for a deployment.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config DOMAIN"},
	{ID: "vaultwarden/admin-token", Title: "ADMIN_TOKEN has a valid shape", Description: "An ADMIN_TOKEN starting with $argon2 must parse as an Argon2 PHC password hash. Plaintext tokens are accepted but the product warns they are insecure, and an empty token disables the admin page.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config ADMIN_TOKEN"},
	{ID: "vaultwarden/database-url", Title: "DATABASE_URL uses a recognized scheme", Description: "The product accepts mysql:, mariadb:, postgresql:, postgres: and sqlite: URLs, or a legacy bare path to an existing SQLite file. An unknown URL scheme makes startup fail.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config; src/db/mod.rs DbConnType::from_url"},
	{ID: "vaultwarden/database-pool", Title: "Database pool settings are in range", Description: "DATABASE_MIN_CONNS and DATABASE_MAX_CONNS must be between 1 and 256 with min <= max; DATABASE_TIMEOUT and DATABASE_IDLE_TIMEOUT must be at least 1 second.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config pool and timeout bounds"},
	{ID: "vaultwarden/password-iterations", Title: "PASSWORD_ITERATIONS is at least 100000", Description: "Vaultwarden refuses to start when PASSWORD_ITERATIONS is below 100000.", DefaultSeverity: SeverityError, Reference: "src/config.rs check_iterations"},
	{ID: "vaultwarden/fill-assist-rules-url", Title: "FILL_ASSIST_RULES_URL is a clean HTTPS URL", Description: "The product requires an HTTPS URL with a host, no credentials, query, fragment or surrounding whitespace.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config FILL_ASSIST_RULES_URL"},
	{ID: "vaultwarden/allowed-connect-src", Title: "ALLOWED_CONNECT_SRC entries are HTTPS URLs", Description: "Every whitespace-separated entry must start with https:// and parse as a URL.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config ALLOWED_CONNECT_SRC"},
	{ID: "vaultwarden/signups-domains-whitelist", Title: "SIGNUPS_DOMAINS_WHITELIST has no empty tokens", Description: "A non-empty comma-separated domain whitelist cannot contain empty entries such as a trailing comma.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config SIGNUPS_DOMAINS_WHITELIST"},
	{ID: "vaultwarden/passkey-login-extra-origins", Title: "PASSKEY_LOGIN_EXTRA_ORIGINS entries are origins", Description: "Each comma-separated extra origin must parse as a URL with no query or fragment and no path beyond '/'.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config PASSKEY_LOGIN_EXTRA_ORIGINS"},
	{ID: "vaultwarden/org-creation-users", Title: "ORG_CREATION_USERS contains e-mail addresses", Description: "The value must be empty, all, none, or a comma-separated list where every entry contains '@'.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config ORG_CREATION_USERS"},
	{ID: "vaultwarden/push-notifications", Title: "Push notifications are completely configured", Description: "When PUSH_ENABLED is true, installation id and key must be set, and both PUSH_RELAY_URI and PUSH_IDENTITY_URI must be valid https:// URLs.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config push notification checks"},
	{ID: "vaultwarden/sso", Title: "SSO has credentials and a usable authority", Description: "When SSO_ENABLED is true, SSO_CLIENT_ID, SSO_CLIENT_SECRET and SSO_AUTHORITY must be set, and the authority must be an absolute http(s) URL with a host and no query or fragment.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config SSO checks"},
	{ID: "vaultwarden/mfa-providers", Title: "Duo and Yubico settings are complete", Description: "All three Duo values are needed when any is set; Yubico needs both client id and secret key, and YUBICO_SERVER must start with https://.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config Duo and Yubico checks"},
	{ID: "vaultwarden/smtp", Title: "SMTP and email 2FA settings are consistent", Description: "SMTP_SECURITY must be off, starttls or force_tls. Without USE_SENDMAIL, SMTP_HOST and SMTP_FROM are set together and SMTP_USERNAME/SMTP_PASSWORD as a pair. SMTP_FROM must be a valid address when mail is configured, EMAIL_TOKEN_SIZE must be at least 6, and email 2FA flags need a mail transport.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config SMTP and email 2FA checks"},
	{ID: "vaultwarden/icon-service", Title: "Icon service and redirect code are supported", Description: "ICON_SERVICE must be internal, bitwarden, duckduckgo, google, or a custom http URL containing exactly one {}; ICON_REDIRECT_CODE must be 301, 302, 307 or 308.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config icon service and redirect code"},
	{ID: "vaultwarden/rate-limits", Title: "Rate limits and timeouts are in range", Description: "Rate-limit seconds/bursts and INVITATION_EXPIRATION_HOURS must be at least 1; TWO_FACTOR_REMEMBER_DAYS must be between 1 and 90.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config rate limits and timeouts"},
	{ID: "vaultwarden/trusted-proxies", Title: "Trusted proxy entries are IPs or CIDRs", Description: "Unless IP_HEADER_TRUSTED_PROXIES is all or local, each entry must be an IP address or CIDR range. 'all' is accepted by the product but lets any client set the trusted IP header.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config"},
	{ID: "vaultwarden/env-file", Title: "Secret file variables are usable and unambiguous", Description: "Vaultwarden reads KEY_FILE when KEY is unset and trims the file content; setting both KEY and KEY_FILE panics, and an unreadable KEY_FILE panics at startup.", DefaultSeverity: SeverityError, Reference: "src/util.rs get_env_str_value"},
	{ID: "vaultwarden/sendmail", Title: "Sendmail command is executable", Description: "When USE_SENDMAIL is true, SENDMAIL_COMMAND (or sendmail in PATH) must be found, be a file rather than a directory, and be executable on Unix.", DefaultSeverity: SeverityError, Reference: "src/config.rs validate_config sendmail check"},
	{ID: "vaultwarden/feature-flags", Title: "Experimental client feature flags are known", Description: "EXPERIMENTAL_CLIENT_FEATURE_FLAGS entries must be in the product's SUPPORTED_FEATURE_FLAGS list; unknown flags are reported as a warning at startup.", DefaultSeverity: SeverityWarning, Reference: "src/config.rs SUPPORTED_FEATURE_FLAGS"},
}

// VaultwardenRules returns the adapter's rule catalog.
func VaultwardenRules() []Rule { return append([]Rule(nil), vaultwardenRules...) }

func newVaultwardenFinding(env Env, id, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(vaultwardenRules, id, env, key, severity, message, suggestion)
}

// CheckVaultwarden runs every vaultwarden rule over env.
func CheckVaultwarden(env Env) []Finding {
	prepared, prepFindings := prepareVaultwardenEnv(env)
	env = prepared
	findings := append([]Finding(nil), prepFindings...)
	findings = append(findings, checkVWDomain(env)...)
	findings = append(findings, checkVWAdminToken(env)...)
	findings = append(findings, checkVWDatabaseURL(env)...)
	findings = append(findings, checkVWDatabasePool(env)...)
	findings = append(findings, checkVWPasswordIterations(env)...)
	findings = append(findings, checkVWFillAssistURL(env)...)
	findings = append(findings, checkVWAllowedConnectSrc(env)...)
	findings = append(findings, checkVWSignupsWhitelist(env)...)
	findings = append(findings, checkVWPasskeyOrigins(env)...)
	findings = append(findings, checkVWOrgCreationUsers(env)...)
	findings = append(findings, checkVWPush(env)...)
	findings = append(findings, checkVWSSO(env)...)
	findings = append(findings, checkVWMFA(env)...)
	findings = append(findings, checkVWSMTP(env)...)
	findings = append(findings, checkVWIconService(env)...)
	findings = append(findings, checkVWRateLimits(env)...)
	findings = append(findings, checkVWTrustedProxies(env)...)
	findings = append(findings, checkVWSendmail(env)...)
	findings = append(findings, checkVWFeatureFlags(env)...)
	return findings
}

// prepareVaultwardenEnv expands Vaultwarden's KEY_FILE mechanism and reports
// conflicts or unreadable files.
func prepareVaultwardenEnv(env Env) (Env, []Finding) {
	values := make(map[string]string, len(env.Values))
	for k, v := range env.Values {
		values[k] = v
	}
	lines := make(map[string]int, len(env.Lines))
	for k, v := range env.Lines {
		lines[k] = v
	}
	out := env
	out.Values = values
	out.Lines = lines
	var findings []Finding
	for _, key := range vaultwardenEnvKeys {
		fileKey := key + "_FILE"
		_, hasValue := env.Values[key]
		filePath, hasFile := env.Values[fileKey]
		if !hasFile {
			continue
		}
		if hasValue {
			findings = append(findings, newVaultwardenFinding(out, "vaultwarden/env-file", fileKey, SeverityError,
				"both "+key+" and "+fileKey+" are set; Vaultwarden panics when both are defined",
				"set only one of "+key+" or "+fileKey))
			continue
		}
		if strings.TrimSpace(filePath) == "" {
			findings = append(findings, newVaultwardenFinding(out, "vaultwarden/env-file", fileKey, SeverityError,
				fileKey+" is empty; Vaultwarden fails to load the file",
				"set "+fileKey+" to a readable file path"))
			continue
		}
		raw, err := os.ReadFile(resolvePath(out, strings.TrimSpace(filePath)))
		if err != nil {
			findings = append(findings, newVaultwardenFinding(out, "vaultwarden/env-file", fileKey, SeverityError,
				"failed to load "+key+" from "+fileKey+": "+filePath,
				"make "+fileKey+" point at a readable file"))
			continue
		}
		out.Values[key] = strings.TrimSpace(string(raw))
		if line, ok := env.Lines[fileKey]; ok {
			out.Lines[key] = line
		}
	}
	return out, findings
}

func parseVWBool(raw string) (bool, bool) {
	switch strings.ToLower(raw) {
	case "true", "t", "yes", "y", "1":
		return true, true
	case "false", "f", "no", "n", "0":
		return false, true
	default:
		return false, false
	}
}

// vwBool returns the effective boolean and whether the value was valid.
// Vaultwarden ignores an unparseable boolean and uses the default.
func vwBool(env Env, key string, def bool) (value, present, valid bool) {
	raw, ok := env.Lookup(key)
	if !ok {
		return def, false, true
	}
	v, valid := parseVWBool(raw)
	if !valid {
		return def, true, false
	}
	return v, true, true
}

// vwInt returns the effective integer, whether it was present, and whether it
// parsed as the Rust integer type. Invalid values are ignored by the product.
func vwInt(env Env, key string, def int64, bits int, unsigned bool) (value int64, present, valid bool) {
	raw, ok := env.Lookup(key)
	if !ok {
		return def, false, true
	}
	if unsigned {
		u, err := strconv.ParseUint(raw, 10, bits)
		if err != nil {
			return def, true, false
		}
		return int64(u), true, true
	}
	v, err := strconv.ParseInt(raw, 10, bits)
	if err != nil {
		return def, true, false
	}
	return v, true, true
}

func checkVWDomain(env Env) []Finding {
	dom, ok := env.Lookup(vwDomain)
	if !ok {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/domain", vwDomain, SeverityWarning,
			"DOMAIN is not set; Vaultwarden falls back to http://localhost, so clients and links will use the wrong origin",
			"set DOMAIN to the public URL, such as https://vault.example.com")}
	}
	lower := strings.ToLower(dom)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/domain", vwDomain, SeverityError,
			"DOMAIN must include the protocol: use http://... or https://...",
			"set DOMAIN to an absolute URL such as https://vault.example.com")}
	}
	return nil
}

func checkVWAdminToken(env Env) []Finding {
	var findings []Finding
	disabled, _, valid := vwBool(env, vwDisableAdminToken, false)
	if !valid {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/admin-token", vwDisableAdminToken, SeverityWarning,
			"DISABLE_ADMIN_TOKEN is not a valid boolean; the product ignores it and uses the default false",
			"use true or false"))
	}
	if disabled {
		return findings
	}
	token, ok := env.Lookup(vwAdminToken)
	if !ok {
		return findings
	}
	if strings.TrimSpace(token) == "" {
		return append(findings, newVaultwardenFinding(env, "vaultwarden/admin-token", vwAdminToken, SeverityWarning,
			"ADMIN_TOKEN is empty, so the admin page is disabled",
			"set an Argon2 PHC token from `vaultwarden hash`, or set DISABLE_ADMIN_TOKEN=true intentionally"))
	}
	if strings.HasPrefix(token, "$argon2") {
		if !validArgon2PHC(token) {
			return append(findings, newVaultwardenFinding(env, "vaultwarden/admin-token", vwAdminToken, SeverityError,
				"ADMIN_TOKEN starts with $argon2 but is not a valid Argon2 PHC string",
				"generate a new token with `vaultwarden hash`"))
		}
		return findings
	}
	return append(findings, newVaultwardenFinding(env, "vaultwarden/admin-token", vwAdminToken, SeverityWarning,
		"ADMIN_TOKEN is a plaintext token; the product warns that this is insecure",
		"generate an Argon2 PHC token with `vaultwarden hash` or argon2"))
}

func validArgon2PHC(s string) bool {
	if !strings.HasPrefix(s, "$argon2") {
		return false
	}
	parts := strings.Split(s, "$")
	if len(parts) < 5 || parts[0] != "" {
		return false
	}
	switch parts[1] {
	case "argon2i", "argon2d", "argon2id":
	default:
		return false
	}
	rest := parts[2:]
	if len(rest) >= 4 && strings.HasPrefix(rest[0], "v=") {
		if !allDigits(rest[0][2:]) {
			return false
		}
		rest = rest[1:]
	}
	if len(rest) != 3 {
		return false
	}
	params, salt, hash := rest[0], rest[1], rest[2]
	if salt == "" || hash == "" || !phcBase64(salt) || !phcBase64(hash) {
		return false
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(params, ",") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" || v == "" || seen[k] {
			return false
		}
		seen[k] = true
		switch k {
		case "m", "t", "p":
			if !allDigits(v) {
				return false
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return false
			}
		}
	}
	return seen["m"] && seen["t"] && seen["p"]
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func phcBase64(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '.' || c == '-' || c == '_' || c == '=' {
			continue
		}
		return false
	}
	return true
}

func checkVWDatabaseURL(env Env) []Finding {
	raw, ok := env.Lookup(vwDatabaseURL)
	if !ok {
		return nil
	}
	if raw == "" {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/database-url", vwDatabaseURL, SeverityError,
			"DATABASE_URL is empty and does not match a known scheme or an existing SQLite file",
			"set DATABASE_URL such as sqlite://data/db.sqlite3, or remove it to use the default")}
	}
	for _, prefix := range []string{"mysql:", "mariadb:", "postgresql:", "postgres:", "sqlite:"} {
		if strings.HasPrefix(raw, prefix) {
			if prefix == "sqlite:" {
				filePath := raw
				if strings.HasPrefix(raw, "sqlite://") {
					filePath = raw[len("sqlite://"):]
				}
				if strings.Contains(filePath, "/") {
					idx := strings.LastIndex(filePath, "/")
					parent := filePath[:idx]
					if parent == "" {
						parent = "/"
					}
					path := resolvePath(env, parent)
					if st, err := os.Stat(path); err != nil || !st.IsDir() {
						return []Finding{newVaultwardenFinding(env, "vaultwarden/database-url", vwDatabaseURL, SeverityError,
							fmt.Sprintf("SQLite database directory %q does not exist or is not a directory", parent),
							"create the directory or point DATABASE_URL at an existing location")}
					}
				}
			}
			return nil
		}
	}
	if strings.Contains(raw, "://") {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/database-url", vwDatabaseURL, SeverityError,
			"DATABASE_URL uses an unknown URL scheme; the product only accepts mysql:, mariadb:, postgresql:, postgres: and sqlite:",
			"correct the DATABASE_URL scheme")}
	}
	// A legacy bare path is accepted only when the SQLite file already exists.
	if _, err := os.Stat(resolvePath(env, raw)); err != nil {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/database-url", vwDatabaseURL, SeverityError,
			"DATABASE_URL does not match a known database scheme and no existing SQLite database was found at "+raw,
			"use a sqlite:// path, a supported database URL, or create the database file first")}
	}
	return nil
}

func checkVWDatabasePool(env Env) []Finding {
	var findings []Finding
	invalid := func(key string) {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", key, SeverityWarning,
			key+" is not a valid unsigned integer; the product ignores it and uses the default",
			"set it to an integer in the documented range"))
	}
	maxConns, _, okMax := vwInt(env, vwDatabaseMaxConns, 10, 32, true)
	if !okMax {
		invalid(vwDatabaseMaxConns)
	}
	minConns, _, okMin := vwInt(env, vwDatabaseMinConns, 2, 32, true)
	if !okMin {
		invalid(vwDatabaseMinConns)
	}
	if okMax && (maxConns < 1 || maxConns > 256) {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", vwDatabaseMaxConns, SeverityError,
			fmt.Sprintf("DATABASE_MAX_CONNS is %d; it must be between 1 and 256", maxConns),
			"set DATABASE_MAX_CONNS to a value between 1 and 256"))
	}
	if okMin && (minConns < 1 || minConns > 256) {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", vwDatabaseMinConns, SeverityError,
			fmt.Sprintf("DATABASE_MIN_CONNS is %d; it must be between 1 and 256", minConns),
			"set DATABASE_MIN_CONNS to a value between 1 and 256"))
	}
	if okMax && okMin && minConns > maxConns {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", vwDatabaseMinConns, SeverityError,
			fmt.Sprintf("DATABASE_MIN_CONNS (%d) is greater than DATABASE_MAX_CONNS (%d)", minConns, maxConns),
			"lower DATABASE_MIN_CONNS or raise DATABASE_MAX_CONNS"))
	}
	timeout, _, okTimeout := vwInt(env, vwDatabaseTimeout, 30, 32, true)
	if !okTimeout {
		invalid(vwDatabaseTimeout)
	} else if timeout < 1 {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", vwDatabaseTimeout, SeverityError,
			"DATABASE_TIMEOUT must be at least 1 second",
			"set DATABASE_TIMEOUT to 1 or more"))
	}
	idle, _, okIdle := vwInt(env, vwDatabaseIdleTimeout, 600, 32, true)
	if !okIdle {
		invalid(vwDatabaseIdleTimeout)
	} else if idle < 1 {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/database-pool", vwDatabaseIdleTimeout, SeverityError,
			"DATABASE_IDLE_TIMEOUT must be at least 1 second",
			"set DATABASE_IDLE_TIMEOUT to 1 or more"))
	}
	return findings
}

func checkVWPasswordIterations(env Env) []Finding {
	iterations, present, valid := vwInt(env, vwPasswordIterations, 600000, 32, false)
	if !present {
		return nil
	}
	if !valid {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/password-iterations", vwPasswordIterations, SeverityWarning,
			"PASSWORD_ITERATIONS is not a valid 32-bit integer; the product ignores it and uses the default 600000",
			"set PASSWORD_ITERATIONS to at least 100000")}
	}
	if iterations < 100000 {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/password-iterations", vwPasswordIterations, SeverityError,
			fmt.Sprintf("PASSWORD_ITERATIONS is %d; the product requires at least 100000", iterations),
			"raise PASSWORD_ITERATIONS to at least 100000 (default 600000)")}
	}
	return nil
}

func checkVWFillAssistURL(env Env) []Finding {
	raw, ok := env.Lookup(vwFillAssistRulesURL)
	if !ok {
		return nil
	}
	u, err := url.Parse(raw)
	valid := err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && u.Fragment == "" && strings.TrimSpace(raw) == raw
	if !valid {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/fill-assist-rules-url", vwFillAssistRulesURL, SeverityError,
			"FILL_ASSIST_RULES_URL must be a valid HTTPS URL without credentials, query, fragment or surrounding whitespace",
			"set it to an HTTPS URL such as https://fillassist.bitwarden.com")}
	}
	return nil
}

func checkVWAllowedConnectSrc(env Env) []Finding {
	raw, ok := env.Lookup(vwAllowedConnectSrc)
	if !ok {
		return nil
	}
	var findings []Finding
	for _, token := range strings.Fields(strings.ToLower(raw)) {
		u, err := url.Parse(token)
		if !strings.HasPrefix(token, "https://") || err != nil || u.Host == "" {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/allowed-connect-src", vwAllowedConnectSrc, SeverityError,
				"ALLOWED_CONNECT_SRC contains an entry that is not a valid https:// URL: "+token,
				"use whitespace-separated https:// URLs"))
		}
	}
	return findings
}

func checkVWSignupsWhitelist(env Env) []Finding {
	raw, ok := env.Lookup(vwSignupsDomainsWhitelist)
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for _, token := range strings.Split(trimmed, ",") {
		if strings.TrimSpace(token) == "" {
			return []Finding{newVaultwardenFinding(env, "vaultwarden/signups-domains-whitelist", vwSignupsDomainsWhitelist, SeverityError,
				"SIGNUPS_DOMAINS_WHITELIST contains an empty token",
				"remove extra commas or empty entries from the comma-separated domain list")}
		}
	}
	return nil
}

func checkVWPasskeyOrigins(env Env) []Finding {
	raw, ok := env.Lookup(vwPasskeyExtraOrigins)
	if !ok {
		return nil
	}
	var findings []Finding
	for _, origin := range strings.Split(raw, ",") {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			continue
		}
		candidate := strings.TrimRight(origin, "/")
		u, err := url.Parse(candidate)
		valid := err == nil && u.Scheme != "" && u.RawQuery == "" && u.Fragment == ""
		if valid {
			if u.Opaque == "" {
				valid = u.Host != "" && (u.Path == "" || u.Path == "/")
			}
		}
		if !valid {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/passkey-login-extra-origins", vwPasskeyExtraOrigins, SeverityError,
				"PASSKEY_LOGIN_EXTRA_ORIGINS contains an invalid origin: "+origin,
				"use comma-separated origins such as https://example.com or an app scheme"))
		}
	}
	return findings
}

func checkVWOrgCreationUsers(env Env) []Finding {
	raw, ok := env.Lookup(vwOrgCreationUsers)
	if !ok {
		return nil
	}
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" || value == "all" || value == "none" {
		return nil
	}
	for _, entry := range strings.Split(value, ",") {
		if !strings.Contains(entry, "@") {
			return []Finding{newVaultwardenFinding(env, "vaultwarden/org-creation-users", vwOrgCreationUsers, SeverityError,
				"ORG_CREATION_USERS contains an entry without '@': "+entry,
				"use blank, all, none, or a comma-separated list of e-mail addresses")}
		}
	}
	return nil
}

func checkVWPush(env Env) []Finding {
	enabled, _, valid := vwBool(env, vwPushEnabled, false)
	if !valid {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/push-notifications", vwPushEnabled, SeverityWarning,
			"PUSH_ENABLED is not a valid boolean; the product ignores it and uses the default false",
			"use true or false")}
	}
	if !enabled {
		return nil
	}
	var findings []Finding
	id := env.Value(vwPushInstallationID)
	key := env.Value(vwPushInstallationKey)
	if id == "" || key == "" {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/push-notifications", vwPushInstallationID, SeverityError,
			"PUSH_ENABLED is true but PUSH_INSTALLATION_ID or PUSH_INSTALLATION_KEY is empty",
			"set both values from https://bitwarden.com/host, or disable PUSH_ENABLED"))
	}
	for _, spec := range []struct {
		key, def string
	}{
		{vwPushRelayURI, "https://push.bitwarden.com"},
		{vwPushIdentityURI, "https://identity.bitwarden.com"},
	} {
		value := spec.def
		if raw, ok := env.Lookup(spec.key); ok {
			value = raw
		}
		lower := strings.ToLower(value)
		u, err := url.Parse(lower)
		if !strings.HasPrefix(lower, "https://") || err != nil || u.Host == "" {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/push-notifications", spec.key, SeverityError,
				spec.key+" must be a valid URL starting with https://",
				"set "+spec.key+" to the https:// Bitwarden push endpoint"))
		}
	}
	return findings
}

func checkVWSSO(env Env) []Finding {
	enabled, _, valid := vwBool(env, vwSsoEnabled, false)
	if !valid {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/sso", vwSsoEnabled, SeverityWarning,
			"SSO_ENABLED is not a valid boolean; the product ignores it and uses the default false",
			"use true or false")}
	}
	if !enabled {
		return nil
	}
	var findings []Finding
	if env.Value(vwSsoClientID) == "" || env.Value(vwSsoClientSecret) == "" || env.Value(vwSsoAuthority) == "" {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/sso", vwSsoClientID, SeverityError,
			"SSO_ENABLED is true but SSO_CLIENT_ID, SSO_CLIENT_SECRET or SSO_AUTHORITY is empty",
			"set all three SSO values, or disable SSO_ENABLED"))
	}
	if authority := env.Value(vwSsoAuthority); authority != "" {
		u, err := url.Parse(authority)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/sso", vwSsoAuthority, SeverityError,
				"SSO_AUTHORITY must be an absolute http(s) URL with a host and no query or fragment",
				"set SSO_AUTHORITY to the identity provider issuer URL, such as https://auth.example.com"))
		}
	}
	return findings
}

func checkVWMFA(env Env) []Finding {
	var findings []Finding
	if enabled, _, valid := vwBool(env, vwEnableDuo, true); !valid {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/mfa-providers", vwEnableDuo, SeverityWarning,
			"_ENABLE_DUO is not a valid boolean; the product ignores it and uses the default true",
			"use true or false"))
	} else if enabled {
		_, host := env.Lookup(vwDuoHost)
		_, ikey := env.Lookup(vwDuoIkey)
		_, skey := env.Lookup(vwDuoSkey)
		any := host || ikey || skey
		all := host && ikey && skey
		if any && !all {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/mfa-providers", vwDuoHost, SeverityError,
				"DUO_HOST, DUO_IKEY and DUO_SKEY must all be set for global Duo support",
				"set all three Duo values, or remove all three"))
		}
	}
	if enabled, _, valid := vwBool(env, vwEnableYubico, true); !valid {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/mfa-providers", vwEnableYubico, SeverityWarning,
			"_ENABLE_YUBICO is not a valid boolean; the product ignores it and uses the default true",
			"use true or false"))
	} else if enabled {
		_, id := env.Lookup(vwYubicoClientID)
		_, key := env.Lookup(vwYubicoSecretKey)
		if id != key {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/mfa-providers", vwYubicoClientID, SeverityError,
				"both YUBICO_CLIENT_ID and YUBICO_SECRET_KEY must be set for Yubico OTP support",
				"set both Yubico values, or remove both"))
		}
		if server, ok := env.Lookup(vwYubicoServer); ok {
			if !strings.HasPrefix(strings.ToLower(server), "https://") {
				findings = append(findings, newVaultwardenFinding(env, "vaultwarden/mfa-providers", vwYubicoServer, SeverityError,
					"YUBICO_SERVER must start with https://",
					"use an https:// validation server URL, or unset YUBICO_SERVER"))
			}
		}
	}
	return findings
}

func validVaultwardenEmail(raw string) bool {
	parsed, err := mail.ParseAddress(raw)
	return err == nil && parsed.Name == "" && parsed.Address == raw && strings.Contains(raw, "@")
}

func checkVWSMTP(env Env) []Finding {
	var findings []Finding
	add := func(key string, severity Severity, msg, fix string) {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/smtp", key, severity, msg, fix))
	}

	smtpEnabled, _, smtpBoolValid := vwBool(env, vwEnableSMTP, true)
	if !smtpBoolValid {
		add(vwEnableSMTP, SeverityWarning,
			"_ENABLE_SMTP is not a valid boolean; the product ignores it and uses the default true",
			"use true or false")
	}
	useSendmail, _, sendmailValid := vwBool(env, vwUseSendmail, false)
	if !sendmailValid {
		add(vwUseSendmail, SeverityWarning,
			"USE_SENDMAIL is not a valid boolean; the product ignores it and uses the default false",
			"use true or false")
	}
	_, hostSet := env.Lookup(vwSmtpHost)
	from := env.Value(vwSmtpFrom)
	fromNonEmpty := from != ""

	if smtpEnabled {
		security := "starttls"
		if raw, ok := env.Lookup(vwSmtpSecurity); ok {
			security = raw
		} else {
			explicitTLS, _, explicitValid := vwBool(env, vwSmtpExplicitTLS, false)
			if !explicitValid {
				add(vwSmtpExplicitTLS, SeverityWarning,
					"SMTP_EXPLICIT_TLS is not a valid boolean; the product ignores it",
					"use true or false, or replace both deprecated variables with SMTP_SECURITY")
			}
			ssl, _, sslValid := vwBool(env, vwSmtpSSL, false)
			if !sslValid {
				add(vwSmtpSSL, SeverityWarning,
					"SMTP_SSL is not a valid boolean; the product ignores it",
					"use true or false, or replace both deprecated variables with SMTP_SECURITY")
			}
			if explicitValid && explicitTLS {
				security = "force_tls"
			} else if _, present := env.Lookup(vwSmtpSSL); present && sslValid && !ssl {
				security = "off"
			}
		}
		switch security {
		case "off", "starttls", "force_tls":
		default:
			add(vwSmtpSecurity, SeverityError,
				"SMTP_SECURITY must be one of off, starttls or force_tls",
				"set SMTP_SECURITY to off, starttls or force_tls")
		}

		if !useSendmail {
			if hostSet != fromNonEmpty {
				add(vwSmtpHost, SeverityError,
					"SMTP_HOST and SMTP_FROM must be set together for email support",
					"set both SMTP_HOST and SMTP_FROM, or unset both")
			}
			_, userSet := env.Lookup(vwSmtpUsername)
			_, passSet := env.Lookup(vwSmtpPassword)
			if userSet != passSet {
				add(vwSmtpUsername, SeverityError,
					"SMTP_USERNAME and SMTP_PASSWORD must be set together for SMTP authentication",
					"set both SMTP_USERNAME and SMTP_PASSWORD, or unset both")
			}
		}
		if (hostSet || useSendmail) && !validVaultwardenEmail(from) {
			// When USE_SENDMAIL is false and SMTP_HOST is set without SMTP_FROM,
			// the missing pair was already reported above.
			if useSendmail || !hostSet || fromNonEmpty {
				add(vwSmtpFrom, SeverityError,
					fmt.Sprintf("SMTP_FROM %q is not a valid email address", from),
					"set SMTP_FROM to a bare address such as vaultwarden@example.com")
			}
		}
	}

	mailTransport := smtpEnabled && (hostSet || useSendmail)
	email2FA := mailTransport
	if enabled, present, valid := vwBool(env, vwEnableEmail2FA, mailTransport); present {
		if !valid {
			add(vwEnableEmail2FA, SeverityWarning,
				"_ENABLE_EMAIL_2FA is not a valid boolean; the product ignores it",
				"use true or false, or leave it unset to derive it from SMTP")
		} else {
			email2FA = enabled
		}
	}
	if email2FA && !(hostSet || useSendmail) {
		add(vwEnableEmail2FA, SeverityError,
			"email 2FA is enabled but neither SMTP_HOST nor USE_SENDMAIL provides a mail transport",
			"configure SMTP_HOST and SMTP_FROM, enable USE_SENDMAIL, or disable email 2FA")
	}
	if email2FA {
		size, present, valid := vwInt(env, vwEmailTokenSize, 6, 8, true)
		if present && !valid {
			add(vwEmailTokenSize, SeverityWarning,
				"EMAIL_TOKEN_SIZE is not a valid unsigned 8-bit integer; the product ignores it and uses the default 6",
				"set EMAIL_TOKEN_SIZE to an integer between 6 and 255")
		} else if size < 6 {
			add(vwEmailTokenSize, SeverityError,
				fmt.Sprintf("EMAIL_TOKEN_SIZE is %d; the minimum is 6", size),
				"set EMAIL_TOKEN_SIZE to at least 6")
		}
	}
	for _, flag := range []struct {
		key, label string
	}{
		{vwEmail2FAEnforceInvite, "EMAIL_2FA_ENFORCE_ON_VERIFIED_INVITE"},
		{vwEmail2FAAutoFallback, "EMAIL_2FA_AUTO_FALLBACK"},
	} {
		enabled, present, valid := vwBool(env, flag.key, false)
		if !present {
			continue
		}
		if !valid {
			add(flag.key, SeverityWarning,
				flag.label+" is not a valid boolean; the product ignores it and uses false",
				"use true or false")
			continue
		}
		if enabled && !email2FA {
			add(flag.key, SeverityError,
				flag.label+" requires email 2FA to be enabled",
				"enable email 2FA with a mail transport, or set "+flag.label+"=false")
		}
	}
	return findings
}

func checkVWIconService(env Env) []Finding {
	var findings []Finding
	if service, ok := env.Lookup(vwIconService); ok {
		switch service {
		case "internal", "bitwarden", "duckduckgo", "google":
		default:
			if !strings.HasPrefix(service, "http") {
				findings = append(findings, newVaultwardenFinding(env, "vaultwarden/icon-service", vwIconService, SeverityError,
					"ICON_SERVICE must be internal, bitwarden, duckduckgo, google, or an http URL",
					"use a named service or a custom URL such as https://icons.example.com/{}"))
			} else if count := strings.Count(service, "{}"); count != 1 {
				findings = append(findings, newVaultwardenFinding(env, "vaultwarden/icon-service", vwIconService, SeverityError,
					fmt.Sprintf("custom ICON_SERVICE URL must contain exactly one {} placeholder, found %d", count),
					"put a single {} where the domain belongs"))
			}
		}
	}
	code, present, valid := vwInt(env, vwIconRedirectCode, 307, 16, true)
	if present && !valid {
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/icon-service", vwIconRedirectCode, SeverityWarning,
			"ICON_REDIRECT_CODE is not a valid unsigned 16-bit integer; the product ignores it and uses the default 307",
			"set ICON_REDIRECT_CODE to 301, 302, 307 or 308"))
	} else if valid {
		switch code {
		case 301, 302, 307, 308:
		default:
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/icon-service", vwIconRedirectCode, SeverityError,
				fmt.Sprintf("ICON_REDIRECT_CODE %d is not supported", code),
				"use 301, 302, 307 or 308"))
		}
	}
	return findings
}

func checkVWRateLimits(env Env) []Finding {
	var findings []Finding
	checkMin := func(key string, def int64, bits int) {
		value, present, valid := vwInt(env, key, def, bits, true)
		if !present {
			return
		}
		if !valid {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/rate-limits", key, SeverityWarning,
				key+" is not a valid unsigned integer; the product ignores it and uses the default",
				"set "+key+" to a positive integer"))
			return
		}
		if value < 1 {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/rate-limits", key, SeverityError,
				fmt.Sprintf("%s must be at least 1", key),
				"set "+key+" to 1 or more"))
		}
	}
	checkMin(vwLoginRateSeconds, 60, 16)
	checkMin(vwLoginRateBurst, 10, 16)
	checkMin(vwUnauthRateSeconds, 60, 16)
	checkMin(vwUnauthRateBurst, 50, 16)
	checkMin(vwAdminRateSeconds, 300, 16)
	checkMin(vwAdminRateBurst, 3, 16)
	checkMin(vwInvitationExpire, 120, 16)

	days, present, valid := vwInt(env, vwTwoFactorRemember, 30, 64, false)
	if present {
		if !valid {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/rate-limits", vwTwoFactorRemember, SeverityWarning,
				"TWO_FACTOR_REMEMBER_DAYS is not a valid integer; the product ignores it and uses the default 30",
				"set TWO_FACTOR_REMEMBER_DAYS to a value between 1 and 90"))
		} else if days < 1 || days > 90 {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/rate-limits", vwTwoFactorRemember, SeverityError,
				fmt.Sprintf("TWO_FACTOR_REMEMBER_DAYS is %d; it must be between 1 and 90", days),
				"set TWO_FACTOR_REMEMBER_DAYS to a value between 1 and 90"))
		}
	}
	return findings
}

func checkVWSendmail(env Env) []Finding {
	use, _, valid := vwBool(env, vwUseSendmail, false)
	if !valid || !use {
		return nil
	}
	command := env.Value("SENDMAIL_COMMAND")
	lineKey := "SENDMAIL_COMMAND"
	if command == "" {
		command = "sendmail"
		lineKey = vwUseSendmail
	}
	path := command
	if !filepath.IsAbs(path) {
		found, err := exec.LookPath(path)
		if err != nil {
			return []Finding{newVaultwardenFinding(env, "vaultwarden/sendmail", lineKey, SeverityError,
				fmt.Sprintf("sendmail command %q not found in PATH", command),
				"set SENDMAIL_COMMAND to an existing executable path or install sendmail")}
		}
		path = found
	}
	st, err := os.Stat(path)
	if err != nil {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/sendmail", lineKey, SeverityError,
			fmt.Sprintf("sendmail command not found at %q", path),
			"set SENDMAIL_COMMAND to an existing executable path")}
	}
	if st.IsDir() {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/sendmail", lineKey, SeverityError,
			fmt.Sprintf("sendmail command at %q is a directory", path),
			"set SENDMAIL_COMMAND to the sendmail executable")}
	}
	if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/sendmail", lineKey, SeverityError,
			fmt.Sprintf("sendmail command at %q is not executable", path),
			"make SENDMAIL_COMMAND executable")}
	}
	return nil
}

var vaultwardenSupportedFeatureFlags = []string{
	"pm-5594-safari-account-switching",
	"pm-32413-multi-client-password-management",
	"undetermined-cipher-scenario-logic",
	"enable-basic-auth-response",
	"fill-assist-targeting-rules",
	"ssh-agent-v2",
	"ssh-ecdsa",
	"post-quantum-ssh-keys",
	"windows-desktop-autotype",
	"windows-desktop-autotype-ga",
	"innovation-sprint-shared-unlock-part-2",
	"biometrics-sdk-ipc",
	"windows-native-credential-sync",
	"macos-native-credential-sync",
	"enable-account-encryption-v2-jit-password-registration",
	"pm-27278-v2-password-registration",
	"p384-passkeys",
	"pm-34171-card-scanner",
	"pm-30529-webauthn-related-origins",
	"content-script-ipc-channel-framework",
	"pm-31885-send-controls",
	"pm-32009-new-item-types",
	"pm-20558-migrate-myvault-to-myitems",
	"pm-35928-premium-user-health-reports",
}

func checkVWFeatureFlags(env Env) []Finding {
	raw, ok := env.Lookup("EXPERIMENTAL_CLIENT_FEATURE_FLAGS")
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	known := map[string]bool{}
	for _, flag := range vaultwardenSupportedFeatureFlags {
		known[flag] = true
	}
	var findings []Finding
	for _, entry := range strings.Split(raw, ",") {
		flag := strings.TrimSpace(entry)
		if flag == "" {
			continue
		}
		if !known[flag] {
			findings = append(findings, newVaultwardenFinding(env, "vaultwarden/feature-flags", "EXPERIMENTAL_CLIENT_FEATURE_FLAGS", SeverityWarning,
				fmt.Sprintf("unrecognized experimental client feature flag %q", flag),
				"remove the flag or use a flag supported by this Vaultwarden version"))
		}
	}
	return findings
}

func checkVWTrustedProxies(env Env) []Finding {
	raw, ok := env.Lookup(vwTrustedProxies)
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "all") {
		return []Finding{newVaultwardenFinding(env, "vaultwarden/trusted-proxies", vwTrustedProxies, SeverityWarning,
			"IP_HEADER_TRUSTED_PROXIES is all, so any client can choose the trusted IP header",
			"list the reverse proxy IPs or CIDR ranges, or use local")}
	}
	if strings.EqualFold(trimmed, "local") {
		return nil
	}
	var findings []Finding
	for _, entry := range strings.Split(trimmed, ",") {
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
		findings = append(findings, newVaultwardenFinding(env, "vaultwarden/trusted-proxies", vwTrustedProxies, SeverityError,
			"IP_HEADER_TRUSTED_PROXIES contains an invalid entry: "+entry,
			"use IP addresses or CIDR ranges separated by commas, or local/all"))
	}
	return findings
}
