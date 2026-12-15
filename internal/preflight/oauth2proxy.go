package preflight

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// oauth2-proxy environment keys this adapter reads. The product maps each
// configuration key to OAUTH2_PROXY_<KEY>, using plural names for list flags.
const (
	opCookieSecret     = "OAUTH2_PROXY_COOKIE_SECRET"
	opCookieSecretFile = "OAUTH2_PROXY_COOKIE_SECRET_FILE"
	opCookieName       = "OAUTH2_PROXY_COOKIE_NAME"
	opCookieExpire     = "OAUTH2_PROXY_COOKIE_EXPIRE"
	opCookieRefresh    = "OAUTH2_PROXY_COOKIE_REFRESH"
	opCookieSecure     = "OAUTH2_PROXY_COOKIE_SECURE"
	opCookieSameSite   = "OAUTH2_PROXY_COOKIE_SAMESITE"

	opEmailDomains     = "OAUTH2_PROXY_EMAIL_DOMAINS"
	opAuthEmailsFile   = "OAUTH2_PROXY_AUTHENTICATED_EMAILS_FILE"
	opHtpasswdFile     = "OAUTH2_PROXY_HTPASSWD_FILE"
	opRedirectURL      = "OAUTH2_PROXY_REDIRECT_URL"
	opReverseProxy     = "OAUTH2_PROXY_REVERSE_PROXY"
	opRelativeRedirect = "OAUTH2_PROXY_RELATIVE_REDIRECT_URL"

	opProvider                    = "OAUTH2_PROXY_PROVIDER"
	opClientID                    = "OAUTH2_PROXY_CLIENT_ID"
	opClientSecret                = "OAUTH2_PROXY_CLIENT_SECRET"
	opClientSecretFile            = "OAUTH2_PROXY_CLIENT_SECRET_FILE"
	opEntraFederatedTokenAuth     = "OAUTH2_PROXY_ENTRA_ID_FEDERATED_TOKEN_AUTH"
	opOIDCEnabledSigningAlgs      = "OAUTH2_PROXY_OIDC_ENABLED_SIGNING_ALGS"
	opOIDCIssuerURL               = "OAUTH2_PROXY_OIDC_ISSUER_URL"
	opSkipOIDCDiscovery           = "OAUTH2_PROXY_SKIP_OIDC_DISCOVERY"
	opLoginURL                    = "OAUTH2_PROXY_LOGIN_URL"
	opRedeemURL                   = "OAUTH2_PROXY_REDEEM_URL"
	opEntraFederatedTokenFilePath = "AZURE_FEDERATED_TOKEN_FILE"

	opUpstreams        = "OAUTH2_PROXY_UPSTREAMS"
	opTrustedIPs       = "OAUTH2_PROXY_TRUSTED_IPS"
	opTrustedProxyIPs  = "OAUTH2_PROXY_TRUSTED_PROXY_IPS"
	opSkipAuthRoutes   = "OAUTH2_PROXY_SKIP_AUTH_ROUTES"
	opSkipAuthRegex    = "OAUTH2_PROXY_SKIP_AUTH_REGEX"
	opAPIRoutes        = "OAUTH2_PROXY_API_ROUTES"
	opSessionMinimal   = "OAUTH2_PROXY_SESSION_COOKIE_MINIMAL"
	opTLSCertFile      = "OAUTH2_PROXY_TLS_CERT_FILE"
	opTLSKeyFile       = "OAUTH2_PROXY_TLS_KEY_FILE"
	opTLSMinVersion    = "OAUTH2_PROXY_TLS_MIN_VERSION"
	opTLSCipherSuites  = "OAUTH2_PROXY_TLS_CIPHER_SUITES"
	opMetricsTLSCert   = "OAUTH2_PROXY_METRICS_TLS_CERT_FILE"
	opMetricsTLSKey    = "OAUTH2_PROXY_METRICS_TLS_KEY_FILE"
	opMetricsSecure    = "OAUTH2_PROXY_METRICS_SECURE_ADDRESS"
	opGoogleAdminEmail = "OAUTH2_PROXY_GOOGLE_ADMIN_EMAIL"
	opGoogleSAJSON     = "OAUTH2_PROXY_GOOGLE_SERVICE_ACCOUNT_JSON"
	opGoogleUseADC     = "OAUTH2_PROXY_GOOGLE_USE_APPLICATION_DEFAULT_CREDENTIALS"
)

var oauth2ProxyRules = []Rule{
	{ID: "oauth2-proxy/cookie-secret", Title: "Cookie secret can build an AES cipher", Description: "OAUTH2_PROXY_COOKIE_SECRET or OAUTH2_PROXY_COOKIE_SECRET_FILE is required. The value, optionally base64url-encoded, must decode or fall back to 16, 24 or 32 bytes; a configured file must be readable.", DefaultSeverity: SeverityError, Reference: "pkg/validation/cookie.go validateCookieSecret; pkg/encryption/utils.go SecretBytes"},
	{ID: "oauth2-proxy/cookie", Title: "Cookie options are valid", Description: "OAUTH2_PROXY_COOKIE_REFRESH must be less than OAUTH2_PROXY_COOKIE_EXPIRE, OAUTH2_PROXY_COOKIE_SAMESITE must be '', lax, strict or none, and the cookie name must be valid and at most 256 characters.", DefaultSeverity: SeverityError, Reference: "pkg/validation/cookie.go validateCookie"},
	{ID: "oauth2-proxy/email-validation", Title: "An email or password allowlist is configured", Description: "At least one of OAUTH2_PROXY_EMAIL_DOMAINS, OAUTH2_PROXY_AUTHENTICATED_EMAILS_FILE or OAUTH2_PROXY_HTPASSWD_FILE is required.", DefaultSeverity: SeverityError, Reference: "pkg/validation/options.go Validate"},
	{ID: "oauth2-proxy/client-credentials", Title: "OAuth client credentials are present", Description: "OAUTH2_PROXY_CLIENT_ID is required, and so is a client secret or readable client secret file except for login.gov and Entra ID with federated token auth.", DefaultSeverity: SeverityError, Reference: "pkg/validation/providers.go validateProvider/validateClientSecret"},
	{ID: "oauth2-proxy/provider", Title: "Provider type and provider-specific settings are valid", Description: "OAUTH2_PROXY_PROVIDER must be a supported provider, OIDC signing algorithms must be supported, and Entra ID federated auth needs a readable AZURE_FEDERATED_TOKEN_FILE.", DefaultSeverity: SeverityError, Reference: "pkg/validation/providers.go; providers/providers.go NewProvider"},
	{ID: "oauth2-proxy/redirect-url", Title: "Redirect URL is usable", Description: "OAUTH2_PROXY_REDIRECT_URL must parse as a URL. With no redirect URL, cookie-secure disabled and reverse-proxy disabled, redirects fall back to insecure HTTP.", DefaultSeverity: SeverityError, Reference: "pkg/validation/options.go Validate"},
	{ID: "oauth2-proxy/upstreams", Title: "Upstream URLs parse and use a supported scheme", Description: "Each comma-separated OAUTH2_PROXY_UPSTREAMS entry must parse as a URL and use http, https, file, unix or the legacy static:// form.", DefaultSeverity: SeverityError, Reference: "pkg/validation/upstreams.go; pkg/apis/options/legacy_options.go"},
	{ID: "oauth2-proxy/trusted-ips", Title: "Trusted IP allowlists contain IPs or CIDRs", Description: "Each OAUTH2_PROXY_TRUSTED_IPS and OAUTH2_PROXY_TRUSTED_PROXY_IPS entry must be an IP address or CIDR range. Trusted IPs with reverse proxy mode bypass authentication and log a warning.", DefaultSeverity: SeverityError, Reference: "pkg/validation/allowlist.go"},
	{ID: "oauth2-proxy/routes", Title: "Route regular expressions compile", Description: "OAUTH2_PROXY_SKIP_AUTH_ROUTES, OAUTH2_PROXY_SKIP_AUTH_REGEX and OAUTH2_PROXY_API_ROUTES entries must be valid Go regular expressions.", DefaultSeverity: SeverityError, Reference: "pkg/validation/allowlist.go"},
	{ID: "oauth2-proxy/tls", Title: "TLS certificate and key settings are usable", Description: "Configured app and metrics TLS files must be set as a pair and load as an X.509 key pair; TLS minimum version must be TLS1.2 or TLS1.3; cipher suite names must be known; a metrics HTTPS address needs TLS files.", DefaultSeverity: SeverityError, Reference: "pkg/apis/options/legacy_options.go; pkg/proxyhttp/server.go"},
	{ID: "oauth2-proxy/session-cookie", Title: "Minimal session cookies do not request refresh", Description: "OAUTH2_PROXY_SESSION_COOKIE_MINIMAL cannot be combined with a non-zero OAUTH2_PROXY_COOKIE_REFRESH because refresh requires tokens in the session.", DefaultSeverity: SeverityError, Reference: "pkg/validation/sessions.go validateSessionCookieMinimal"},
	{ID: "oauth2-proxy/booleans", Title: "Boolean options are valid", Description: "Boolean environment values must parse with Go boolean syntax; otherwise oauth2-proxy fails to load its configuration.", DefaultSeverity: SeverityError, Reference: "pkg/apis/options/load.go"},
}

// OAuth2ProxyRules returns the adapter's rule catalog.
func OAuth2ProxyRules() []Rule { return append([]Rule(nil), oauth2ProxyRules...) }

func newOAuth2ProxyFinding(env Env, id, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(oauth2ProxyRules, id, env, key, severity, message, suggestion)
}

// CheckOAuth2Proxy runs every oauth2-proxy rule over env.
func CheckOAuth2Proxy(env Env) []Finding {
	var findings []Finding
	findings = append(findings, checkOPBooleans(env)...)
	findings = append(findings, checkOPCookieSecret(env)...)
	findings = append(findings, checkOPCookie(env)...)
	findings = append(findings, checkOPEmailValidation(env)...)
	findings = append(findings, checkOPClientCredentials(env)...)
	findings = append(findings, checkOPProvider(env)...)
	findings = append(findings, checkOPRedirectURL(env)...)
	findings = append(findings, checkOPUpstreams(env)...)
	findings = append(findings, checkOPTrustedIPs(env)...)
	findings = append(findings, checkOPRoutes(env)...)
	findings = append(findings, checkOPTLS(env)...)
	findings = append(findings, checkOPSessionCookie(env)...)
	return findings
}

// opLookup treats an empty environment variable as unset, matching Viper's
// default AllowEmptyEnv=false behavior in oauth2-proxy.
func opLookup(env Env, key string) (string, bool) {
	value, ok := env.Lookup(key)
	if !ok || value == "" {
		return "", false
	}
	return value, true
}

func opBool(env Env, key string, def bool) bool {
	raw, ok := opLookup(env, key)
	if !ok {
		return def
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return def
	}
	return v
}

func opSplitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func checkOPBooleans(env Env) []Finding {
	var findings []Finding
	for _, key := range []string{
		opCookieSecure,
		opReverseProxy,
		opSessionMinimal,
		opRelativeRedirect,
		opEntraFederatedTokenAuth,
		opSkipOIDCDiscovery,
	} {
		raw, ok := opLookup(env, key)
		if !ok {
			continue
		}
		if _, err := strconv.ParseBool(raw); err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/booleans", key, SeverityError,
				key+" is not a valid boolean: "+raw,
				"use true or false"))
		}
	}
	return findings
}

func opSecretBytes(secret string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(secret, "="))
	if err == nil {
		for _, n := range []int{16, 24, 32} {
			if len(b) == n {
				return b
			}
		}
	}
	return []byte(secret)
}

func checkOPCookieSecret(env Env) []Finding {
	secret, _ := opLookup(env, opCookieSecret)
	secretFile, _ := opLookup(env, opCookieSecretFile)
	if secret == "" && secretFile == "" {
		return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/cookie-secret", opCookieSecret, SeverityError,
			"missing setting: cookie-secret or cookie-secret-file",
			"set OAUTH2_PROXY_COOKIE_SECRET to a random 16, 24 or 32-byte value, or configure a secret file")}
	}
	if secret == "" {
		path := resolvePath(env, secretFile)
		data, err := os.ReadFile(path)
		if err != nil {
			return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/cookie-secret", opCookieSecretFile, SeverityError,
				"could not read cookie secret file: "+secretFile,
				"make OAUTH2_PROXY_COOKIE_SECRET_FILE point at a readable file")}
		}
		secret = string(data)
		if n := len(opSecretBytes(secret)); n != 16 && n != 24 && n != 32 {
			return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/cookie-secret", opCookieSecretFile, SeverityError,
				fmt.Sprintf("cookie_secret from file must be 16, 24, or 32 bytes to create an AES cipher, but is %d bytes", n),
				"store a 16, 24 or 32-byte secret (or its base64url encoding) in the file")}
		}
		return nil
	}
	if n := len(opSecretBytes(secret)); n != 16 && n != 24 && n != 32 {
		return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/cookie-secret", opCookieSecret, SeverityError,
			fmt.Sprintf("cookie_secret must be 16, 24, or 32 bytes to create an AES cipher, but is %d bytes", n),
			"use a random 16, 24 or 32-byte value (or its base64url encoding)")}
	}
	return nil
}

func opDuration(env Env, key string, def time.Duration, ruleID string, findings *[]Finding) time.Duration {
	raw, ok := opLookup(env, key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		*findings = append(*findings, newOAuth2ProxyFinding(env, ruleID, key, SeverityError,
			key+" is not a valid duration: "+raw,
			"use a Go duration such as 168h or 15m"))
		return def
	}
	return d
}

func checkOPCookie(env Env) []Finding {
	var findings []Finding
	expire := opDuration(env, opCookieExpire, 168*time.Hour, "oauth2-proxy/cookie", &findings)
	refresh := opDuration(env, opCookieRefresh, 0, "oauth2-proxy/cookie", &findings)
	if expire != 0 && refresh >= expire {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/cookie", opCookieRefresh, SeverityError,
			fmt.Sprintf("cookie_refresh (%q) must be less than cookie_expire (%q)", refresh.String(), expire.String()),
			"lower OAUTH2_PROXY_COOKIE_REFRESH or raise OAUTH2_PROXY_COOKIE_EXPIRE"))
	}
	if sameSite, ok := opLookup(env, opCookieSameSite); ok {
		switch sameSite {
		case "", "none", "lax", "strict":
		default:
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/cookie", opCookieSameSite, SeverityError,
				fmt.Sprintf("cookie_samesite (%q) must be one of ['', 'lax', 'strict', 'none']", sameSite),
				"set OAUTH2_PROXY_COOKIE_SAMESITE to lax, strict, none, or leave it empty"))
		}
	}
	name := "_oauth2_proxy"
	if raw, ok := opLookup(env, opCookieName); ok {
		name = raw
	}
	cookie := &http.Cookie{Name: name}
	if cookie.String() == "" {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/cookie", opCookieName, SeverityError,
			fmt.Sprintf("invalid cookie name: %q", name),
			"use a cookie name with valid HTTP token characters"))
	}
	if len(name) > 256 {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/cookie", opCookieName, SeverityError,
			fmt.Sprintf("cookie name should be under 256 characters: cookie name is %d characters", len(name)),
			"shorten OAUTH2_PROXY_COOKIE_NAME"))
	}
	return findings
}

func checkOPEmailValidation(env Env) []Finding {
	domains, hasDomains := opLookup(env, opEmailDomains)
	if hasDomains && len(opSplitList(domains)) > 0 {
		return nil
	}
	if _, ok := opLookup(env, opAuthEmailsFile); ok {
		return nil
	}
	if _, ok := opLookup(env, opHtpasswdFile); ok {
		return nil
	}
	return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/email-validation", opEmailDomains, SeverityError,
		"missing setting for email validation: email-domain or authenticated-emails-file required",
		"set OAUTH2_PROXY_EMAIL_DOMAINS=* to authorize all email addresses, or set an allowlist file")}
}

func opProviderName(env Env) string {
	if raw, ok := opLookup(env, opProvider); ok {
		return raw
	}
	return "google"
}

func checkOPClientCredentials(env Env) []Finding {
	var findings []Finding
	provider := opProviderName(env)
	if _, ok := opLookup(env, opClientID); !ok {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/client-credentials", opClientID, SeverityError,
			"provider missing setting: client-id",
			"set OAUTH2_PROXY_CLIENT_ID to the OAuth client id"))
	}
	requiresSecret := true
	if provider == "login.gov" {
		requiresSecret = false
	}
	if provider == "entra-id" && opBool(env, opEntraFederatedTokenAuth, false) {
		requiresSecret = false
	}
	if !requiresSecret {
		return findings
	}
	_, hasSecret := opLookup(env, opClientSecret)
	secretFile, hasFile := opLookup(env, opClientSecretFile)
	if !hasSecret && !hasFile {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/client-credentials", opClientSecret, SeverityError,
			"missing setting: client-secret or client-secret-file",
			"set OAUTH2_PROXY_CLIENT_SECRET or OAUTH2_PROXY_CLIENT_SECRET_FILE"))
		return findings
	}
	if !hasSecret && hasFile {
		if _, err := os.ReadFile(resolvePath(env, secretFile)); err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/client-credentials", opClientSecretFile, SeverityError,
				"could not read client secret file: "+secretFile,
				"make OAUTH2_PROXY_CLIENT_SECRET_FILE point at a readable file"))
		}
	}
	return findings
}

var opSupportedProviders = map[string]bool{
	"adfs": true, "azure": true, "bitbucket": true, "cidaas": true,
	"digitalocean": true, "entra-id": true, "facebook": true, "github": true,
	"gitlab": true, "google": true, "keycloak": true, "keycloak-oidc": true,
	"linkedin": true, "login.gov": true, "nextcloud": true, "oidc": true,
	"sourcehut": true,
}

var opSupportedSigningAlgs = map[string]bool{
	"EdDSA": true, "HS256": true, "HS384": true, "HS512": true,
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
}

var opOIDCProviders = map[string]bool{
	"oidc": true, "adfs": true, "azure": true, "cidaas": true,
	"gitlab": true, "keycloak-oidc": true, "entra-id": true,
}

func checkOPProvider(env Env) []Finding {
	var findings []Finding
	provider := opProviderName(env)
	if !opSupportedProviders[provider] {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opProvider, SeverityError,
			fmt.Sprintf("unknown provider type %q", provider),
			"set OAUTH2_PROXY_PROVIDER to a supported provider such as google, github, oidc or keycloak-oidc"))
	}
	if opOIDCProviders[provider] {
		issuer, _ := opLookup(env, opOIDCIssuerURL)
		skipDiscovery := opBool(env, opSkipOIDCDiscovery, false)
		if issuer == "" && !skipDiscovery {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opOIDCIssuerURL, SeverityError,
				fmt.Sprintf("provider %q requires an OIDC issuer URL when discovery is enabled", provider),
				"set OAUTH2_PROXY_OIDC_ISSUER_URL to the provider issuer URL"))
		}
		if skipDiscovery {
			login, _ := opLookup(env, opLoginURL)
			redeem, _ := opLookup(env, opRedeemURL)
			if login == "" || redeem == "" {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opLoginURL, SeverityError,
					fmt.Sprintf("provider %q with OAUTH2_PROXY_SKIP_OIDC_DISCOVERY=true needs login and redeem URLs", provider),
					"set OAUTH2_PROXY_LOGIN_URL and OAUTH2_PROXY_REDEEM_URL"))
			}
		}
	}
	if raw, ok := opLookup(env, opOIDCEnabledSigningAlgs); ok {
		for _, alg := range opSplitList(raw) {
			if !opSupportedSigningAlgs[alg] {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opOIDCEnabledSigningAlgs, SeverityError,
					fmt.Sprintf("provider has invalid EnabledSigningAlgs entry %q", alg),
					"use supported JOSE algorithms such as RS256, ES256 or EdDSA"))
			}
		}
	}
	if provider == "entra-id" && opBool(env, opEntraFederatedTokenAuth, false) {
		tokenFile, ok := opLookup(env, opEntraFederatedTokenFilePath)
		if !ok {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opEntraFederatedTokenFilePath, SeverityError,
				"entra federated token authentication is enabled, but AZURE_FEDERATED_TOKEN_FILE variable is not set",
				"set AZURE_FEDERATED_TOKEN_FILE to the workload identity token path"))
		} else if _, err := os.Stat(resolvePath(env, tokenFile)); err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opEntraFederatedTokenFilePath, SeverityError,
				"could not read entra federated token file",
				"make AZURE_FEDERATED_TOKEN_FILE point at the mounted token file"))
		}
	}
	if provider == "google" {
		_, hasAdminEmail := opLookup(env, opGoogleAdminEmail)
		_, hasSAJSON := opLookup(env, opGoogleSAJSON)
		useADC := opBool(env, opGoogleUseADC, false)
		if hasAdminEmail || hasSAJSON || useADC {
			if !hasAdminEmail {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opGoogleAdminEmail, SeverityError,
					"missing setting: google-admin-email",
					"set OAUTH2_PROXY_GOOGLE_ADMIN_EMAIL to the admin to impersonate"))
			}
			saJSON, _ := opLookup(env, opGoogleSAJSON)
			if !useADC {
				if !hasSAJSON {
					findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opGoogleSAJSON, SeverityError,
						"missing setting: google-service-account-json or google-use-application-default-credentials",
						"set a service account JSON file or enable application default credentials"))
				} else if _, err := os.Stat(resolvePath(env, saJSON)); err != nil {
					findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opGoogleSAJSON, SeverityError,
						"Google credentials file not found: "+saJSON,
						"make OAUTH2_PROXY_GOOGLE_SERVICE_ACCOUNT_JSON point at the credentials file"))
				}
			} else if hasSAJSON {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/provider", opGoogleSAJSON, SeverityError,
					"invalid setting: can't use both google-service-account-json and google-use-application-default-credentials",
					"choose one of the two credential sources"))
			}
		}
	}
	return findings
}

func checkOPRedirectURL(env Env) []Finding {
	var findings []Finding
	raw, ok := opLookup(env, opRedirectURL)
	if ok {
		if _, err := url.Parse(raw); err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/redirect-url", opRedirectURL, SeverityError,
				fmt.Sprintf("error parsing redirect-url=%q %s", raw, err),
				"set OAUTH2_PROXY_REDIRECT_URL to a valid callback URL such as https://proxy.example.com/oauth2/callback"))
		}
	}
	if !ok && !opBool(env, opCookieSecure, true) && !opBool(env, opReverseProxy, false) {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/redirect-url", opRedirectURL, SeverityWarning,
			"no explicit redirect URL: redirects will default to insecure HTTP",
			"set OAUTH2_PROXY_REDIRECT_URL or enable OAUTH2_PROXY_COOKIE_SECURE"))
	}
	return findings
}

func checkOPUpstreams(env Env) []Finding {
	raw, ok := opLookup(env, opUpstreams)
	if !ok {
		return nil
	}
	var findings []Finding
	for _, entry := range opSplitList(raw) {
		u, err := url.Parse(entry)
		if err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/upstreams", opUpstreams, SeverityError,
				fmt.Sprintf("could not parse upstream %q: %v", entry, err),
				"use an absolute upstream URL such as http://127.0.0.1:8080"))
			continue
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "file", "unix", "static":
		default:
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/upstreams", opUpstreams, SeverityError,
				fmt.Sprintf("upstream %q has invalid scheme: %q", entry, u.Scheme),
				"use http, https, file, unix or static upstream URLs"))
		}
	}
	return findings
}

func checkOPTrustedIPs(env Env) []Finding {
	var findings []Finding
	var trusted []string
	for _, spec := range []struct {
		key  string
		dest *[]string
	}{
		{opTrustedIPs, &trusted},
		{opTrustedProxyIPs, nil},
	} {
		raw, ok := opLookup(env, spec.key)
		if !ok {
			continue
		}
		for _, entry := range opSplitList(raw) {
			if net.ParseIP(entry) == nil {
				if _, _, err := net.ParseCIDR(entry); err != nil {
					findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/trusted-ips", spec.key, SeverityError,
						fmt.Sprintf("%s entry (%s) could not be recognized", spec.key, entry),
						"use IP addresses or CIDR ranges separated by commas"))
					continue
				}
			}
			if spec.dest != nil {
				*spec.dest = append(*spec.dest, entry)
			}
		}
	}
	if len(trusted) > 0 && opBool(env, opReverseProxy, false) {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/trusted-ips", opTrustedIPs, SeverityWarning,
			"trusted-ip bypasses authentication; when using it with reverse-proxy, configure trusted-proxy-ip and ensure the proxy overwrites the real-client-IP header",
			"remove OAUTH2_PROXY_TRUSTED_IPS or configure OAUTH2_PROXY_TRUSTED_PROXY_IPS for the proxy hop"))
	}
	return findings
}

func checkOPRoutes(env Env) []Finding {
	var findings []Finding
	if raw, ok := opLookup(env, opSkipAuthRoutes); ok {
		for _, route := range opSplitList(raw) {
			regex := route
			if _, after, found := strings.Cut(route, "="); found {
				regex = after
			}
			if _, err := regexp.Compile(regex); err != nil {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/routes", opSkipAuthRoutes, SeverityError,
					fmt.Sprintf("error compiling regex /%s/: %v", regex, err),
					"fix the regular expression in the skip-auth-route entry"))
			}
		}
	}
	for _, key := range []string{opSkipAuthRegex, opAPIRoutes} {
		raw, ok := opLookup(env, key)
		if !ok {
			continue
		}
		for _, regex := range opSplitList(raw) {
			if _, err := regexp.Compile(regex); err != nil {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/routes", key, SeverityError,
					fmt.Sprintf("error compiling regex /%s/: %v", regex, err),
					"fix the regular expression in "+key))
			}
		}
	}
	return findings
}

var opCipherSuiteNames = func() map[string]bool {
	names := map[string]bool{}
	for _, cs := range tls.CipherSuites() {
		names[cs.Name] = true
	}
	for _, cs := range tls.InsecureCipherSuites() {
		names[cs.Name] = true
	}
	return names
}()

func checkOPTLS(env Env) []Finding {
	var findings []Finding
	checkPair := func(certKey, keyKey string) bool {
		cert, hasCert := opLookup(env, certKey)
		key, hasKey := opLookup(env, keyKey)
		if !hasCert && !hasKey {
			return false
		}
		if !hasCert || !hasKey {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", certKey, SeverityError,
				fmt.Sprintf("%s and %s must be set together", certKey, keyKey),
				"set both the TLS certificate file and TLS key file, or neither"))
			return true
		}
		certData, err := os.ReadFile(resolvePath(env, cert))
		if err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", certKey, SeverityError,
				"could not read TLS certificate file: "+cert,
				"make "+certKey+" point at a readable certificate file"))
		}
		keyData, err := os.ReadFile(resolvePath(env, key))
		if err != nil {
			findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", keyKey, SeverityError,
				"could not read TLS key file: "+key,
				"make "+keyKey+" point at a readable key file"))
		}
		if certData != nil && keyData != nil {
			if _, err := tls.X509KeyPair(certData, keyData); err != nil {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", certKey, SeverityError,
					"could not parse certificate data: "+err.Error(),
					"replace the certificate and key with a matching pair"))
			}
		}
		return true
	}

	appTLS := checkPair(opTLSCertFile, opTLSKeyFile)
	if appTLS {
		if minVersion, ok := opLookup(env, opTLSMinVersion); ok {
			if minVersion != "TLS1.2" && minVersion != "TLS1.3" {
				findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", opTLSMinVersion, SeverityError,
					"unknown TLS MinVersion config provided: "+minVersion,
					"set OAUTH2_PROXY_TLS_MIN_VERSION to TLS1.2 or TLS1.3"))
			}
		}
		if raw, ok := opLookup(env, opTLSCipherSuites); ok {
			for _, name := range opSplitList(raw) {
				if !opCipherSuiteNames[name] {
					findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", opTLSCipherSuites, SeverityError,
						fmt.Sprintf("unknown TLS cipher suite name specified %q", name),
						"use a cipher suite name from Go's crypto/tls package"))
				}
			}
		}
	}

	metricsTLS := checkPair(opMetricsTLSCert, opMetricsTLSKey)
	if secureAddr, ok := opLookup(env, opMetricsSecure); ok && secureAddr != "-" && !metricsTLS {
		findings = append(findings, newOAuth2ProxyFinding(env, "oauth2-proxy/tls", opMetricsSecure, SeverityError,
			"metrics secure address is set but no TLS certificate and key are configured: no TLS config provided",
			"set both metrics TLS files, or leave OAUTH2_PROXY_METRICS_SECURE_ADDRESS empty"))
	}
	return findings
}

func checkOPSessionCookie(env Env) []Finding {
	if !opBool(env, opSessionMinimal, false) {
		return nil
	}
	var tmp []Finding
	refresh := opDuration(env, opCookieRefresh, 0, "oauth2-proxy/cookie", &tmp)
	if refresh != 0 {
		return []Finding{newOAuth2ProxyFinding(env, "oauth2-proxy/session-cookie", opSessionMinimal, SeverityError,
			"cookie_refresh > 0 requires oauth tokens in sessions. session_cookie_minimal cannot be set",
			"set OAUTH2_PROXY_COOKIE_REFRESH=0 or disable OAUTH2_PROXY_SESSION_COOKIE_MINIMAL")}
	}
	return nil
}
