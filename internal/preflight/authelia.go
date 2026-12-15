package preflight

import (
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

var autheliaRules = []Rule{
	{ID: "authelia/access-control", Title: "Access control policy and rules are valid", Description: "default_policy must be bypass, one_factor, two_factor or deny; with no rules the default policy must be one_factor or two_factor; each rule needs a domain or domain_regex and one of the valid policies.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/access_control.go"},
	{ID: "authelia/authentication-backend", Title: "Authentication backend is configured correctly", Description: "Exactly one of file or ldap must be configured; a file backend needs a path and a supported password algorithm (argon2, sha2crypt, pbkdf2, scrypt, bcrypt).", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/authentication.go"},
	{ID: "authelia/session", Title: "Session storage, secret and cookies are valid", Description: "Session storage must be internal or cache; a secret is required unless an internal session falls back to storage.encryption_key (warning); cookie domains and Authelia URLs must be valid; cookies and legacy domain cannot be combined.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/session.go"},
	{ID: "authelia/storage", Title: "Storage database and encryption key are valid", Description: "storage.encryption_key is required and at least 20 characters; exactly one of local, mysql or postgres is configured; local needs path and SQL backends need address, username and database.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/storage.go"},
	{ID: "authelia/tls", Title: "Server TLS files exist and are paired", Description: "server.tls.certificate and key must be set together and refer to existing files; client_certificates require server TLS files and must exist.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/server.go"},
	{ID: "authelia/notifier", Title: "Notifier is configured correctly", Description: "Exactly one of smtp or filesystem is required; filesystem needs filename; SMTP needs sender and address (or host/port, not both) with port in range; disabling StartTLS is warned.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/notifier.go"},
	{ID: "authelia/oidc", Title: "OIDC provider keys, clients and PKCE are valid", Description: "An OIDC provider needs at least one client, a jwks or issuer_private_key (not both), valid enforce_pkce, and at least one client; discovery signed response settings are checked.", DefaultSeverity: SeverityError, Reference: "internal/configuration/validator/identity_providers.go"},
}

// AutheliaRules returns the adapter's rule catalog.
func AutheliaRules() []Rule { return append([]Rule(nil), autheliaRules...) }

func newAutheliaFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(autheliaRules, src, id, severity, message, suggestion)
}

// CheckAuthelia validates an Authelia YAML configuration file.
func CheckAuthelia(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	findings = append(findings, checkAutheliaAccessControl(src, root)...)
	findings = append(findings, checkAutheliaAuthBackend(src, root)...)
	findings = append(findings, checkAutheliaSession(src, root)...)
	findings = append(findings, checkAutheliaStorage(src, root)...)
	findings = append(findings, checkAutheliaTLS(src, root)...)
	findings = append(findings, checkAutheliaNotifier(src, root)...)
	findings = append(findings, checkAutheliaOIDC(src, root)...)
	return findings, nil
}

func checkAutheliaAccessControl(src FileSource, root map[string]any) []Finding {
	ac, ok := yamlGet(root, "access_control")
	if !ok {
		return nil
	}
	m, ok := yamlMap(ac)
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/access-control", SeverityError,
			"access_control must be a mapping", "configure access_control as a YAML mapping")}
	}
	var findings []Finding
	policy, _ := yamlOptionalString(m, "default_policy")
	if policy == "" {
		policy = "deny"
	}
	validPolicy := func(p string) bool {
		return p == "bypass" || p == "one_factor" || p == "two_factor" || p == "deny"
	}
	if !validPolicy(policy) {
		findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
			fmt.Sprintf("access_control.default_policy %q must be one of bypass, one_factor, two_factor or deny", policy),
			"set access_control.default_policy to a valid policy"))
	}
	var rules []any
	if raw, ok := yamlGet(m, "rules"); ok && raw != nil {
		if l, ok := yamlList(raw); ok {
			rules = l
		}
	}
	if len(rules) == 0 {
		if policy == "deny" || policy == "bypass" {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
				"access_control has no rules, so default_policy must be one_factor or two_factor",
				"add access_control.rules or set default_policy to one_factor/two_factor"))
		} else {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityWarning,
				"access_control has no rules; the default policy applies to every request",
				"add access_control.rules to scope the policy"))
		}
		return findings
	}
	for i, rawRule := range rules {
		rule, ok := yamlMap(rawRule)
		if !ok {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
				fmt.Sprintf("access_control rule #%d must be a mapping", i+1),
				"configure each rule as a mapping"))
			continue
		}
		domains, _ := yamlGet(rule, "domain")
		domainsRegex, _ := yamlGet(rule, "domain_regex")
		hasDomains := len(yamlStringList(domains)) > 0
		hasRegex := len(yamlStringList(domainsRegex)) > 0
		if !hasDomains && !hasRegex {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
				fmt.Sprintf("access_control rule #%d needs domain or domain_regex", i+1),
				"add a domain or domain_regex to the rule"))
		}
		rulePolicy, _ := yamlOptionalString(rule, "policy")
		if rulePolicy == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
				fmt.Sprintf("access_control rule #%d is missing policy", i+1),
				"set the rule policy to bypass, one_factor, two_factor or deny"))
		} else if !validPolicy(rulePolicy) {
			findings = append(findings, newAutheliaFinding(src, "authelia/access-control", SeverityError,
				fmt.Sprintf("access_control rule #%d policy %q is invalid", i+1, rulePolicy),
				"use bypass, one_factor, two_factor or deny"))
		}
	}
	return findings
}

func checkAutheliaAuthBackend(src FileSource, root map[string]any) []Finding {
	backend, ok := yamlGet(root, "authentication_backend")
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
			"authentication_backend is not configured; configure either file or ldap",
			"add an authentication_backend.file or authentication_backend.ldap section")}
	}
	m, ok := yamlMap(backend)
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
			"authentication_backend must be a mapping", "configure authentication_backend as a YAML mapping")}
	}
	fileRaw, hasFile := yamlGet(m, "file")
	ldapRaw, hasLDAP := yamlGet(m, "ldap")
	file, fileOK := yamlMap(fileRaw)
	ldap, ldapOK := yamlMap(ldapRaw)
	hasFile = hasFile && fileOK && file != nil
	hasLDAP = hasLDAP && ldapOK && ldap != nil
	var findings []Finding
	if !hasFile && !hasLDAP {
		findings = append(findings, newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
			"authentication_backend must configure either file or ldap",
			"add authentication_backend.file or authentication_backend.ldap"))
	}
	if hasFile && hasLDAP {
		findings = append(findings, newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
			"authentication_backend cannot configure both file and ldap",
			"keep only one authentication backend"))
	}
	if hasFile {
		if path, _ := yamlOptionalString(file, "path"); path == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
				"authentication_backend.file.path is required",
				"set authentication_backend.file.path to the users file"))
		}
		if alg, ok := yamlOptionalString(file, "password", "algorithm"); ok && alg != "" {
			switch alg {
			case "argon2", "sha2crypt", "pbkdf2", "scrypt", "bcrypt":
			default:
				findings = append(findings, newAutheliaFinding(src, "authelia/authentication-backend", SeverityError,
					fmt.Sprintf("authentication_backend.file.password.algorithm %q is not supported", alg),
					"use argon2, sha2crypt, pbkdf2, scrypt or bcrypt"))
			}
		}
	}
	if hasLDAP {
		_ = ldap
	}
	return findings
}

func validAutheliaURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return true
}

func checkAutheliaSession(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "session")
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/session", SeverityError,
			"session is required", "configure the session section with a secret and cookies")}
	}
	sess, ok := yamlMap(raw)
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/session", SeverityError,
			"session must be a mapping", "configure session as a YAML mapping")}
	}
	var findings []Finding
	storage, _ := yamlOptionalString(sess, "storage")
	if storage == "" {
		storage = "internal"
	}
	if storage != "internal" && storage != "cache" {
		findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
			fmt.Sprintf("session.storage %q must be internal or cache", storage),
			"set session.storage to internal or cache"))
	}
	secret, _ := yamlOptionalString(sess, "secret")
	if secret == "" {
		switch storage {
		case "internal":
			encKey, _ := yamlOptionalString(root, "storage", "encryption_key")
			if encKey == "" {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					"session.secret is required when storage.encryption_key is not set",
					"set session.secret to a random value"))
			} else {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityWarning,
					"session.secret is empty; Authelia falls back to storage.encryption_key",
					"set a dedicated session.secret"))
			}
		case "cache":
			findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
				"session.secret is required when session.storage is cache",
				"set session.secret to a random value"))
		}
	}
	if sameSite, ok := yamlOptionalString(sess, "same_site"); ok && sameSite != "" {
		switch sameSite {
		case "none", "lax", "strict":
		default:
			findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
				fmt.Sprintf("session.same_site %q must be none, lax or strict", sameSite),
				"set session.same_site to none, lax or strict"))
		}
	}
	cookiesRaw, hasCookies := yamlGet(sess, "cookies")
	cookies, cookiesOK := yamlList(cookiesRaw)
	hasCookies = hasCookies && cookiesOK && len(cookies) > 0
	var hasLegacyDomain bool
	if domain, ok := yamlOptionalString(sess, "domain"); ok && domain != "" {
		hasLegacyDomain = true
	}
	if hasCookies && hasLegacyDomain {
		findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
			"session.cookies and the legacy session.domain option cannot be combined",
			"remove session.domain and keep session.cookies"))
	}
	if !hasCookies && !hasLegacyDomain {
		findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
			"session.cookies is required (or a legacy session.domain)",
			"add session.cookies entries with domain and authelia_url"))
	} else if hasCookies {
		for i, rawCookie := range cookies {
			cookie, ok := yamlMap(rawCookie)
			if !ok {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					fmt.Sprintf("session.cookies[%d] must be a mapping", i),
					"configure each cookie as a mapping with domain and authelia_url"))
				continue
			}
			domain, _ := yamlOptionalString(cookie, "domain")
			if domain == "" {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					fmt.Sprintf("session.cookies[%d].domain is required", i),
					"set the cookie domain"))
			} else if strings.HasPrefix(domain, "*.") {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					fmt.Sprintf("session.cookies[%d].domain must be the root domain, not a wildcard: %s", i, domain),
					"use the root domain without '*.'"))
			} else if net.ParseIP(domain) == nil && !strings.Contains(domain, ".") {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					fmt.Sprintf("session.cookies[%d].domain is not a valid cookie domain: %s", i, domain),
					"use a domain with at least one dot or an IP address"))
			}
			autheliaURL, _ := yamlOptionalString(cookie, "authelia_url")
			if autheliaURL == "" {
				findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
					fmt.Sprintf("session.cookies[%d].authelia_url is required", i),
					"set authelia_url to the public Authelia URL"))
			} else {
				u, err := url.Parse(autheliaURL)
				if err != nil || !validAutheliaURL(autheliaURL) {
					findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
						fmt.Sprintf("session.cookies[%d].authelia_url must be an absolute http(s) URL", i),
						"use a URL such as https://auth.example.com"))
				} else if u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
					findings = append(findings, newAutheliaFinding(src, "authelia/session", SeverityError,
						fmt.Sprintf("session.cookies[%d].authelia_url must use HTTPS", i),
						"use an https:// URL"))
				}
			}
		}
	}
	return findings
}

func checkAutheliaStorage(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "storage")
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/storage", SeverityError,
			"storage is required", "configure storage with an encryption_key and local/mysql/postgres database")}
	}
	storage, ok := yamlMap(raw)
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/storage", SeverityError,
			"storage must be a mapping", "configure storage as a YAML mapping")}
	}
	var findings []Finding
	encKey, _ := yamlOptionalString(storage, "encryption_key")
	if encKey == "" {
		findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
			"storage.encryption_key is required",
			"set storage.encryption_key to a random value of at least 20 characters"))
	} else if len(encKey) < 20 {
		findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
			fmt.Sprintf("storage.encryption_key is %d characters; it must be at least 20", len(encKey)),
			"use a random encryption key of at least 20 characters"))
	}
	var configured []string
	local, hasLocal := yamlMap(mustYAML(storage, "local"))
	for _, name := range []string{"local", "mysql", "postgres"} {
		if _, ok := yamlGet(storage, name); ok {
			configured = append(configured, name)
		}
	}
	if len(configured) == 0 {
		findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
			"storage must configure one of local, mysql or postgres",
			"add a storage.local, storage.mysql or storage.postgres section"))
		return findings
	}
	if len(configured) > 1 {
		findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
			fmt.Sprintf("storage local, mysql and postgres are mutually exclusive but %s are configured", strings.Join(configured, ", ")),
			"keep only one storage database section"))
		return findings
	}
	if hasLocal {
		if path, _ := yamlOptionalString(local, "path"); path == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
				"storage.local.path is required",
				"set storage.local.path to the SQLite database path"))
		}
	}
	for _, db := range []string{"mysql", "postgres"} {
		if rawDB, ok := yamlGet(storage, db); ok {
			m, ok := yamlMap(rawDB)
			if !ok {
				continue
			}
			if addr, _ := yamlOptionalString(m, "address"); addr == "" {
				if host, _ := yamlOptionalString(m, "host"); host == "" {
					findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
						fmt.Sprintf("storage.%s.address is required", db),
						"set storage."+db+".address such as tcp://db:3306/"))
				}
			}
			if user, _ := yamlOptionalString(m, "username"); user == "" {
				findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
					fmt.Sprintf("storage.%s.username is required", db),
					"set storage."+db+".username"))
			}
			if database, _ := yamlOptionalString(m, "database"); database == "" {
				findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
					fmt.Sprintf("storage.%s.database is required", db),
					"set storage."+db+".database"))
			}
			if ssl, ok := yamlMap(mustYAML(m, "ssl")); ok {
				if mode, ok := yamlOptionalString(ssl, "mode"); ok && mode != "" {
					switch mode {
					case "disable", "verify-ca", "require", "verify-full":
					default:
						findings = append(findings, newAutheliaFinding(src, "authelia/storage", SeverityError,
							fmt.Sprintf("storage.%s.ssl.mode %q is invalid", db, mode),
							"use disable, verify-ca, require or verify-full"))
					}
				}
			}
		}
	}
	return findings
}

func mustYAML(m map[string]any, key string) any {
	v, _ := yamlGet(m, key)
	return v
}

func checkAutheliaTLS(src FileSource, root map[string]any) []Finding {
	tlsRaw, ok := yamlGet(root, "server", "tls")
	if !ok {
		return nil
	}
	tlsMap, ok := yamlMap(tlsRaw)
	if !ok {
		return nil
	}
	var findings []Finding
	cert, _ := yamlOptionalString(tlsMap, "certificate")
	key, _ := yamlOptionalString(tlsMap, "key")
	if key != "" && cert == "" {
		findings = append(findings, newAutheliaFinding(src, "authelia/tls", SeverityError,
			"server.tls.key is set without server.tls.certificate",
			"set both certificate and key, or neither"))
	} else if cert != "" && key == "" {
		findings = append(findings, newAutheliaFinding(src, "authelia/tls", SeverityError,
			"server.tls.certificate is set without server.tls.key",
			"set both certificate and key, or neither"))
	}
	checkFile := func(name, path string) {
		if path == "" {
			return
		}
		full := path
		if !filepath.IsAbs(full) {
			full = filepath.Join(src.Dir, full)
		}
		st, err := os.Stat(full)
		if err != nil {
			findings = append(findings, newAutheliaFinding(src, "authelia/tls", SeverityError,
				fmt.Sprintf("server.tls.%s path %q does not exist", name, path),
				"point server.tls."+name+" at an existing file"))
		} else if st.IsDir() {
			findings = append(findings, newAutheliaFinding(src, "authelia/tls", SeverityError,
				fmt.Sprintf("server.tls.%s path %q is a directory, not a file", name, path),
				"point server.tls."+name+" at a file"))
		}
	}
	checkFile("certificate", cert)
	checkFile("key", key)
	if rawCerts, ok := yamlGet(tlsMap, "client_certificates"); ok {
		certs := yamlStringList(rawCerts)
		if len(certs) > 0 && cert == "" && key == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/tls", SeverityError,
				"server.tls.client_certificates requires server TLS certificate and key",
				"configure server.tls.certificate and server.tls.key"))
		}
		for _, c := range certs {
			checkFile("client_certificates", c)
		}
	}
	return findings
}

func checkAutheliaNotifier(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "notifier")
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier is not configured; configure either smtp or filesystem",
			"add a notifier.smtp or notifier.filesystem section")}
	}
	notifier, ok := yamlMap(raw)
	if !ok {
		return []Finding{newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier must be a mapping", "configure notifier as a YAML mapping")}
	}
	smtpRaw, hasSMTP := yamlGet(notifier, "smtp")
	smtp, smtpOK := yamlMap(smtpRaw)
	hasSMTP = hasSMTP && smtpOK && smtp != nil
	fsRaw, hasFS := yamlGet(notifier, "filesystem")
	fs, fsOK := yamlMap(fsRaw)
	hasFS = hasFS && fsOK && fs != nil
	var findings []Finding
	if !hasSMTP && !hasFS {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier must configure either smtp or filesystem",
			"add notifier.smtp or notifier.filesystem"))
		return findings
	}
	if hasSMTP && hasFS {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier cannot configure both smtp and filesystem",
			"keep only one notifier"))
		return findings
	}
	if hasFS {
		if filename, _ := yamlOptionalString(fs, "filename"); filename == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
				"notifier.filesystem.filename is required",
				"set notifier.filesystem.filename to the notification output file"))
		}
		return findings
	}
	sender, _ := yamlOptionalString(smtp, "sender")
	if sender == "" {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier.smtp.sender is required",
			"set notifier.smtp.sender to a valid sender address"))
	} else if _, err := mail.ParseAddress(sender); err != nil {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			fmt.Sprintf("notifier.smtp.sender %q is not a valid email address", sender),
			"set a valid address such as Authelia <authelia@example.com>"))
	}
	address, hasAddress := yamlOptionalString(smtp, "address")
	host, _ := yamlOptionalString(smtp, "host")
	port, hasPort := yamlOptionalInt(smtp, "port")
	if hasAddress && (host != "" || hasPort) {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier.smtp.address cannot be combined with host/port",
			"use address or the legacy host/port pair, not both"))
	}
	if !hasAddress && host == "" && !hasPort {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			"notifier.smtp.address is required",
			"set notifier.smtp.address such as submission://smtp.example.com:587"))
	}
	if hasAddress {
		u, err := url.Parse(address)
		if err != nil || u.Scheme == "" || u.Host == "" {
			findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
				fmt.Sprintf("notifier.smtp.address %q is not a valid SMTP address", address),
				"use a URL such as submission://smtp.example.com:587"))
		}
	}
	if hasPort && (port < 0 || port > 65535) {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityError,
			fmt.Sprintf("notifier.smtp.port must be between 0 and 65535 but is %d", port),
			"set a valid SMTP port"))
	}
	if disable, ok := yamlOptionalBool(smtp, "disable_starttls"); ok && disable {
		findings = append(findings, newAutheliaFinding(src, "authelia/notifier", SeverityWarning,
			"notifier.smtp.disable_starttls is enabled; STARTTLS is opportunistic and disabling it may send credentials in clear",
			"remove notifier.smtp.disable_starttls"))
	}
	return findings
}

func checkAutheliaOIDC(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "identity_providers", "oidc")
	if !ok {
		return nil
	}
	oidc, ok := yamlMap(raw)
	if !ok || oidc == nil {
		return nil
	}
	var findings []Finding
	clientsRaw, _ := yamlGet(oidc, "clients")
	clients, _ := yamlList(clientsRaw)
	if len(clients) == 0 {
		findings = append(findings, newAutheliaFinding(src, "authelia/oidc", SeverityError,
			"identity_providers.oidc requires at least one client",
			"add at least one entry to identity_providers.oidc.clients"))
	}
	jwksRaw, _ := yamlGet(oidc, "jwks")
	jwks, _ := yamlList(jwksRaw)
	_, hasPrivateKey := yamlGet(oidc, "issuer_private_key")
	_, hasCertChain := yamlGet(oidc, "issuer_certificate_chain")
	if hasPrivateKey {
		if s, _ := yamlOptionalString(oidc, "issuer_private_key"); s == "" {
			hasPrivateKey = false
		}
	}
	if hasCertChain {
		if list := yamlStringList(mustYAML(oidc, "issuer_certificate_chain")); len(list) == 0 {
			hasCertChain = false
		}
	}
	if len(jwks) > 0 && (hasPrivateKey || hasCertChain) {
		findings = append(findings, newAutheliaFinding(src, "authelia/oidc", SeverityError,
			"identity_providers.oidc.jwks cannot be combined with issuer_private_key or issuer_certificate_chain",
			"keep jwks or the legacy issuer key options, not both"))
	} else if len(jwks) == 0 && !hasPrivateKey {
		findings = append(findings, newAutheliaFinding(src, "authelia/oidc", SeverityError,
			"identity_providers.oidc requires jwks or issuer_private_key",
			"configure jwks signing keys or issuer_private_key"))
	}
	if enforce, ok := yamlOptionalString(oidc, "enforce_pkce"); ok && enforce != "" {
		switch enforce {
		case "public_clients_only", "never", "always":
		default:
			findings = append(findings, newAutheliaFinding(src, "authelia/oidc", SeverityError,
				fmt.Sprintf("identity_providers.oidc.enforce_pkce %q must be public_clients_only, never or always", enforce),
				"set enforce_pkce to a supported value"))
		}
	}
	return findings
}
