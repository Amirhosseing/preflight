package preflight

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	kcDB                 = "KC_DB"
	kcDBURL              = "KC_DB_URL"
	kcDBURLHost          = "KC_DB_URL_HOST"
	kcDBURLDatabase      = "KC_DB_URL_DATABASE"
	kcDBTLSMode          = "KC_DB_TLS_MODE"
	kcDBTLSTrustStore    = "KC_DB_TLS_TRUST_STORE_FILE"
	kcHttpsCertFile      = "KC_HTTPS_CERTIFICATE_FILE"
	kcHttpsKeyFile       = "KC_HTTPS_CERTIFICATE_KEY_FILE"
	kcHttpsKeyStoreFile  = "KC_HTTPS_KEY_STORE_FILE"
	kcHttpsKeyStorePass  = "KC_HTTPS_KEY_STORE_PASSWORD"
	kcHttpsClientAuth    = "KC_HTTPS_CLIENT_AUTH"
	kcHttpsPort          = "KC_HTTPS_PORT"
	kcHttpPort           = "KC_HTTP_PORT"
	kcHttpEnabled        = "KC_HTTP_ENABLED"
	kcHttpRelativePath   = "KC_HTTP_RELATIVE_PATH"
	kcHostname           = "KC_HOSTNAME"
	kcHostnameAdmin      = "KC_HOSTNAME_ADMIN"
	kcHostnameDynamic    = "KC_HOSTNAME_BACKCHANNEL_DYNAMIC"
	kcHostnameStrict     = "KC_HOSTNAME_STRICT"
	kcProxyHeaders       = "KC_PROXY_HEADERS"
	kcProxyProtocol      = "KC_PROXY_PROTOCOL_ENABLED"
	kcProxyTrustedAddrs  = "KC_PROXY_TRUSTED_ADDRESSES"
	kcLogLevel           = "KC_LOG_LEVEL"
	kcLogConsoleLevel    = "KC_LOG_CONSOLE_LEVEL"
	kcLogFileLevel       = "KC_LOG_FILE_LEVEL"
	kcLogSyslogLevel     = "KC_LOG_SYSLOG_LEVEL"
	kcLogSyslogType      = "KC_LOG_SYSLOG_TYPE"
	kcLogSyslogProtocol  = "KC_LOG_SYSLOG_PROTOCOL"
	kcBootstrapUser      = "KC_BOOTSTRAP_ADMIN_USERNAME"
	kcBootstrapPass      = "KC_BOOTSTRAP_ADMIN_PASSWORD"
	kcBootstrapUsername  = "KEYCLOAK_ADMIN"
	kcBootstrapPassword  = "KEYCLOAK_ADMIN_PASSWORD"
	kcHostnameURL        = "KC_HOSTNAME_URL"
	kcHostnamePath       = "KC_HOSTNAME_PATH"
	kcHostnamePort       = "KC_HOSTNAME_PORT"
	kcHostnameBackchan   = "KC_HOSTNAME_STRICT_BACKCHANNEL"
	kcHostnameStrictHTTP = "KC_HOSTNAME_STRICT_HTTPS"
	kcProxyLegacy        = "KC_PROXY"
)

var keycloakRules = []Rule{
	{ID: "keycloak/db", Title: "Database type and JDBC URL are consistent", Description: "KC_DB must be a supported database alias, production databases need KC_DB_URL or KC_DB_URL_HOST, and a JDBC URL should use the prefix for the selected database.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api DatabaseOptions; DatabaseTlsMode"},
	{ID: "keycloak/tls", Title: "HTTPS certificate, key and key store settings are usable", Description: "KC_HTTPS_CERTIFICATE_FILE and KC_HTTPS_CERTIFICATE_KEY_FILE must be set together, exist and form a valid key pair; a configured key store must exist; a default 'password' key store password is warned about; HTTPS client auth must be none, request or required.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api HttpOptions"},
	{ID: "keycloak/hostname", Title: "Hostname settings are valid", Description: "KC_HOSTNAME and KC_HOSTNAME_ADMIN must be valid hostnames or full http(s) URLs as appropriate, dynamic backchannel hostnames need a full URL, and removed hostname v1 options are reported.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api HostnameV2Options; HostnameV2PropertyMappers"},
	{ID: "keycloak/proxy", Title: "Proxy settings are valid and not mutually exclusive", Description: "KC_PROXY_HEADERS must be forwarded or xforwarded, proxy protocol cannot be combined with proxy headers, trusted proxy addresses must be IPs, CIDRs or hostnames with optional ports, and the removed KC_PROXY option is reported.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api ProxyOptions; ProxyPropertyMappers"},
	{ID: "keycloak/booleans", Title: "Boolean options parse as booleans", Description: "Known KC_* boolean options must be true or false; invalid values prevent Keycloak from resolving its configuration.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api OptionBuilder boolean options"},
	{ID: "keycloak/logging", Title: "Log levels and syslog options are supported", Description: "Log levels must be one of off, fatal, error, warn, info, debug, trace, all; syslog type must be rfc3164 or rfc5424 and protocol tcp, udp or ssl-tcp.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api LoggingOptions"},
	{ID: "keycloak/bootstrap-admin", Title: "Bootstrap administrator credentials are usable", Description: "KC_BOOTSTRAP_ADMIN_USERNAME and KC_BOOTSTRAP_ADMIN_PASSWORD must be set together; legacy KEYCLOAK_ADMIN options are reported; weak or default passwords are warned about.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api BootstrapAdminOptions"},
	{ID: "keycloak/db-tls", Title: "Database TLS options are valid", Description: "KC_DB_TLS_MODE must be disabled or verify-server, and a configured DB TLS trust store file must be readable.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api DatabaseOptions.DatabaseTlsMode"},
	{ID: "keycloak/ports", Title: "HTTP and HTTPS ports are valid", Description: "KC_HTTP_PORT and KC_HTTPS_PORT must be integer TCP ports between 1 and 65535; KC_HTTP_RELATIVE_PATH must start with '/'.", DefaultSeverity: SeverityError, Reference: "quarkus/config-api HttpOptions"},
}

// KeycloakRules returns the adapter's rule catalog.
func KeycloakRules() []Rule { return append([]Rule(nil), keycloakRules...) }

func newKeycloakFinding(env Env, id, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(keycloakRules, id, env, key, severity, message, suggestion)
}

// CheckKeycloak runs every Keycloak rule over env.
func CheckKeycloak(env Env) []Finding {
	var findings []Finding
	findings = append(findings, checkKCDB(env)...)
	findings = append(findings, checkKCTLS(env)...)
	findings = append(findings, checkKCHostname(env)...)
	findings = append(findings, checkKCProxy(env)...)
	findings = append(findings, checkKCBooleans(env)...)
	findings = append(findings, checkKCLogging(env)...)
	findings = append(findings, checkKCBootstrapAdmin(env)...)
	findings = append(findings, checkKCDBTLS(env)...)
	findings = append(findings, checkKCPorts(env)...)
	return findings
}

var kcSupportedDBs = map[string]string{
	"postgres": "jdbc:postgresql:",
	"mysql":    "jdbc:mysql:",
	"mariadb":  "jdbc:mariadb:",
	"mssql":    "jdbc:sqlserver:",
	"oracle":   "jdbc:oracle:",
}

func checkKCDB(env Env) []Finding {
	db, ok := env.Lookup(kcDB)
	if !ok {
		return nil
	}
	var findings []Finding
	if db == "" {
		return []Finding{newKeycloakFinding(env, "keycloak/db", kcDB, SeverityError,
			"KC_DB is empty; use dev-file, dev-mem, postgres, mysql, mariadb, mssql or oracle",
			"set KC_DB to a supported database alias")}
	}
	if db != "dev-file" && db != "dev-mem" {
		if _, known := kcSupportedDBs[db]; !known {
			findings = append(findings, newKeycloakFinding(env, "keycloak/db", kcDB, SeverityError,
				fmt.Sprintf("KC_DB %q is not a supported database alias", db),
				"use dev-file, dev-mem, postgres, mysql, mariadb, mssql or oracle"))
			return findings
		}
		urlValue, hasURL := env.Lookup(kcDBURL)
		_, hasHost := env.Lookup(kcDBURLHost)
		if (!hasURL || urlValue == "") && (!hasHost || env.Value(kcDBURLHost) == "") {
			findings = append(findings, newKeycloakFinding(env, "keycloak/db", kcDB, SeverityError,
				"KC_DB selects a production database but neither KC_DB_URL nor KC_DB_URL_HOST is set",
				"set KC_DB_URL or KC_DB_URL_HOST (and KC_DB_URL_DATABASE, KC_DB_USERNAME, KC_DB_PASSWORD)"))
		}
		if hasURL && urlValue != "" {
			if prefix, ok := kcSupportedDBs[db]; ok {
				if !strings.HasPrefix(strings.ToLower(urlValue), prefix) {
					findings = append(findings, newKeycloakFinding(env, "keycloak/db", kcDBURL, SeverityError,
						fmt.Sprintf("KC_DB_URL %q does not match KC_DB=%s (expected prefix %s)", urlValue, db, prefix),
						"use a JDBC URL for the selected database or change KC_DB"))
				} else if _, err := url.Parse(urlValue); err != nil {
					findings = append(findings, newKeycloakFinding(env, "keycloak/db", kcDBURL, SeverityError,
						"KC_DB_URL is not a valid JDBC URL", "set KC_DB_URL to the database JDBC URL"))
				}
			}
		}
	}
	return findings
}

func checkKCTLS(env Env) []Finding {
	var findings []Finding
	cert, hasCert := env.Lookup(kcHttpsCertFile)
	key, hasKey := env.Lookup(kcHttpsKeyFile)
	cert = strings.TrimSpace(cert)
	key = strings.TrimSpace(key)
	if hasCert || hasKey {
		if !hasCert || !hasKey || cert == "" || key == "" {
			findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsCertFile, SeverityError,
				"KC_HTTPS_CERTIFICATE_FILE and KC_HTTPS_CERTIFICATE_KEY_FILE must be set together",
				"set both the PEM certificate/chain file and the PEM private key file, or use a key store"))
		} else {
			certPath := resolvePath(env, cert)
			keyPath := resolvePath(env, key)
			if _, err := os.Stat(certPath); err != nil {
				findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsCertFile, SeverityError,
					"HTTPS certificate file does not exist: "+certPath,
					"make KC_HTTPS_CERTIFICATE_FILE point at a readable PEM certificate chain"))
			}
			if _, err := os.Stat(keyPath); err != nil {
				findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsKeyFile, SeverityError,
					"HTTPS certificate key file does not exist: "+keyPath,
					"make KC_HTTPS_CERTIFICATE_KEY_FILE point at a readable PEM private key"))
			}
			if findings == nil {
				if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
					findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsCertFile, SeverityError,
						"HTTPS certificate and key do not form a loadable pair: "+err.Error(),
						"replace the certificate and key with a matching PEM pair"))
				}
			}
		}
	}
	if store, ok := env.Lookup(kcHttpsKeyStoreFile); ok && strings.TrimSpace(store) != "" {
		path := resolvePath(env, strings.TrimSpace(store))
		if _, err := os.Stat(path); err != nil {
			findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsKeyStoreFile, SeverityError,
				"HTTPS key store file does not exist: "+path,
				"make KC_HTTPS_KEY_STORE_FILE point at a readable key store"))
		}
		password := env.Value(kcHttpsKeyStorePass)
		if password == "" || password == "password" {
			findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsKeyStorePass, SeverityWarning,
				"KC_HTTPS_KEY_STORE_PASSWORD is unset or the default 'password'",
				"set a strong key store password"))
		}
	}
	if auth, ok := env.Lookup(kcHttpsClientAuth); ok && auth != "" {
		switch auth {
		case "none", "request", "required":
		default:
			findings = append(findings, newKeycloakFinding(env, "keycloak/tls", kcHttpsClientAuth, SeverityError,
				fmt.Sprintf("KC_HTTPS_CLIENT_AUTH %q is not supported", auth),
				"use none, request or required"))
		}
	}
	return findings
}

func isFullHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func kcBool(env Env, key string, def bool) (bool, bool) {
	raw, ok := env.Lookup(key)
	if !ok || raw == "" {
		return def, true
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return def, false
	}
	return v, true
}

func checkKCHostname(env Env) []Finding {
	var findings []Finding
	hostname, hasHostname := env.Lookup(kcHostname)
	hostname = strings.TrimSpace(hostname)
	if hasHostname && hostname != "" && strings.Contains(hostname, "://") {
		if !isFullHTTPURL(hostname) {
			findings = append(findings, newKeycloakFinding(env, "keycloak/hostname", kcHostname, SeverityError,
				"KC_HOSTNAME must be a valid http(s) URL or a plain hostname",
				"use a full URL such as https://auth.example.com or a bare hostname"))
		}
	}
	dynamic, _ := kcBool(env, kcHostnameDynamic, false)
	if dynamic && (!hasHostname || !strings.HasPrefix(strings.ToLower(hostname), "http://") && !strings.HasPrefix(strings.ToLower(hostname), "https://")) {
		findings = append(findings, newKeycloakFinding(env, "keycloak/hostname", kcHostnameDynamic, SeverityError,
			"KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true requires KC_HOSTNAME to be a full URL",
			"set KC_HOSTNAME to a full URL such as https://auth.example.com"))
	}
	strict, _ := kcBool(env, kcHostnameStrict, true)
	if strict && (!hasHostname || hostname == "") {
		findings = append(findings, newKeycloakFinding(env, "keycloak/hostname", kcHostnameStrict, SeverityError,
			"KC_HOSTNAME_STRICT is enabled by default but KC_HOSTNAME is not set",
			"set KC_HOSTNAME or explicitly set KC_HOSTNAME_STRICT=false"))
	}
	if admin, ok := env.Lookup(kcHostnameAdmin); ok && strings.TrimSpace(admin) != "" {
		if !isFullHTTPURL(strings.TrimSpace(admin)) {
			findings = append(findings, newKeycloakFinding(env, "keycloak/hostname", kcHostnameAdmin, SeverityError,
				"KC_HOSTNAME_ADMIN must be a full http(s) URL",
				"set KC_HOSTNAME_ADMIN to a URL such as https://admin.example.com"))
		}
	}
	for _, key := range []string{kcHostnameURL, kcHostnamePath, kcHostnamePort, kcHostnameBackchan, kcHostnameStrictHTTP} {
		if _, ok := env.Lookup(key); ok {
			findings = append(findings, newKeycloakFinding(env, "keycloak/hostname", key, SeverityWarning,
				key+" is a removed hostname v1 option and is still set",
				"migrate to KC_HOSTNAME, KC_HOSTNAME_ADMIN and KC_HOSTNAME_BACKCHANNEL_DYNAMIC"))
		}
	}
	return findings
}

var kcHostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)

func validKCProxyAddress(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	if _, _, err := net.ParseCIDR(addr); err == nil {
		return true
	}
	if net.ParseIP(addr) != nil {
		return true
	}
	host := addr
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			if net.ParseIP(host[1:end]) != nil {
				rest := host[end+1:]
				if rest == "" {
					return true
				}
				if strings.HasPrefix(rest, ":") {
					port, err := strconv.Atoi(rest[1:])
					return err == nil && port >= 0 && port <= 65535
				}
			}
			return false
		}
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if port, err := strconv.Atoi(host[i+1:]); err != nil || port < 0 || port > 65535 {
			return false
		}
		host = host[:i]
		if net.ParseIP(host) != nil {
			return true
		}
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !kcHostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func checkKCProxy(env Env) []Finding {
	var findings []Finding
	if headers, ok := env.Lookup(kcProxyHeaders); ok && headers != "" {
		switch headers {
		case "forwarded", "xforwarded":
		default:
			findings = append(findings, newKeycloakFinding(env, "keycloak/proxy", kcProxyHeaders, SeverityError,
				fmt.Sprintf("KC_PROXY_HEADERS %q is not supported", headers),
				"use forwarded or xforwarded"))
		}
	}
	if proto, valid := kcBool(env, kcProxyProtocol, false); !valid {
		// Reported by keycloak/booleans.
	} else if proto {
		if headers, ok := env.Lookup(kcProxyHeaders); ok && headers != "" {
			findings = append(findings, newKeycloakFinding(env, "keycloak/proxy", kcProxyProtocol, SeverityError,
				"proxy protocol cannot be enabled when using the KC_PROXY_HEADERS option",
				"disable KC_PROXY_PROTOCOL_ENABLED or unset KC_PROXY_HEADERS"))
		}
	}
	if raw, ok := env.Lookup(kcProxyTrustedAddrs); ok && raw != "" {
		if headers, ok := env.Lookup(kcProxyHeaders); ok && headers != "" {
			for _, entry := range strings.Split(raw, ",") {
				entry = strings.TrimSpace(entry)
				if entry != "" && !validKCProxyAddress(entry) {
					findings = append(findings, newKeycloakFinding(env, "keycloak/proxy", kcProxyTrustedAddrs, SeverityError,
						fmt.Sprintf("KC_PROXY_TRUSTED_ADDRESSES entry %q is not a valid IP, CIDR, hostname or address:port", entry),
						"use comma-separated IPs, CIDRs or hostnames, optionally with :port"))
				}
			}
		}
	}
	if _, ok := env.Lookup(kcProxyLegacy); ok {
		findings = append(findings, newKeycloakFinding(env, "keycloak/proxy", kcProxyLegacy, SeverityWarning,
			"KC_PROXY is a removed hostname v1 option and is still set",
			"use KC_PROXY_HEADERS=forwarded or xforwarded and configure the proxy to send matching headers"))
	}
	return findings
}

func checkKCBooleans(env Env) []Finding {
	var findings []Finding
	for _, key := range []string{
		kcHttpEnabled, kcHostnameStrict, kcHostnameDynamic, "KC_HOSTNAME_DEBUG",
		kcProxyProtocol, "KC_HTTPS_SNI_ENABLED", "KC_LOG_ASYNC",
		"KC_LOG_CONSOLE_ENABLED", "KC_LOG_FILE_ENABLED", "KC_LOG_SYSLOG_ENABLED",
		"KC_DB_SQL_JPA_DEBUG", "KC_HEALTH_ENABLED", "KC_METRICS_ENABLED",
	} {
		raw, ok := env.Lookup(key)
		if !ok || raw == "" {
			continue
		}
		if _, err := strconv.ParseBool(raw); err != nil {
			findings = append(findings, newKeycloakFinding(env, "keycloak/booleans", key, SeverityError,
				key+" is not a valid boolean: "+raw,
				"use true or false"))
		}
	}
	return findings
}

var kcLogLevels = map[string]bool{
	"off": true, "fatal": true, "error": true, "warn": true,
	"info": true, "debug": true, "trace": true, "all": true,
}

func validKCLogLevel(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if _, level, found := strings.Cut(raw, ":"); found {
		raw = level
	}
	return kcLogLevels[strings.ToLower(strings.TrimSpace(raw))]
}

func checkKCLogging(env Env) []Finding {
	var findings []Finding
	if raw, ok := env.Lookup(kcLogLevel); ok && strings.TrimSpace(raw) != "" {
		for _, token := range strings.Split(raw, ",") {
			if !validKCLogLevel(token) {
				findings = append(findings, newKeycloakFinding(env, "keycloak/logging", kcLogLevel, SeverityError,
					fmt.Sprintf("KC_LOG_LEVEL entry %q is not a valid log level", strings.TrimSpace(token)),
					"use off, fatal, error, warn, info, debug, trace or all"))
			}
		}
	}
	for _, key := range []string{kcLogConsoleLevel, kcLogFileLevel, kcLogSyslogLevel} {
		if raw, ok := env.Lookup(key); ok && raw != "" && !validKCLogLevel(raw) {
			findings = append(findings, newKeycloakFinding(env, "keycloak/logging", key, SeverityError,
				fmt.Sprintf("%s %q is not a valid log level", key, raw),
				"use off, fatal, error, warn, info, debug, trace or all"))
		}
	}
	if raw, ok := env.Lookup(kcLogSyslogType); ok && raw != "" {
		switch strings.ToLower(raw) {
		case "rfc3164", "rfc5424":
		default:
			findings = append(findings, newKeycloakFinding(env, "keycloak/logging", kcLogSyslogType, SeverityError,
				fmt.Sprintf("KC_LOG_SYSLOG_TYPE %q is not supported", raw),
				"use rfc3164 or rfc5424"))
		}
	}
	if raw, ok := env.Lookup(kcLogSyslogProtocol); ok && raw != "" {
		switch raw {
		case "tcp", "udp", "ssl-tcp":
		default:
			findings = append(findings, newKeycloakFinding(env, "keycloak/logging", kcLogSyslogProtocol, SeverityError,
				fmt.Sprintf("KC_LOG_SYSLOG_PROTOCOL %q is not supported", raw),
				"use tcp, udp or ssl-tcp"))
		}
	}
	return findings
}

func checkKCBootstrapAdmin(env Env) []Finding {
	var findings []Finding
	user, hasUser := env.Lookup(kcBootstrapUser)
	pass, hasPass := env.Lookup(kcBootstrapPass)
	user, pass = strings.TrimSpace(user), strings.TrimSpace(pass)
	if hasUser && user != "" && (!hasPass || pass == "") {
		findings = append(findings, newKeycloakFinding(env, "keycloak/bootstrap-admin", kcBootstrapPass, SeverityError,
			"KC_BOOTSTRAP_ADMIN_USERNAME is set but KC_BOOTSTRAP_ADMIN_PASSWORD is empty",
			"set both bootstrap admin values, or remove both once the admin exists"))
	}
	if hasPass && pass != "" && (!hasUser || user == "") {
		findings = append(findings, newKeycloakFinding(env, "keycloak/bootstrap-admin", kcBootstrapUser, SeverityError,
			"KC_BOOTSTRAP_ADMIN_PASSWORD is set but KC_BOOTSTRAP_ADMIN_USERNAME is empty",
			"set both bootstrap admin values, or remove the temporary password"))
	}
	if pass != "" {
		lower := strings.ToLower(pass)
		weak := lower == "admin" || lower == "password" || lower == "changeme" || lower == "keycloak" || len(pass) < 8
		if weak {
			findings = append(findings, newKeycloakFinding(env, "keycloak/bootstrap-admin", kcBootstrapPass, SeverityWarning,
				"KC_BOOTSTRAP_ADMIN_PASSWORD is weak or a default placeholder",
				"use a random temporary password and remove the bootstrap variables after first start"))
		}
	}
	for _, key := range []string{kcBootstrapUsername, kcBootstrapPassword} {
		if _, ok := env.Lookup(key); ok {
			findings = append(findings, newKeycloakFinding(env, "keycloak/bootstrap-admin", key, SeverityWarning,
				key+" is a legacy bootstrap admin variable",
				"use KC_BOOTSTRAP_ADMIN_USERNAME and KC_BOOTSTRAP_ADMIN_PASSWORD"))
		}
	}
	return findings
}

func checkKCDBTLS(env Env) []Finding {
	var findings []Finding
	if mode, ok := env.Lookup(kcDBTLSMode); ok && mode != "" {
		switch mode {
		case "disabled", "verify-server":
		default:
			findings = append(findings, newKeycloakFinding(env, "keycloak/db-tls", kcDBTLSMode, SeverityError,
				fmt.Sprintf("KC_DB_TLS_MODE %q is not supported", mode),
				"use disabled or verify-server"))
		}
	}
	if store, ok := env.Lookup(kcDBTLSTrustStore); ok && strings.TrimSpace(store) != "" {
		path := resolvePath(env, strings.TrimSpace(store))
		if _, err := os.Stat(path); err != nil {
			findings = append(findings, newKeycloakFinding(env, "keycloak/db-tls", kcDBTLSTrustStore, SeverityError,
				"DB TLS trust store file does not exist: "+path,
				"make KC_DB_TLS_TRUST_STORE_FILE point at a readable trust store"))
		}
	}
	return findings
}

func checkKCPorts(env Env) []Finding {
	var findings []Finding
	for _, key := range []string{kcHttpPort, kcHttpsPort} {
		raw, ok := env.Lookup(key)
		if !ok || raw == "" {
			continue
		}
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			findings = append(findings, newKeycloakFinding(env, "keycloak/ports", key, SeverityError,
				fmt.Sprintf("%s %q is not a valid TCP port", key, raw),
				"use an integer between 1 and 65535"))
		}
	}
	if raw, ok := env.Lookup(kcHttpRelativePath); ok && raw != "" {
		if !strings.HasPrefix(raw, "/") {
			findings = append(findings, newKeycloakFinding(env, "keycloak/ports", kcHttpRelativePath, SeverityError,
				"KC_HTTP_RELATIVE_PATH must start with '/'",
				"use '/' or a path such as '/auth/'"))
		}
	}
	return findings
}
