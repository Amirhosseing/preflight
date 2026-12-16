package preflight

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Zitadel configuration keys this adapter reads.
const (
	zitPort                = "ZITADEL_PORT"
	zitExternalPort        = "ZITADEL_EXTERNALPORT"
	zitExternalDomain      = "ZITADEL_EXTERNALDOMAIN"
	zitExternalSecure      = "ZITADEL_EXTERNALSECURE"
	zitTLSEnabled          = "ZITADEL_TLS_ENABLED"
	zitTLSCertPath         = "ZITADEL_TLS_CERTPATH"
	zitTLSKeyPath          = "ZITADEL_TLS_KEYPATH"
	zitTLSCert             = "ZITADEL_TLS_CERT"
	zitTLSKey              = "ZITADEL_TLS_KEY"
	zitPGDSN               = "ZITADEL_DATABASE_POSTGRES_DSN"
	zitPGHost              = "ZITADEL_DATABASE_POSTGRES_HOST"
	zitPGPort              = "ZITADEL_DATABASE_POSTGRES_PORT"
	zitPGDatabase          = "ZITADEL_DATABASE_POSTGRES_DATABASE"
	zitPGMaxOpen           = "ZITADEL_DATABASE_POSTGRES_MAXOPENCONNS"
	zitPGMaxIdle           = "ZITADEL_DATABASE_POSTGRES_MAXIDLECONNS"
	zitPGUsername          = "ZITADEL_DATABASE_POSTGRES_USER_USERNAME"
	zitPGPassword          = "ZITADEL_DATABASE_POSTGRES_USER_PASSWORD"
	zitPGSSLMode           = "ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE"
	zitPGRootCert          = "ZITADEL_DATABASE_POSTGRES_USER_SSL_ROOTCERT"
	zitPGSSLCert           = "ZITADEL_DATABASE_POSTGRES_USER_SSL_CERT"
	zitPGSSLKey            = "ZITADEL_DATABASE_POSTGRES_USER_SSL_KEY"
	zitTraceExporterType   = "ZITADEL_INSTRUMENTATION_TRACE_EXPORTER_TYPE"
	zitTraceEndpoint       = "ZITADEL_INSTRUMENTATION_TRACE_EXPORTER_ENDPOINT"
	zitTraceGoogleProject  = "ZITADEL_INSTRUMENTATION_TRACE_EXPORTER_GOOGLEPROJECTID"
	zitMetricExporterType  = "ZITADEL_INSTRUMENTATION_METRIC_EXPORTER_TYPE"
	zitMetricEndpoint      = "ZITADEL_INSTRUMENTATION_METRIC_EXPORTER_ENDPOINT"
	zitMetricGoogleProject = "ZITADEL_INSTRUMENTATION_METRIC_EXPORTER_GOOGLEPROJECTID"
	zitLogFormat           = "ZITADEL_INSTRUMENTATION_LOG_STDERR"
	zitLogLevel            = "ZITADEL_INSTRUMENTATION_LOG_LEVEL"
	zitRedisEnabled        = "ZITADEL_CACHES_CONNECTORS_REDIS_ENABLED"
	zitRedisURL            = "ZITADEL_CACHES_CONNECTORS_REDIS_URL"
	zitRedisAddr           = "ZITADEL_CACHES_CONNECTORS_REDIS_ADDR"
)

var zitadelRules = []Rule{
	{
		ID:              "zitadel/external-access",
		Title:           "External domain, ports and scheme are valid",
		Description:     "ZITADEL_PORT and ZITADEL_EXTERNALPORT must be valid TCP ports; ZITADEL_EXTERNALDOMAIN must be a bare hostname or IP (no scheme or path); invalid booleans fail config loading and plain HTTP is warned about.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml Port, ExternalPort, ExternalDomain, ExternalSecure; cmd/start/start.go listen and BuildHTTP",
	},
	{
		ID:              "zitadel/tls",
		Title:           "TLS certificate and key settings are usable",
		Description:     "When ZITADEL_TLS_ENABLED is true, a certificate and private key must be supplied via path or content; a path must exist and a path pair must load; supplying only one half of the pair is an error.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml TLS; cmd/tls; cmd/start/start.go config.TLS.Config()",
	},
	{
		ID:              "zitadel/database",
		Title:           "PostgreSQL connection settings are valid",
		Description:     "ZITADEL_DATABASE_POSTGRES_DSN must be a postgres(ql) URL with a host; otherwise host, port, database, user and password are needed, pool sizes must be positive and MaxIdleConns cannot exceed MaxOpenConns.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml Database.postgres; internal/database Connect",
	},
	{
		ID:              "zitadel/database-tls",
		Title:           "PostgreSQL TLS options are consistent",
		Description:     "The PostgreSQL SSL mode must be one of disable, allow, prefer, require, verify-ca or verify-full; verify modes require a root certificate; client cert and key must be set together.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml Database.postgres.User.SSL; pgx/libpq sslmode",
	},
	{
		ID:              "zitadel/instrumentation",
		Title:           "Telemetry exporters and log settings are supported",
		Description:     "Trace, metric and log exporter types must be documented values; grpc/http exporters need an endpoint; google exporters need a project id; log format and level must be supported.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml Instrumentation; internal/telemetry initialization",
	},
	{
		ID:              "zitadel/caches",
		Title:           "Redis cache connection settings are usable",
		Description:     "When the Redis cache connector is enabled, either a redis:// or rediss:// URL with a host or an Addr must be configured.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/defaults.yaml Caches.Connectors.Redis; internal/cache redis connector",
	},
}

// ZitadelRules returns the adapter's rule catalog.
func ZitadelRules() []Rule { return append([]Rule(nil), zitadelRules...) }

func newZitadelFinding(env Env, id, key string, severity Severity, message, suggestion string) Finding {
	return findingForRule(zitadelRules, id, env, key, severity, message, suggestion)
}

// CheckZitadel runs every Zitadel rule over env.
func CheckZitadel(env Env) []Finding {
	var findings []Finding
	findings = append(findings, checkZitExternal(env)...)
	findings = append(findings, checkZitTLS(env)...)
	findings = append(findings, checkZitDatabase(env)...)
	findings = append(findings, checkZitDatabaseTLS(env)...)
	findings = append(findings, checkZitInstrumentation(env)...)
	findings = append(findings, checkZitCaches(env)...)
	return findings
}

func zitTrimmed(env Env, key string) (string, bool) {
	raw, ok := env.Lookup(key)
	if !ok {
		return "", false
	}
	return strings.TrimSpace(raw), true
}

func zitParseBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func zitParsePort(raw string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	return n, err == nil && n >= 1 && n <= 65535
}

func validZitHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.ContainsAny(host, " :/\\") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func checkZitExternal(env Env) []Finding {
	var findings []Finding
	for _, key := range []string{zitPort, zitExternalPort} {
		if raw, ok := zitTrimmed(env, key); ok {
			if _, valid := zitParsePort(raw); !valid {
				findings = append(findings, newZitadelFinding(env, "zitadel/external-access", key, SeverityError,
					fmt.Sprintf("%s %q is not a TCP port between 1 and 65535", key, raw),
					"set a valid port number, for example 8080"))
			}
		}
	}
	domain, hasDomain := zitTrimmed(env, zitExternalDomain)
	if !hasDomain || domain == "" {
		if hasDomain {
			findings = append(findings, newZitadelFinding(env, "zitadel/external-access", zitExternalDomain, SeverityError,
				"ZITADEL_EXTERNALDOMAIN is set but empty",
				"set it to the public hostname, for example auth.example.com"))
		} else {
			findings = append(findings, newZitadelFinding(env, "zitadel/external-access", zitExternalDomain, SeverityWarning,
				"ZITADEL_EXTERNALDOMAIN is not set and defaults to localhost",
				"set ZITADEL_EXTERNALDOMAIN to the public hostname, for example auth.example.com"))
		}
	} else if !validZitHost(domain) {
		findings = append(findings, newZitadelFinding(env, "zitadel/external-access", zitExternalDomain, SeverityError,
			fmt.Sprintf("ZITADEL_EXTERNALDOMAIN %q must be a bare hostname or IP address without scheme, port or path", domain),
			"use a hostname such as auth.example.com; put the scheme in ZITADEL_EXTERNALSECURE"))
	}
	if raw, ok := zitTrimmed(env, zitExternalSecure); ok && raw != "" {
		if secure, ok := zitParseBool(raw); !ok {
			findings = append(findings, newZitadelFinding(env, "zitadel/external-access", zitExternalSecure, SeverityError,
				fmt.Sprintf("ZITADEL_EXTERNALSECURE %q is not a boolean", raw), "use true or false"))
		} else if !secure {
			findings = append(findings, newZitadelFinding(env, "zitadel/external-access", zitExternalSecure, SeverityWarning,
				"ZITADEL_EXTERNALSECURE=false exposes the login and API over plain HTTP",
				"terminate TLS at a reverse proxy or enable TLS and set ZITADEL_EXTERNALSECURE=true"))
		}
	}
	return findings
}

func checkZitTLS(env Env) []Finding {
	var findings []Finding
	enabled := false
	if raw, ok := zitTrimmed(env, zitTLSEnabled); ok && raw != "" {
		v, valid := zitParseBool(raw)
		if !valid {
			return []Finding{newZitadelFinding(env, "zitadel/tls", zitTLSEnabled, SeverityError,
				fmt.Sprintf("ZITADEL_TLS_ENABLED %q is not a boolean", raw), "use true or false")}
		}
		enabled = v
	}
	certPath, _ := zitTrimmed(env, zitTLSCertPath)
	keyPath, _ := zitTrimmed(env, zitTLSKeyPath)
	certContent, _ := zitTrimmed(env, zitTLSCert)
	keyContent, _ := zitTrimmed(env, zitTLSKey)
	hasCert := certPath != "" || certContent != ""
	hasKey := keyPath != "" || keyContent != ""
	if !enabled && !hasCert && !hasKey {
		return findings
	}
	if enabled && !hasCert {
		findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSCertPath, SeverityError,
			"ZITADEL_TLS_ENABLED is true but no certificate is configured",
			"set ZITADEL_TLS_CERTPATH or ZITADEL_TLS_CERT and ZITADEL_TLS_KEYPATH or ZITADEL_TLS_KEY"))
	}
	if enabled && !hasKey {
		findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSKeyPath, SeverityError,
			"ZITADEL_TLS_ENABLED is true but no private key is configured",
			"set ZITADEL_TLS_KEYPATH or ZITADEL_TLS_KEY"))
	}
	if hasCert != hasKey {
		findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSCertPath, SeverityError,
			"only one of the ZITADEL TLS certificate and key is configured",
			"configure both the certificate and the private key, or neither"))
	}
	if certPath != "" {
		p := resolvePath(env, certPath)
		if _, err := os.Stat(p); err != nil {
			findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSCertPath, SeverityError,
				"TLS certificate file does not exist: "+p, "make ZITADEL_TLS_CERTPATH point at a readable PEM certificate"))
		} else if keyPath != "" {
			kp := resolvePath(env, keyPath)
			if _, err := os.Stat(kp); err != nil {
				findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSKeyPath, SeverityError,
					"TLS private key file does not exist: "+kp, "make ZITADEL_TLS_KEYPATH point at a readable PEM private key"))
			} else if _, err := tls.LoadX509KeyPair(p, kp); err != nil {
				findings = append(findings, newZitadelFinding(env, "zitadel/tls", zitTLSCertPath, SeverityError,
					"TLS certificate and key do not form a loadable pair: "+err.Error(),
					"replace the files with a matching PEM certificate chain and private key"))
			}
		}
	}
	return findings
}

func checkZitDatabase(env Env) []Finding {
	var findings []Finding
	dsn, hasDSN := zitTrimmed(env, zitPGDSN)
	if hasDSN && dsn != "" {
		u, err := url.Parse(dsn)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGDSN, SeverityError,
				"ZITADEL_DATABASE_POSTGRES_DSN is not a valid postgres:// or postgresql:// URL with a host",
				"use a URL such as postgresql://user:password@postgres:5432/zitadel?sslmode=require"))
		}
		return findings
	}
	for _, key := range []string{zitPGHost, zitPGDatabase, zitPGUsername} {
		if raw, ok := zitTrimmed(env, key); ok && raw == "" {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", key, SeverityError,
				key+" is set but empty", "set a value or remove it to use the default"))
		}
	}
	if raw, ok := zitTrimmed(env, zitPGPort); ok && raw != "" {
		if _, valid := zitParsePort(raw); !valid {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGPort, SeverityError,
				fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_PORT %q is not a TCP port between 1 and 65535", raw),
				"set the PostgreSQL port, usually 5432"))
		}
	}
	if raw, ok := zitTrimmed(env, zitPGPassword); ok && raw == "" {
		findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGPassword, SeverityWarning,
			"ZITADEL_DATABASE_POSTGRES_USER_PASSWORD is empty",
			"set the PostgreSQL password or use a DSN that includes credentials"))
	}
	maxOpen := 10
	if raw, ok := zitTrimmed(env, zitPGMaxOpen); ok && raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGMaxOpen, SeverityError,
				fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_MAXOPENCONNS %q must be a positive integer", raw),
				"set MaxOpenConns to at least 1"))
		} else {
			maxOpen = n
		}
	}
	if raw, ok := zitTrimmed(env, zitPGMaxIdle); ok && raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGMaxIdle, SeverityError,
				fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_MAXIDLECONNS %q must be zero or a positive integer", raw),
				"set MaxIdleConns to a value between 0 and MaxOpenConns"))
		} else if n > maxOpen {
			findings = append(findings, newZitadelFinding(env, "zitadel/database", zitPGMaxIdle, SeverityError,
				fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_MAXIDLECONNS (%d) is greater than MAXOPENCONNS (%d)", n, maxOpen),
				"lower MaxIdleConns or raise MaxOpenConns"))
		}
	}
	return findings
}

func checkZitDatabaseTLS(env Env) []Finding {
	var findings []Finding
	mode, _ := zitTrimmed(env, zitPGSSLMode)
	mode = strings.ToLower(mode)
	if mode != "" {
		switch mode {
		case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		default:
			findings = append(findings, newZitadelFinding(env, "zitadel/database-tls", zitPGSSLMode, SeverityError,
				fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE %q is not supported", mode),
				"use disable, allow, prefer, require, verify-ca or verify-full"))
		}
	}
	rootCert, _ := zitTrimmed(env, zitPGRootCert)
	if (mode == "verify-ca" || mode == "verify-full") && rootCert == "" {
		findings = append(findings, newZitadelFinding(env, "zitadel/database-tls", zitPGRootCert, SeverityError,
			fmt.Sprintf("ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=%s requires ZITADEL_DATABASE_POSTGRES_USER_SSL_ROOTCERT", mode),
			"set the root certificate path or switch to a mode that does not verify the server certificate"))
	}
	cert, _ := zitTrimmed(env, zitPGSSLCert)
	key, _ := zitTrimmed(env, zitPGSSLKey)
	if (cert != "") != (key != "") {
		findings = append(findings, newZitadelFinding(env, "zitadel/database-tls", zitPGSSLCert, SeverityError,
			"ZITADEL_DATABASE_POSTGRES_USER_SSL_CERT and ZITADEL_DATABASE_POSTGRES_USER_SSL_KEY must be set together",
			"set both the client certificate and its key, or remove both"))
	}
	return findings
}

func checkZitInstrumentation(env Env) []Finding {
	var findings []Finding
	checkExporter := func(typeKey, endpointKey, projectKey string, allowed map[string]bool) {
		raw, ok := zitTrimmed(env, typeKey)
		if !ok || raw == "" {
			return
		}
		lower := strings.ToLower(raw)
		if !allowed[lower] {
			findings = append(findings, newZitadelFinding(env, "zitadel/instrumentation", typeKey, SeverityError,
				fmt.Sprintf("%s %q is not a supported exporter type", typeKey, raw),
				"use one of the documented types: none, auto, stdOut, stdErr, grpc, http, google"))
			return
		}
		if lower == "grpc" || lower == "http" {
			if endpoint, _ := zitTrimmed(env, endpointKey); endpoint == "" {
				findings = append(findings, newZitadelFinding(env, "zitadel/instrumentation", endpointKey, SeverityError,
					fmt.Sprintf("%s requires %s for the %s exporter", typeKey, endpointKey, raw),
					"set the OTEL collector endpoint"))
			}
		}
		if lower == "google" {
			if project, _ := zitTrimmed(env, projectKey); project == "" {
				findings = append(findings, newZitadelFinding(env, "zitadel/instrumentation", projectKey, SeverityError,
					fmt.Sprintf("%s=google requires %s", typeKey, projectKey),
					"set the Google Cloud project id"))
			}
		}
	}
	checkExporter(zitTraceExporterType, zitTraceEndpoint, zitTraceGoogleProject, map[string]bool{
		"none": true, "auto": true, "stdout": true, "stderr": true, "grpc": true, "http": true, "google": true,
	})
	checkExporter(zitMetricExporterType, zitMetricEndpoint, zitMetricGoogleProject, map[string]bool{
		"none": true, "auto": true, "stdout": true, "stderr": true, "grpc": true, "http": true, "google": true, "prometheus": true,
	})
	if fmtRaw, ok := zitTrimmed(env, zitLogFormat); ok && fmtRaw != "" {
		switch strings.ToLower(fmtRaw) {
		case "disabled", "text", "json", "gcp", "gcp_error_reporting":
		default:
			findings = append(findings, newZitadelFinding(env, "zitadel/instrumentation", zitLogFormat, SeverityError,
				fmt.Sprintf("%s %q is not a supported log format", zitLogFormat, fmtRaw),
				"use disabled, text, json, gcp or gcp_error_reporting"))
		}
	}
	if lvl, ok := zitTrimmed(env, zitLogLevel); ok && lvl != "" {
		switch strings.ToLower(lvl) {
		case "debug", "info", "warn", "warning", "error":
		default:
			findings = append(findings, newZitadelFinding(env, "zitadel/instrumentation", zitLogLevel, SeverityError,
				fmt.Sprintf("%s %q is not a supported log level", zitLogLevel, lvl),
				"use debug, info, warn or error"))
		}
	}
	return findings
}

func checkZitCaches(env Env) []Finding {
	var findings []Finding
	enabled := false
	if raw, ok := zitTrimmed(env, zitRedisEnabled); ok && raw != "" {
		v, valid := zitParseBool(raw)
		if !valid {
			return []Finding{newZitadelFinding(env, "zitadel/caches", zitRedisEnabled, SeverityError,
				fmt.Sprintf("ZITADEL_CACHES_CONNECTORS_REDIS_ENABLED %q is not a boolean", raw), "use true or false")}
		}
		enabled = v
	}
	if !enabled {
		return findings
	}
	redisURL, _ := zitTrimmed(env, zitRedisURL)
	addr, _ := zitTrimmed(env, zitRedisAddr)
	if redisURL != "" {
		u, err := url.Parse(redisURL)
		if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
			findings = append(findings, newZitadelFinding(env, "zitadel/caches", zitRedisURL, SeverityError,
				"ZITADEL_CACHES_CONNECTORS_REDIS_URL is not a valid redis:// or rediss:// URL with a host",
				"use a URL such as rediss://redis:6379/0"))
		}
		return findings
	}
	if addr == "" {
		findings = append(findings, newZitadelFinding(env, "zitadel/caches", zitRedisAddr, SeverityError,
			"Redis cache is enabled but neither URL nor Addr is configured",
			"set ZITADEL_CACHES_CONNECTORS_REDIS_URL or ZITADEL_CACHES_CONNECTORS_REDIS_ADDR"))
	} else if _, _, err := net.SplitHostPort(addr); err != nil {
		findings = append(findings, newZitadelFinding(env, "zitadel/caches", zitRedisAddr, SeverityError,
			fmt.Sprintf("ZITADEL_CACHES_CONNECTORS_REDIS_ADDR %q is not a host:port address", addr),
			"use a value such as redis:6379"))
	}
	return findings
}
