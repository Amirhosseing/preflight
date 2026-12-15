package preflight

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
)

var crowdsecRules = []Rule{
	{ID: "crowdsec/unknown-fields", Title: "No unknown top-level configuration fields", Description: "CrowdSec decodes its YAML with KnownFields(true); an unknown top-level key makes configuration loading fail.", DefaultSeverity: SeverityError, Reference: "pkg/csconfig/config.go NewConfig"},
	{ID: "crowdsec/logging", Title: "Log media, format and levels are supported", Description: "common.log_media must be stdout, file or syslog; log_format must be text or json; log levels must be valid logrus levels.", DefaultSeverity: SeverityError, Reference: "pkg/logging/standard.go; pkg/logging/types.go"},
	{ID: "crowdsec/database", Title: "Database configuration is valid", Description: "db_config is required; type must be sqlite, mysql, postgres, postgresql or pgx; sqlite needs db_path; network databases need db_name and host or socket path; MySQL TLS files must form a valid pair.", DefaultSeverity: SeverityError, Reference: "pkg/csconfig/database.go LoadDBConfig and ConnectionString"},
	{ID: "crowdsec/api-server", Title: "Local API server listener and TLS are valid", Description: "Unless API is disabled, a server must define listen_uri or listen_socket; TLS cert/key must be paired and load; client_verification must be supported.", DefaultSeverity: SeverityError, Reference: "pkg/csconfig/api.go LocalApiServerCfg; pkg/csconfig/tls.go"},
	{ID: "crowdsec/metrics", Title: "Prometheus and pprof endpoints are valid", Description: "Prometheus level must be none, aggregated or full; Prometheus and pprof listen ports must be between 1 and 65535 when set.", DefaultSeverity: SeverityError, Reference: "pkg/metrics/metrics.go; pkg/csconfig/config.go"},
}

// CrowdsecRules returns the adapter's rule catalog.
func CrowdsecRules() []Rule { return append([]Rule(nil), crowdsecRules...) }

func newCrowdsecFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(crowdsecRules, src, id, severity, message, suggestion)
}

// CheckCrowdsec validates a CrowdSec config.yaml file.
func CheckCrowdsec(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	findings = append(findings, checkCrowdsecUnknownFields(src, root)...)
	findings = append(findings, checkCrowdsecLogging(src, root)...)
	findings = append(findings, checkCrowdsecDatabase(src, root)...)
	findings = append(findings, checkCrowdsecAPIServer(src, root)...)
	findings = append(findings, checkCrowdsecMetrics(src, root)...)
	return findings, nil
}

func checkCrowdsecUnknownFields(src FileSource, root map[string]any) []Finding {
	allowed := map[string]bool{
		"common": true, "prometheus": true, "pprof": true,
		"crowdsec_service": true, "cscli": true, "db_config": true,
		"api": true, "config_paths": true, "plugin_config": true,
	}
	var findings []Finding
	for key := range root {
		if !allowed[key] {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/unknown-fields", SeverityError,
				fmt.Sprintf("unknown top-level field %q; CrowdSec uses strict YAML decoding", key),
				"remove the unknown field or correct its spelling"))
		}
	}
	return findings
}

var logrusLevels = map[string]bool{
	"panic": true, "fatal": true, "error": true, "warn": true,
	"warning": true, "info": true, "debug": true, "trace": true,
}

func checkCrowdsecLogging(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	commonRaw, _ := yamlGet(root, "common")
	common, _ := yamlMap(commonRaw)
	if common != nil {
		if media, ok := yamlOptionalString(common, "log_media"); ok && media != "" {
			switch media {
			case "stdout", "file", "syslog":
			default:
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/logging", SeverityError,
					fmt.Sprintf("common.log_media %q is not supported", media),
					"use stdout, file or syslog"))
			}
		}
		if format, ok := yamlOptionalString(common, "log_format"); ok && format != "" {
			switch format {
			case "text", "json":
			default:
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/logging", SeverityError,
					fmt.Sprintf("common.log_format %q is not supported", format),
					"use text or json"))
			}
		}
		if level, ok := yamlOptionalString(common, "log_level"); ok && level != "" && !logrusLevels[strings.ToLower(level)] {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/logging", SeverityError,
				fmt.Sprintf("common.log_level %q is not a valid logrus level", level),
				"use panic, fatal, error, warn, info, debug or trace"))
		}
	}
	for _, path := range [][]string{
		{"api", "server", "log_level"},
		{"api", "server", "papi_log_level"},
		{"db_config", "log_level"},
	} {
		if level, ok := yamlOptionalString(root, path...); ok && level != "" && !logrusLevels[strings.ToLower(level)] {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/logging", SeverityError,
				fmt.Sprintf("%s %q is not a valid logrus level", strings.Join(path, "."), level),
				"use panic, fatal, error, warn, info, debug or trace"))
		}
	}
	return findings
}

func checkCrowdsecDatabase(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "db_config")
	if !ok || raw == nil {
		return []Finding{newCrowdsecFinding(src, "crowdsec/database", SeverityError,
			"no database configuration provided (db_config is required)",
			"add a db_config section, for example type: sqlite with db_path")}
	}
	db, ok := yamlMap(raw)
	if !ok {
		return []Finding{newCrowdsecFinding(src, "crowdsec/database", SeverityError,
			"db_config must be a mapping", "configure db_config as a YAML mapping")}
	}
	var findings []Finding
	dbType, _ := yamlOptionalString(db, "type")
	switch dbType {
	case "sqlite":
		if path, _ := yamlOptionalString(db, "db_path"); path == "" {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
				"db_config.db_path is required for sqlite",
				"set db_config.db_path to the SQLite database path"))
		}
	case "mysql", "postgres", "postgresql", "pgx":
		if name, _ := yamlOptionalString(db, "db_name"); name == "" {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
				fmt.Sprintf("db_config.db_name is required for %s", dbType),
				"set db_config.db_name"))
		}
		host, _ := yamlOptionalString(db, "host")
		path, _ := yamlOptionalString(db, "db_path")
		if host == "" && path == "" {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
				fmt.Sprintf("db_config.host or db_config.db_path (socket) is required for %s", dbType),
				"set db_config.host (and port) or db_config.db_path for a Unix socket"))
		}
		if dbType == "mysql" {
			ca, _ := yamlOptionalString(db, "ssl_ca_cert")
			cert, _ := yamlOptionalString(db, "ssl_client_cert")
			key, _ := yamlOptionalString(db, "ssl_client_key")
			if (cert == "") != (key == "") {
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityWarning,
					"db_config.ssl_client_cert and ssl_client_key must be set together for MySQL client TLS",
					"set both the client certificate and key, or remove both"))
			}
			if ca != "" {
				if _, err := os.Stat(resolveRelative(src.Dir, ca)); err != nil {
					findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
						"db_config.ssl_ca_cert file does not exist: "+ca,
						"make db_config.ssl_ca_cert point at a readable CA certificate"))
				}
			}
			if cert != "" && key != "" {
				if _, err := tls.LoadX509KeyPair(resolveRelative(src.Dir, cert), resolveRelative(src.Dir, key)); err != nil {
					findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
						"db_config MySQL client certificate and key do not load: "+err.Error(),
						"replace them with a matching certificate/key pair"))
				}
			}
		}
	default:
		findings = append(findings, newCrowdsecFinding(src, "crowdsec/database", SeverityError,
			fmt.Sprintf("db_config.type %q is not supported", dbType),
			"use sqlite, mysql, postgres, postgresql or pgx"))
	}
	return findings
}

func checkCrowdsecAPIServer(src FileSource, root map[string]any) []Finding {
	apiRaw, ok := yamlGet(root, "api")
	if !ok || apiRaw == nil {
		return nil
	}
	api, ok := yamlMap(apiRaw)
	if !ok {
		return nil
	}
	serverRaw, ok := yamlGet(api, "server")
	if !ok || serverRaw == nil {
		return nil
	}
	server, ok := yamlMap(serverRaw)
	if !ok {
		return nil
	}
	enabled := true
	if rawEnabled, ok := yamlGet(server, "enable"); ok && rawEnabled != nil {
		if b, ok := yamlBool(rawEnabled); ok {
			enabled = b
		}
	}
	var findings []Finding
	if enabled {
		listenURI, _ := yamlOptionalString(server, "listen_uri")
		listenSocket, _ := yamlOptionalString(server, "listen_socket")
		if listenURI == "" && listenSocket == "" {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityError,
				"no listen_uri or listen_socket specified for the enabled local API server",
				"set api.server.listen_uri such as 127.0.0.1:8080, or api.server.listen_socket"))
		}
	}
	tlsRaw, _ := yamlGet(server, "tls")
	tlsMap, _ := yamlMap(tlsRaw)
	if tlsMap != nil {
		cert, _ := yamlOptionalString(tlsMap, "cert_file")
		key, _ := yamlOptionalString(tlsMap, "key_file")
		if (cert == "") != (key == "") {
			findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityError,
				"api.server.tls.cert_file and key_file must be set together",
				"set both TLS files, or remove the tls section"))
		}
		if cert != "" && key != "" {
			if _, err := tls.LoadX509KeyPair(resolveRelative(src.Dir, cert), resolveRelative(src.Dir, key)); err != nil {
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityError,
					"api.server.tls certificate and key do not load: "+err.Error(),
					"replace them with a matching certificate/key pair"))
			}
		}
		if verification, ok := yamlOptionalString(tlsMap, "client_verification"); ok && verification != "" {
			switch verification {
			case "NoClientCert", "RequestClientCert", "RequireAnyClientCert", "VerifyClientCertIfGiven", "RequireAndVerifyClientCert":
				if verification == "RequestClientCert" || verification == "RequireAnyClientCert" {
					findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityWarning,
						fmt.Sprintf("api.server.tls.client_verification %q is insecure", verification),
						"use VerifyClientCertIfGiven or RequireAndVerifyClientCert"))
				}
			default:
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityError,
					fmt.Sprintf("unknown TLS client_verification value: %s", verification),
					"use NoClientCert, RequestClientCert, RequireAnyClientCert, VerifyClientCertIfGiven or RequireAndVerifyClientCert"))
			}
		}
		if ca, ok := yamlOptionalString(tlsMap, "ca_cert_path"); ok && ca != "" {
			if _, err := os.Stat(resolveRelative(src.Dir, ca)); err != nil {
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/api-server", SeverityError,
					"api.server.tls.ca_cert_path does not exist: "+ca,
					"make ca_cert_path point at a readable CA certificate"))
			}
		}
	}
	return findings
}

func checkCrowdsecMetrics(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	if promRaw, ok := yamlGet(root, "prometheus"); ok && promRaw != nil {
		if prom, ok := yamlMap(promRaw); ok {
			if level, ok := yamlOptionalString(prom, "level"); ok && level != "" {
				switch level {
				case "none", "aggregated", "full":
				default:
					findings = append(findings, newCrowdsecFinding(src, "crowdsec/metrics", SeverityError,
						fmt.Sprintf("prometheus.level %q is not supported", level),
						"use none, aggregated or full"))
				}
			}
			if port, ok := yamlOptionalInt(prom, "listen_port"); ok && port != 0 && (port < 1 || port > 65535) {
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/metrics", SeverityError,
					fmt.Sprintf("prometheus.listen_port %d is not in the range 1-65535", port),
					"set a valid TCP port"))
			}
		}
	}
	if pprofRaw, ok := yamlGet(root, "pprof"); ok && pprofRaw != nil {
		if pprof, ok := yamlMap(pprofRaw); ok {
			if port, ok := yamlOptionalInt(pprof, "listen_port"); ok && port != 0 && (port < 1 || port > 65535) {
				findings = append(findings, newCrowdsecFinding(src, "crowdsec/metrics", SeverityError,
					fmt.Sprintf("pprof.listen_port %d is not in the range 1-65535", port),
					"set a valid TCP port"))
			}
		}
	}
	return findings
}
