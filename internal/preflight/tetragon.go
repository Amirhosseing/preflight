package preflight

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

var tetragonRules = []Rule{
	{ID: "tetragon/export-log", Title: "JSON export file settings are valid", Description: "When exportFilename is set, exportFilePerm must be a valid octal mode (otherwise Tetragon falls back with a warning) and exportRateLimit must be an integer.", DefaultSeverity: SeverityError, Reference: "cmd/tetragon/main.go export setup; pkg/fileutils RegularFilePerms; pkg/option/flags.go"},
	{ID: "tetragon/process-cache", Title: "Process cache GC interval is valid", Description: "processCacheGCInterval must parse as a positive duration; Tetragon fails startup when process-cache-gc-interval is <= 0.", DefaultSeverity: SeverityError, Reference: "pkg/option/flags.go ReadAndSetFlags"},
	{ID: "tetragon/grpc-tls", Title: "gRPC address and TLS settings are valid", Description: "A gRPC address must be empty, unix://path or host:port. TLS enabled requires a TCP address and either auto provisioning or an existing Secret; TLS files must be a pair.", DefaultSeverity: SeverityError, Reference: "install/kubernetes/tetragon/templates/tetragon_configmap.yaml; pkg/option/flags.go validateServerTLSConfig"},
	{ID: "tetragon/ports", Title: "Configured service ports are valid", Description: "prometheus.port, healthGrpc.port, gops.port and pprof.port must be integers between 1 and 65535.", DefaultSeverity: SeverityError, Reference: "install/kubernetes/tetragon/templates/tetragon_configmap.yaml; pkg/option/flags.go"},
}

// TetragonRules returns the adapter's rule catalog.
func TetragonRules() []Rule { return append([]Rule(nil), tetragonRules...) }

func newTetragonFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(tetragonRules, src, id, severity, message, suggestion)
}

// CheckTetragon validates Tetragon Helm values YAML.
func CheckTetragon(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	tet, ok := yamlGet(root, "tetragon")
	tetMap, mapOK := yamlMap(tet)
	if !ok || !mapOK {
		return []Finding{newTetragonFinding(src, "tetragon/export-log", SeverityError,
			"tetragon values section is missing",
			"pass the Tetragon Helm chart values file containing a top-level tetragon section")}, nil
	}
	var findings []Finding
	findings = append(findings, checkTetragonExport(src, tetMap)...)
	findings = append(findings, checkTetragonProcessCache(src, tetMap)...)
	findings = append(findings, checkTetragonGRPC(src, tetMap)...)
	findings = append(findings, checkTetragonPorts(src, tetMap)...)
	return findings, nil
}

func checkTetragonExport(src FileSource, tet map[string]any) []Finding {
	filename, hasFilename := yamlOptionalString(tet, "exportFilename")
	if !hasFilename || filename == "" {
		return nil
	}
	var findings []Finding
	if perm, ok := yamlOptionalString(tet, "exportFilePerm"); ok {
		n, err := strconv.ParseUint(perm, 8, 32)
		if err != nil || n > 0o777 {
			findings = append(findings, newTetragonFinding(src, "tetragon/export-log", SeverityWarning,
				fmt.Sprintf("tetragon.exportFilePerm %q is not a valid octal file mode; Tetragon warns and falls back to 0600", perm),
				"use an octal mode such as \"600\" or \"640\""))
		}
	}
	if raw, ok := yamlGet(tet, "exportRateLimit"); ok && raw != nil {
		if _, ok := yamlInt(raw); !ok {
			findings = append(findings, newTetragonFinding(src, "tetragon/export-log", SeverityWarning,
				"tetragon.exportRateLimit is not an integer; Tetragon warns and falls back to -1 (no rate limiting)",
				"use -1, 0, or a positive integer events-per-minute limit"))
		}
	}
	return findings
}

func checkTetragonProcessCache(src FileSource, tet map[string]any) []Finding {
	raw, ok := yamlOptionalString(tet, "processCacheGCInterval")
	if !ok {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return []Finding{newTetragonFinding(src, "tetragon/process-cache", SeverityError,
			fmt.Sprintf("tetragon.processCacheGCInterval %q must be a positive duration", raw),
			"use a positive duration such as 30s")}
	}
	return nil
}

func tetragonAddressOK(addr string) bool {
	if addr == "" {
		return true
	}
	if strings.HasPrefix(addr, "unix://") {
		return len(addr) > len("unix://")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535
}

func checkTetragonGRPC(src FileSource, tet map[string]any) []Finding {
	var findings []Finding
	grpcRaw, _ := yamlGet(tet, "grpc")
	grpc, _ := yamlMap(grpcRaw)
	if grpc == nil {
		return nil
	}
	enabled, _ := yamlOptionalBool(grpc, "enabled")
	address, _ := yamlOptionalString(grpc, "address")
	if enabled && !tetragonAddressOK(address) {
		findings = append(findings, newTetragonFinding(src, "tetragon/grpc-tls", SeverityError,
			fmt.Sprintf("tetragon.grpc.address %q is not a valid TCP host:port or unix:// path", address),
			"use an address such as unix:///var/run/tetragon/tetragon.sock or 127.0.0.1:54321"))
	}
	tlsRaw, _ := yamlGet(grpc, "tls")
	tlsMap, _ := yamlMap(tlsRaw)
	if tlsMap == nil {
		return findings
	}
	tlsEnabled, _ := yamlOptionalBool(tlsMap, "enabled")
	if !tlsEnabled {
		return findings
	}
	if enabled && strings.HasPrefix(address, "unix://") {
		findings = append(findings, newTetragonFinding(src, "tetragon/grpc-tls", SeverityError,
			"tetragon.grpc.tls.enabled requires tetragon.grpc.address to point at a TCP listener, not a unix socket",
			"change tetragon.grpc.address to a TCP host:port, or disable TLS"))
	}
	autoEnabled := true
	if autoRaw, ok := yamlGet(tlsMap, "auto", "enabled"); ok {
		if b, ok := yamlBool(autoRaw); ok {
			autoEnabled = b
		}
	}
	existingSecret, _ := yamlOptionalString(tlsMap, "server", "existingSecret")
	if !autoEnabled && existingSecret == "" {
		findings = append(findings, newTetragonFinding(src, "tetragon/grpc-tls", SeverityError,
			"tetragon.grpc.tls auto provisioning is disabled but server.existingSecret is empty",
			"set tetragon.grpc.tls.server.existingSecret to a Secret containing tls.crt, tls.key and (for mTLS) ca.crt"))
	}
	return findings
}

func checkTetragonPorts(src FileSource, tet map[string]any) []Finding {
	var findings []Finding
	checkPort := func(path []string, label string) {
		v, ok := yamlGet(tet, path...)
		if !ok || v == nil {
			return
		}
		port, ok := yamlInt(v)
		if !ok || port < 1 || port > 65535 {
			findings = append(findings, newTetragonFinding(src, "tetragon/ports", SeverityError,
				fmt.Sprintf("%s must be an integer port between 1 and 65535", label),
				"set "+label+" to a valid TCP port"))
		}
	}
	checkPort([]string{"prometheus", "port"}, "tetragon.prometheus.port")
	checkPort([]string{"healthGrpc", "port"}, "tetragon.healthGrpc.port")
	checkPort([]string{"gops", "port"}, "tetragon.gops.port")
	checkPort([]string{"pprof", "port"}, "tetragon.pprof.port")
	return findings
}
