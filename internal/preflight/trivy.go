package preflight

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

var trivyRules = []Rule{
	{ID: "trivy/format", Title: "Report format and report mode are supported", Description: "format must be one of table, json, template, sarif, cyclonedx, spdx, spdx-json, github or cosign-vuln; report must be all or summary.", DefaultSeverity: SeverityError, Reference: "pkg/flag/report_flags.go; pkg/types/report.go SupportedFormats"},
	{ID: "trivy/severity", Title: "Severity filter uses known severity names", Description: "severity entries must be UNKNOWN, LOW, MEDIUM, HIGH or CRITICAL (comma-separated or a YAML list).", DefaultSeverity: SeverityError, Reference: "pkg/flag/report_flags.go SeverityFlag"},
	{ID: "trivy/scanners", Title: "Scanner names are supported", Description: "scan.scanners entries must be vuln, misconfig, secret or license (with the aliases vulnerability, misconf, misconfiguration and deprecated config accepted).", DefaultSeverity: SeverityError, Reference: "pkg/flag/scan_flags.go ScannersFlag"},
	{ID: "trivy/db", Title: "Database flags are consistent", Description: "download-only and java-download-only cannot be combined; download-only cannot be combined with skip-update; same for the Java database flags; repository entries must be non-empty.", DefaultSeverity: SeverityError, Reference: "pkg/flag/db_flags.go ToOptions"},
	{ID: "trivy/server", Title: "Client/server settings are valid", Description: "server.addr, when set, must be an HTTP or HTTPS URL; server.listen must be a host:port; token-header without token logs a warning.", DefaultSeverity: SeverityError, Reference: "pkg/flag/remote_flags.go validateServerSchema"},
	{ID: "trivy/scan-options", Title: "Scan options are valid", Description: "scan.detection-priority must be precise or comprehensive.", DefaultSeverity: SeverityError, Reference: "pkg/flag/scan_flags.go DetectionPriority"},
}

// TrivyRules returns the adapter's rule catalog.
func TrivyRules() []Rule { return append([]Rule(nil), trivyRules...) }

func newTrivyFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(trivyRules, src, id, severity, message, suggestion)
}

// CheckTrivy validates a Trivy YAML configuration file.
func CheckTrivy(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	findings = append(findings, checkTrivyFormat(src, root)...)
	findings = append(findings, checkTrivySeverity(src, root)...)
	findings = append(findings, checkTrivyScanners(src, root)...)
	findings = append(findings, checkTrivyDB(src, root)...)
	findings = append(findings, checkTrivyServer(src, root)...)
	findings = append(findings, checkTrivyScanOptions(src, root)...)
	return findings, nil
}

func trivyList(v any) []string {
	var out []string
	for _, item := range yamlStringList(v) {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func checkTrivyFormat(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	if format, ok := yamlOptionalString(root, "format"); ok && format != "" {
		switch format {
		case "table", "json", "template", "sarif", "cyclonedx", "spdx", "spdx-json", "github", "cosign-vuln":
		default:
			findings = append(findings, newTrivyFinding(src, "trivy/format", SeverityError,
				fmt.Sprintf("format %q is not supported", format),
				"use table, json, template, sarif, cyclonedx, spdx, spdx-json, github or cosign-vuln"))
		}
	}
	if report, ok := yamlOptionalString(root, "report"); ok && report != "" {
		switch report {
		case "all", "summary":
		default:
			findings = append(findings, newTrivyFinding(src, "trivy/format", SeverityError,
				fmt.Sprintf("report %q is not supported", report),
				"use all or summary"))
		}
	}
	return findings
}

func checkTrivySeverity(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "severity")
	if !ok || raw == nil {
		return nil
	}
	var findings []Finding
	for _, entry := range trivyList(raw) {
		switch strings.ToUpper(entry) {
		case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
		default:
			findings = append(findings, newTrivyFinding(src, "trivy/severity", SeverityError,
				fmt.Sprintf("severity entry %q is not a known severity", entry),
				"use UNKNOWN, LOW, MEDIUM, HIGH or CRITICAL"))
		}
	}
	return findings
}

func checkTrivyScanners(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "scan", "scanners")
	if !ok || raw == nil {
		return nil
	}
	var findings []Finding
	for _, entry := range trivyList(raw) {
		normalized := entry
		switch entry {
		case "vulnerability":
			normalized = "vuln"
		case "misconf", "misconfiguration", "config":
			normalized = "misconfig"
		}
		switch normalized {
		case "vuln", "misconfig", "secret", "license":
		default:
			findings = append(findings, newTrivyFinding(src, "trivy/scanners", SeverityError,
				fmt.Sprintf("scanner %q is not supported", entry),
				"use vuln, misconfig, secret or license"))
		}
	}
	return findings
}

func checkTrivyDB(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	downloadOnly, _ := yamlOptionalBool(root, "db", "download-only")
	javaDownloadOnly, _ := yamlOptionalBool(root, "db", "download-java-only")
	skipUpdate, _ := yamlOptionalBool(root, "db", "skip-update")
	javaSkipUpdate, _ := yamlOptionalBool(root, "db", "java-skip-update")
	if downloadOnly && javaDownloadOnly {
		findings = append(findings, newTrivyFinding(src, "trivy/db", SeverityError,
			"db.download-only and db.download-java-only cannot be specified together",
			"enable only one download-only option"))
	}
	if downloadOnly && skipUpdate {
		findings = append(findings, newTrivyFinding(src, "trivy/db", SeverityError,
			"db.skip-update and db.download-only cannot be specified together",
			"remove one of db.skip-update or db.download-only"))
	}
	if javaDownloadOnly && javaSkipUpdate {
		findings = append(findings, newTrivyFinding(src, "trivy/db", SeverityError,
			"db.java-skip-update and db.download-java-only cannot be specified together",
			"remove one of db.java-skip-update or db.download-java-only"))
	}
	for _, key := range []string{"repository", "java-repository"} {
		raw, ok := yamlGet(root, "db", key)
		if !ok || raw == nil {
			continue
		}
		entries := trivyList(raw)
		if len(entries) == 0 {
			findings = append(findings, newTrivyFinding(src, "trivy/db", SeverityError,
				fmt.Sprintf("db.%s must contain at least one OCI repository", key),
				"set a repository such as ghcr.io/aquasecurity/trivy-db"))
		}
		for _, entry := range entries {
			if strings.ContainsAny(entry, " \t\r\n") || strings.Contains(entry, "://") {
				findings = append(findings, newTrivyFinding(src, "trivy/db", SeverityError,
					fmt.Sprintf("db.%s entry %q is not an OCI repository reference", key, entry),
					"use an OCI reference such as ghcr.io/aquasecurity/trivy-db"))
			}
		}
	}
	return findings
}

func checkTrivyServer(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	if addr, ok := yamlOptionalString(root, "server", "addr"); ok && addr != "" {
		u, err := url.Parse(addr)
		if err != nil || u.Scheme == "" {
			findings = append(findings, newTrivyFinding(src, "trivy/server", SeverityError,
				"server.addr must include an HTTP or HTTPS scheme",
				"use a URL such as http://localhost:4954 or https://trivy.example.com:4954"))
		} else if u.Scheme != "http" && u.Scheme != "https" {
			findings = append(findings, newTrivyFinding(src, "trivy/server", SeverityError,
				fmt.Sprintf("server.addr must use HTTP or HTTPS scheme, got %q", u.Scheme),
				"use http:// or https:// for server.addr"))
		}
	}
	if listen, ok := yamlOptionalString(root, "server", "listen"); ok && listen != "" {
		if _, _, err := net.SplitHostPort(listen); err != nil {
			findings = append(findings, newTrivyFinding(src, "trivy/server", SeverityError,
				fmt.Sprintf("server.listen %q must be a host:port address", listen),
				"use an address such as localhost:4954"))
		}
	}
	token, _ := yamlOptionalString(root, "server", "token")
	tokenHeader, _ := yamlOptionalString(root, "server", "token-header")
	if token == "" && tokenHeader != "" && tokenHeader != "Trivy-Token" {
		findings = append(findings, newTrivyFinding(src, "trivy/server", SeverityWarning,
			"server.token-header is customized but server.token is empty",
			"set server.token when customizing server.token-header"))
	}
	return findings
}

func checkTrivyScanOptions(src FileSource, root map[string]any) []Finding {
	priority, ok := yamlOptionalString(root, "scan", "detection-priority")
	if !ok || priority == "" {
		return nil
	}
	switch priority {
	case "precise", "comprehensive":
		return nil
	default:
		return []Finding{newTrivyFinding(src, "trivy/scan-options", SeverityError,
			fmt.Sprintf("scan.detection-priority %q is not valid", priority),
			"use precise or comprehensive")}
	}
}
