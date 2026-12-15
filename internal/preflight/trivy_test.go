package preflight

import (
	"strings"
	"testing"
)

const trivyValidYAML = `
format: table
report: all
severity: HIGH,CRITICAL
scan:
  scanners:
    - vuln
    - secret
  detection-priority: precise
db:
  skip-update: true
server:
  listen: localhost:4954
  addr: http://localhost:4954
`

func trivyFindings(t *testing.T, content, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckTrivy(FileSource{File: "trivy.yaml", Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckTrivy: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestTrivyValidConfig(t *testing.T) {
	t.Parallel()
	if got := trivyFindings(t, trivyValidYAML, ""); len(got) != 0 {
		t.Fatalf("valid Trivy config findings=%+v", got)
	}
}

func TestTrivyFormatSeverityScanners(t *testing.T) {
	t.Parallel()
	badFormat := strings.Replace(trivyValidYAML, "format: table", "format: xml", 1)
	if got := trivyFindings(t, badFormat, "trivy/format"); len(got) != 1 {
		t.Fatalf("bad format findings=%+v, want one", got)
	}
	badReport := strings.Replace(trivyValidYAML, "report: all", "report: detailed", 1)
	if got := trivyFindings(t, badReport, "trivy/format"); len(got) != 1 {
		t.Fatalf("bad report findings=%+v, want one", got)
	}
	badSeverity := strings.Replace(trivyValidYAML, "severity: HIGH,CRITICAL", "severity: HIGH,SEVERE", 1)
	if got := trivyFindings(t, badSeverity, "trivy/severity"); len(got) != 1 {
		t.Fatalf("bad severity findings=%+v, want one", got)
	}
	goodAliases := strings.Replace(trivyValidYAML, "    - vuln\n    - secret", "    - vulnerability\n    - misconf\n    - license", 1)
	if got := trivyFindings(t, goodAliases, "trivy/scanners"); len(got) != 0 {
		t.Fatalf("alias scanners findings=%+v", got)
	}
	badScanner := strings.Replace(trivyValidYAML, "    - secret", "    - malware", 1)
	if got := trivyFindings(t, badScanner, "trivy/scanners"); len(got) != 1 {
		t.Fatalf("bad scanner findings=%+v, want one", got)
	}
	badPriority := strings.Replace(trivyValidYAML, "detection-priority: precise", "detection-priority: fastest", 1)
	if got := trivyFindings(t, badPriority, "trivy/scan-options"); len(got) != 1 {
		t.Fatalf("bad priority findings=%+v, want one", got)
	}
}

func TestTrivyDBAndServer(t *testing.T) {
	t.Parallel()
	conflict := strings.Replace(trivyValidYAML, "db:\n  skip-update: true", "db:\n  skip-update: true\n  download-only: true", 1)
	if got := trivyFindings(t, conflict, "trivy/db"); len(got) != 1 {
		t.Fatalf("db conflict findings=%+v, want one", got)
	}
	javaConflict := strings.Replace(trivyValidYAML, "db:\n  skip-update: true", "db:\n  skip-update: true\n  download-java-only: true\n  java-skip-update: true", 1)
	if got := trivyFindings(t, javaConflict, "trivy/db"); len(got) != 1 {
		t.Fatalf("java db conflict findings=%+v, want one", got)
	}
	badRepo := strings.Replace(trivyValidYAML, "db:\n  skip-update: true", "db:\n  skip-update: true\n  repository:\n    - https://ghcr.io/aquasecurity/trivy-db", 1)
	if got := trivyFindings(t, badRepo, "trivy/db"); len(got) != 1 {
		t.Fatalf("bad repo findings=%+v, want one", got)
	}
	badScheme := strings.Replace(trivyValidYAML, "addr: http://localhost:4954", "addr: grpc://localhost:4954", 1)
	if got := trivyFindings(t, badScheme, "trivy/server"); len(got) != 1 {
		t.Fatalf("bad scheme findings=%+v, want one", got)
	}
	noScheme := strings.Replace(trivyValidYAML, "addr: http://localhost:4954", "addr: localhost:4954", 1)
	if got := trivyFindings(t, noScheme, "trivy/server"); len(got) != 1 {
		t.Fatalf("no scheme findings=%+v, want one", got)
	}
	badListen := strings.Replace(trivyValidYAML, "listen: localhost:4954", "listen: not-an-address", 1)
	if got := trivyFindings(t, badListen, "trivy/server"); len(got) != 1 {
		t.Fatalf("bad listen findings=%+v, want one", got)
	}
	tokenHeader := strings.Replace(trivyValidYAML, "  addr: http://localhost:4954", "  addr: http://localhost:4954\n  token-header: X-Custom-Token", 1)
	if got := trivyFindings(t, tokenHeader, "trivy/server"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("token header findings=%+v, want one warning", got)
	}
}
