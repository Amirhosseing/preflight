package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const crowdsecValidYAML = `
common:
  log_media: stdout
  log_level: info
  log_format: text
prometheus:
  enabled: true
  level: full
  listen_port: 6060
pprof:
  enabled: true
  listen_port: 6092
db_config:
  type: sqlite
  db_path: /var/lib/crowdsec/data/crowdsec.db
api:
  server:
    listen_uri: 127.0.0.1:8080
    log_level: info
`

func crowdsecFindings(t *testing.T, dir, content, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckCrowdsec(FileSource{File: "config.yaml", Dir: dir, Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckCrowdsec: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestCrowdsecValidConfig(t *testing.T) {
	t.Parallel()
	if got := crowdsecFindings(t, ".", crowdsecValidYAML, ""); len(got) != 0 {
		t.Fatalf("valid CrowdSec config findings=%+v", got)
	}
}

func TestCrowdsecUnknownFieldsAndLogging(t *testing.T) {
	t.Parallel()
	unknown := crowdsecValidYAML + "\nsimulation: true\n"
	if got := crowdsecFindings(t, ".", unknown, "crowdsec/unknown-fields"); len(got) != 1 {
		t.Fatalf("unknown field findings=%+v, want one", got)
	}
	badLog := strings.Replace(crowdsecValidYAML, "  log_media: stdout", "  log_media: kafka", 1)
	badLog = strings.Replace(badLog, "  log_format: text", "  log_format: xml", 1)
	badLog = strings.Replace(badLog, "  log_level: info", "  log_level: verbose", 1)
	if got := crowdsecFindings(t, ".", badLog, "crowdsec/logging"); len(got) != 3 {
		t.Fatalf("bad logging findings=%+v, want three", got)
	}
}

func TestCrowdsecDatabase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "db")
	noDB := strings.Replace(crowdsecValidYAML, "db_config:\n  type: sqlite\n  db_path: /var/lib/crowdsec/data/crowdsec.db\n", "", 1)
	if got := crowdsecFindings(t, ".", noDB, "crowdsec/database"); len(got) != 1 {
		t.Fatalf("missing db findings=%+v, want one", got)
	}
	badType := strings.Replace(crowdsecValidYAML, "type: sqlite", "type: duckdb", 1)
	if got := crowdsecFindings(t, ".", badType, "crowdsec/database"); len(got) != 1 {
		t.Fatalf("bad type findings=%+v, want one", got)
	}
	noPath := strings.Replace(crowdsecValidYAML, "  db_path: /var/lib/crowdsec/data/crowdsec.db\n", "", 1)
	if got := crowdsecFindings(t, ".", noPath, "crowdsec/database"); len(got) != 1 {
		t.Fatalf("no sqlite path findings=%+v, want one", got)
	}
	mysql := strings.Replace(crowdsecValidYAML, "  type: sqlite\n  db_path: /var/lib/crowdsec/data/crowdsec.db", "  type: mysql\n  user: crowdsec\n  password: secret\n  db_name: crowdsec\n  host: db.example.com\n  port: 3306", 1)
	if got := crowdsecFindings(t, ".", mysql, "crowdsec/database"); len(got) != 0 {
		t.Fatalf("valid mysql findings=%+v", got)
	}
	mysqlHalf := strings.Replace(mysql, "  port: 3306", "  port: 3306\n  ssl_client_cert: "+cert, 1)
	if got := crowdsecFindings(t, dir, mysqlHalf, "crowdsec/database"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("mysql ssl half findings=%+v, want one warning", got)
	}
	mysqlTLS := strings.Replace(mysql, "  port: 3306", "  port: 3306\n  ssl_client_cert: "+cert+"\n  ssl_client_key: "+key, 1)
	if got := crowdsecFindings(t, dir, mysqlTLS, "crowdsec/database"); len(got) != 0 {
		t.Fatalf("valid mysql tls findings=%+v", got)
	}
	mysqlBadCA := strings.Replace(mysql, "  port: 3306", "  port: 3306\n  ssl_ca_cert: missing.pem", 1)
	if got := crowdsecFindings(t, dir, mysqlBadCA, "crowdsec/database"); len(got) != 1 {
		t.Fatalf("missing ca findings=%+v, want one", got)
	}
}

func TestCrowdsecAPIServerAndMetrics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "api")
	noListen := strings.Replace(crowdsecValidYAML, "    listen_uri: 127.0.0.1:8080\n", "", 1)
	if got := crowdsecFindings(t, ".", noListen, "crowdsec/api-server"); len(got) != 1 {
		t.Fatalf("no listen findings=%+v, want one", got)
	}
	disabled := strings.Replace(noListen, "  server:\n", "  server:\n    enable: false\n", 1)
	if got := crowdsecFindings(t, ".", disabled, "crowdsec/api-server"); len(got) != 0 {
		t.Fatalf("disabled api findings=%+v", got)
	}
	tlsYAML := strings.Replace(crowdsecValidYAML, "    listen_uri: 127.0.0.1:8080", "    listen_uri: 127.0.0.1:8080\n    tls:\n      cert_file: "+cert+"\n      key_file: "+key+"\n      client_verification: VerifyClientCertIfGiven", 1)
	if got := crowdsecFindings(t, dir, tlsYAML, "crowdsec/api-server"); len(got) != 0 {
		t.Fatalf("valid tls findings=%+v", got)
	}
	halfTLS := strings.Replace(tlsYAML, "      key_file: "+key+"\n", "", 1)
	if got := crowdsecFindings(t, dir, halfTLS, "crowdsec/api-server"); len(got) != 1 {
		t.Fatalf("half tls findings=%+v, want one", got)
	}
	badVerification := strings.Replace(tlsYAML, "VerifyClientCertIfGiven", "VerifyNothing", 1)
	if got := crowdsecFindings(t, dir, badVerification, "crowdsec/api-server"); len(got) != 1 {
		t.Fatalf("bad verification findings=%+v, want one", got)
	}
	insecure := strings.Replace(tlsYAML, "VerifyClientCertIfGiven", "RequestClientCert", 1)
	if got := crowdsecFindings(t, dir, insecure, "crowdsec/api-server"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("insecure verification findings=%+v, want one warning", got)
	}
	badMetrics := strings.Replace(crowdsecValidYAML, "  level: full", "  level: verbose", 1)
	badMetrics = strings.Replace(badMetrics, "  listen_port: 6060", "  listen_port: 70000", 1)
	badMetrics = strings.Replace(badMetrics, "  listen_port: 6092", "  listen_port: -1", 1)
	if got := crowdsecFindings(t, ".", badMetrics, "crowdsec/metrics"); len(got) != 3 {
		t.Fatalf("bad metrics findings=%+v, want three", got)
	}
	_, _ = os.Stat(filepath.Join(dir, "x"))
}
