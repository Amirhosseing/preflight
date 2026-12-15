package preflight

import (
	"strings"
	"testing"
)

const tetragonValidYAML = `
tetragon:
  exportFilename: tetragon.log
  exportFilePerm: "600"
  exportRateLimit: -1
  processCacheGCInterval: 30s
  prometheus:
    enabled: true
    address: ""
    port: 2112
  grpc:
    enabled: true
    address: "unix:///var/run/tetragon/tetragon.sock"
    tls:
      enabled: false
  healthGrpc:
    enabled: true
    port: 6789
  gops:
    enabled: false
    port: 8118
  pprof:
    enabled: false
    port: 6060
`

func tetragonFindings(t *testing.T, content, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckTetragon(FileSource{File: "values.yaml", Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckTetragon: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestTetragonValidValues(t *testing.T) {
	t.Parallel()
	if got := tetragonFindings(t, tetragonValidYAML, ""); len(got) != 0 {
		t.Fatalf("valid Tetragon values findings=%+v", got)
	}
}

func TestTetragonExportProcessCachePorts(t *testing.T) {
	t.Parallel()
	badPerm := strings.Replace(tetragonValidYAML, `exportFilePerm: "600"`, `exportFilePerm: "99z"`, 1)
	if got := tetragonFindings(t, badPerm, "tetragon/export-log"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("bad perm findings=%+v, want one warning", got)
	}
	badRate := strings.Replace(tetragonValidYAML, "exportRateLimit: -1", "exportRateLimit: unlimited", 1)
	if got := tetragonFindings(t, badRate, "tetragon/export-log"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("bad rate findings=%+v, want one warning", got)
	}
	noExport := strings.Replace(tetragonValidYAML, "exportFilename: tetragon.log", `exportFilename: ""`, 1)
	noExport = strings.Replace(noExport, `exportFilePerm: "600"`, `exportFilePerm: "bad"`, 1)
	if got := tetragonFindings(t, noExport, "tetragon/export-log"); len(got) != 0 {
		t.Fatalf("disabled export findings=%+v", got)
	}
	badGC := strings.Replace(tetragonValidYAML, "processCacheGCInterval: 30s", "processCacheGCInterval: 0s", 1)
	if got := tetragonFindings(t, badGC, "tetragon/process-cache"); len(got) != 1 {
		t.Fatalf("bad gc findings=%+v, want one", got)
	}
	badDuration := strings.Replace(tetragonValidYAML, "processCacheGCInterval: 30s", "processCacheGCInterval: forever", 1)
	if got := tetragonFindings(t, badDuration, "tetragon/process-cache"); len(got) != 1 {
		t.Fatalf("bad duration findings=%+v, want one", got)
	}
	badPort := strings.Replace(tetragonValidYAML, "port: 2112", "port: 70000", 1)
	badPort = strings.Replace(badPort, "port: 6789", "port: 0", 1)
	if got := tetragonFindings(t, badPort, "tetragon/ports"); len(got) != 2 {
		t.Fatalf("bad ports findings=%+v, want two", got)
	}
}

func TestTetragonGRPCTLS(t *testing.T) {
	t.Parallel()
	badAddress := strings.Replace(tetragonValidYAML, `address: "unix:///var/run/tetragon/tetragon.sock"`, `address: "not an address"`, 1)
	if got := tetragonFindings(t, badAddress, "tetragon/grpc-tls"); len(got) != 1 {
		t.Fatalf("bad address findings=%+v, want one", got)
	}
	tlsUnix := strings.Replace(tetragonValidYAML, "    tls:\n      enabled: false", "    tls:\n      enabled: true\n      auto:\n        enabled: true", 1)
	if got := tetragonFindings(t, tlsUnix, "tetragon/grpc-tls"); len(got) != 1 {
		t.Fatalf("tls unix findings=%+v, want one", got)
	}
	validTLS := strings.Replace(tetragonValidYAML, `address: "unix:///var/run/tetragon/tetragon.sock"`, `address: "127.0.0.1:54321"`, 1)
	validTLS = strings.Replace(validTLS, "    tls:\n      enabled: false", "    tls:\n      enabled: true\n      auto:\n        enabled: true", 1)
	if got := tetragonFindings(t, validTLS, "tetragon/grpc-tls"); len(got) != 0 {
		t.Fatalf("valid tls findings=%+v", got)
	}
	noSecret := strings.Replace(validTLS, "        enabled: true", "        enabled: false", 1)
	if got := tetragonFindings(t, noSecret, "tetragon/grpc-tls"); len(got) != 1 {
		t.Fatalf("no secret findings=%+v, want one", got)
	}
	withSecret := strings.Replace(noSecret, "      enabled: true\n      auto:", "      enabled: true\n      server:\n        existingSecret: tetragon-grpc-tls\n      auto:", 1)
	if got := tetragonFindings(t, withSecret, "tetragon/grpc-tls"); len(got) != 0 {
		t.Fatalf("existing secret findings=%+v", got)
	}
	missingSection := "exportFilename: x\n"
	if got := tetragonFindings(t, missingSection, ""); len(got) == 0 {
		t.Fatal("missing tetragon section was not reported")
	}
}
