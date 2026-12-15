package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const falcoValidYAML = `
engine:
  kind: modern_ebpf
priority: debug
rule_matching: first
webserver:
  enabled: false
  listen_address: 0.0.0.0
  listen_port: 8765
reload_control:
  enabled: false
syscall_event_drops:
  threshold: 0.1
  actions:
    - log
    - alert
syscall_event_timeouts:
  max_consecutives: 1000
`

func falcoRule(t *testing.T, dir, content, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckFalco(FileSource{File: "falco.yaml", Dir: dir, Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckFalco: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestFalcoValidConfig(t *testing.T) {
	t.Parallel()
	if got := falcoRule(t, ".", falcoValidYAML, ""); len(got) != 0 {
		t.Fatalf("valid Falco config findings=%+v", got)
	}
}

func TestFalcoEngineRulesPriority(t *testing.T) {
	t.Parallel()
	env := strings.Replace(falcoValidYAML, "kind: modern_ebpf", "kind: invalid", 1)
	if got := falcoRule(t, ".", env, "falco/engine"); len(got) != 1 {
		t.Fatalf("bad engine findings=%+v, want one", got)
	}
	replay := strings.Replace(falcoValidYAML, "kind: modern_ebpf", "kind: replay", 1)
	if got := falcoRule(t, ".", replay, "falco/engine"); len(got) != 1 {
		t.Fatalf("replay no capture findings=%+v, want one", got)
	}
	replayOK := strings.Replace(falcoValidYAML, "kind: modern_ebpf", "kind: replay\n  replay:\n    capture_file: /tmp/capture.scap", 1)
	if got := falcoRule(t, ".", replayOK, "falco/engine"); len(got) != 0 {
		t.Fatalf("replay capture findings=%+v", got)
	}
	bothRules := falcoValidYAML + "\nrules_files: [/etc/falco/falco_rules.yaml]\nrules_file: [/etc/falco/falco_rules.yaml]\n"
	if got := falcoRule(t, ".", bothRules, "falco/rules"); len(got) != 1 {
		t.Fatalf("both rules keys findings=%+v, want one", got)
	}
	badMatching := strings.Replace(falcoValidYAML, "rule_matching: first", "rule_matching: random", 1)
	if got := falcoRule(t, ".", badMatching, "falco/rules"); len(got) != 1 {
		t.Fatalf("bad matching findings=%+v, want one", got)
	}
	badPriority := strings.Replace(falcoValidYAML, "priority: debug", "priority: verbose", 1)
	if got := falcoRule(t, ".", badPriority, "falco/priority"); len(got) != 1 {
		t.Fatalf("bad priority findings=%+v, want one", got)
	}
}

func TestFalcoWebserverReloadDrops(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert := filepath.Join(dir, "falco.pem")
	if err := os.WriteFile(cert, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	badWeb := strings.Replace(falcoValidYAML, "listen_address: 0.0.0.0", "listen_address: not-an-ip", 1)
	if got := falcoRule(t, ".", badWeb, "falco/webserver"); len(got) != 1 {
		t.Fatalf("bad listen address findings=%+v, want one", got)
	}
	badPort := strings.Replace(falcoValidYAML, "listen_port: 8765", "listen_port: 70000", 1)
	if got := falcoRule(t, ".", badPort, "falco/webserver"); len(got) != 1 {
		t.Fatalf("bad listen port findings=%+v, want one", got)
	}
	ssl := strings.Replace(falcoValidYAML, "  listen_port: 8765", "  listen_port: 8765\n  ssl_enabled: true\n  ssl_certificate: "+cert, 1)
	if got := falcoRule(t, dir, ssl, "falco/webserver"); len(got) != 0 {
		t.Fatalf("valid ssl findings=%+v", got)
	}
	sslMissing := strings.Replace(ssl, cert, filepath.Join(dir, "missing.pem"), 1)
	if got := falcoRule(t, dir, sslMissing, "falco/webserver"); len(got) != 1 {
		t.Fatalf("missing ssl findings=%+v, want one", got)
	}
	reload := strings.Replace(falcoValidYAML, "reload_control:\n  enabled: false", "reload_control:\n  enabled: true\n  socket: relative.sock", 1)
	if got := falcoRule(t, ".", reload, "falco/reload-control"); len(got) != 1 {
		t.Fatalf("bad reload socket findings=%+v, want one", got)
	}
	reloadOK := strings.Replace(falcoValidYAML, "reload_control:\n  enabled: false", "reload_control:\n  enabled: true\n  socket: /run/falco/control.sock", 1)
	if got := falcoRule(t, ".", reloadOK, "falco/reload-control"); len(got) != 0 {
		t.Fatalf("valid reload findings=%+v", got)
	}
	badAction := strings.Replace(falcoValidYAML, "    - log\n    - alert", "    - ignore\n    - log\n    - explode", 1)
	if got := falcoRule(t, ".", badAction, "falco/event-drops"); len(got) != 2 {
		t.Fatalf("drop actions findings=%+v, want two", got)
	}
	badThreshold := strings.Replace(falcoValidYAML, "threshold: 0.1", "threshold: 1.5", 1)
	if got := falcoRule(t, ".", badThreshold, "falco/event-drops"); len(got) != 1 {
		t.Fatalf("bad threshold findings=%+v, want one", got)
	}
	badMax := strings.Replace(falcoValidYAML, "max_consecutives: 1000", "max_consecutives: 0", 1)
	if got := falcoRule(t, ".", badMax, "falco/event-drops"); len(got) != 1 {
		t.Fatalf("bad max consecutives findings=%+v, want one", got)
	}
}
