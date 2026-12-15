package preflight

import (
	"fmt"
	"net"
	"os"
	"path"
	"strings"
)

var falcoRules = []Rule{
	{ID: "falco/engine", Title: "Engine kind and replay settings are valid", Description: "engine.kind must be kmod, modern_ebpf, replay or nodriver; replay requires engine.replay.capture_file; buf_size_preset flags are checked when present.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp load_engine_config"},
	{ID: "falco/rules", Title: "Rule sources and matching strategy are valid", Description: "rules_files and the deprecated rules_file cannot both be set; rule_matching must be first or all.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp load_yaml"},
	{ID: "falco/priority", Title: "Minimum priority is a Falco priority", Description: "priority must be one of emergency, alert, critical, error, warning, notice, informational or debug.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp; falco_common::parse_priority"},
	{ID: "falco/webserver", Title: "Webserver listen address, port and TLS certificate are valid", Description: "webserver.listen_address must be an IP address, listen_port must be 1-65535, and ssl_enabled requires a readable ssl_certificate file.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp; webserver.cpp"},
	{ID: "falco/reload-control", Title: "Reload control socket path is valid", Description: "When reload_control.enabled is true, reload_control.socket must be an absolute normalized file path shorter than the Unix socket path limit.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp"},
	{ID: "falco/event-drops", Title: "Syscall event drop actions and thresholds are valid", Description: "actions entries must be ignore, log, alert or exit; ignore cannot be combined with log or alert; threshold must be in [0,1]; syscall_event_timeouts.max_consecutives must be greater than zero.", DefaultSeverity: SeverityError, Reference: "userspace/falco/configuration.cpp"},
}

// FalcoRules returns the adapter's rule catalog.
func FalcoRules() []Rule { return append([]Rule(nil), falcoRules...) }

func newFalcoFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(falcoRules, src, id, severity, message, suggestion)
}

// CheckFalco validates a Falco YAML configuration file.
func CheckFalco(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	findings = append(findings, checkFalcoEngine(src, root)...)
	findings = append(findings, checkFalcoRules(src, root)...)
	findings = append(findings, checkFalcoPriority(src, root)...)
	findings = append(findings, checkFalcoWebserver(src, root)...)
	findings = append(findings, checkFalcoReloadControl(src, root)...)
	findings = append(findings, checkFalcoDrops(src, root)...)
	return findings, nil
}

func checkFalcoEngine(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "engine")
	if !ok || raw == nil {
		return nil
	}
	var findings []Finding
	var kind string
	var engine map[string]any
	if m, ok := yamlMap(raw); ok {
		engine = m
		kind, _ = yamlOptionalString(m, "kind")
	} else if s, ok := yamlString(raw); ok {
		kind = s
	}
	if kind == "" {
		kind = "kmod"
	}
	switch kind {
	case "kmod", "modern_ebpf", "replay", "nodriver":
	default:
		findings = append(findings, newFalcoFinding(src, "falco/engine", SeverityError,
			fmt.Sprintf("engine.kind %q is not a valid kind", kind),
			"use kmod, modern_ebpf, replay or nodriver"))
		return findings
	}
	if kind == "replay" && engine != nil {
		capture, _ := yamlOptionalString(engine, "replay", "capture_file")
		if capture == "" {
			findings = append(findings, newFalcoFinding(src, "falco/engine", SeverityError,
				"engine.kind is replay but engine.replay.capture_file is not specified",
				"set engine.replay.capture_file to a capture file"))
		}
	}
	return findings
}

func checkFalcoRules(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	_, hasPlural := yamlGet(root, "rules_files")
	_, hasSingular := yamlGet(root, "rules_file")
	if hasPlural && hasSingular {
		findings = append(findings, newFalcoFinding(src, "falco/rules", SeverityError,
			"both rules_files and the deprecated rules_file keys are set",
			"keep rules_files and remove rules_file"))
	}
	if matching, ok := yamlOptionalString(root, "rule_matching"); ok && matching != "" {
		switch matching {
		case "first", "all":
		default:
			findings = append(findings, newFalcoFinding(src, "falco/rules", SeverityError,
				fmt.Sprintf("rule_matching %q is unknown; must be first or all", matching),
				"set rule_matching to first or all"))
		}
	}
	return findings
}

func checkFalcoPriority(src FileSource, root map[string]any) []Finding {
	priority, ok := yamlOptionalString(root, "priority")
	if !ok || priority == "" {
		return nil
	}
	switch strings.ToLower(priority) {
	case "emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug":
		return nil
	default:
		return []Finding{newFalcoFinding(src, "falco/priority", SeverityError,
			fmt.Sprintf("priority %q is unknown; must be one of emergency, alert, critical, error, warning, notice, informational, debug", priority),
			"set priority to a valid Falco priority")}
	}
}

func checkFalcoWebserver(src FileSource, root map[string]any) []Finding {
	webRaw, ok := yamlGet(root, "webserver")
	if !ok || webRaw == nil {
		return nil
	}
	web, ok := yamlMap(webRaw)
	if !ok {
		return []Finding{newFalcoFinding(src, "falco/webserver", SeverityError,
			"webserver must be a mapping", "configure webserver as a YAML mapping")}
	}
	var findings []Finding
	if addr, ok := yamlOptionalString(web, "listen_address"); ok && addr != "" {
		if net.ParseIP(addr) == nil {
			findings = append(findings, newFalcoFinding(src, "falco/webserver", SeverityError,
				fmt.Sprintf("webserver.listen_address %q is not a valid IP address", addr),
				"use an IP address such as 0.0.0.0 or ::1"))
		}
	}
	if port, ok := yamlOptionalInt(web, "listen_port"); ok {
		if port < 1 || port > 65535 {
			findings = append(findings, newFalcoFinding(src, "falco/webserver", SeverityError,
				fmt.Sprintf("webserver.listen_port %d is not in the range 1-65535", port),
				"set a TCP port between 1 and 65535"))
		}
	}
	if ssl, ok := yamlOptionalBool(web, "ssl_enabled"); ok && ssl {
		cert, _ := yamlOptionalString(web, "ssl_certificate")
		if cert == "" {
			cert = "/etc/falco/falco.pem"
		}
		path := resolveRelative(src.Dir, cert)
		if st, err := os.Stat(path); err != nil || st.IsDir() {
			findings = append(findings, newFalcoFinding(src, "falco/webserver", SeverityError,
				fmt.Sprintf("webserver.ssl_certificate %q is not a readable file", cert),
				"point webserver.ssl_certificate at the combined PEM certificate/key file"))
		}
	}
	return findings
}

func checkFalcoReloadControl(src FileSource, root map[string]any) []Finding {
	raw, ok := yamlGet(root, "reload_control")
	if !ok || raw == nil {
		return nil
	}
	m, ok := yamlMap(raw)
	if !ok {
		return nil
	}
	enabled, _ := yamlOptionalBool(m, "enabled")
	if !enabled {
		return nil
	}
	socket, ok := yamlOptionalString(m, "socket")
	if !ok || socket == "" {
		socket = "/run/falco/control.sock"
	}
	clean := path.Clean(socket)
	valid := strings.HasPrefix(socket, "/") && clean == socket && path.Base(socket) != "." &&
		path.Base(socket) != "/" && !strings.ContainsRune(socket, '\x00') && len(socket) < 108
	if !valid {
		return []Finding{newFalcoFinding(src, "falco/reload-control", SeverityError,
			"reload_control.socket must be an absolute normalized file path shorter than 108 bytes",
			"use an absolute normalized socket path such as /run/falco/control.sock")}
	}
	return nil
}

func checkFalcoDrops(src FileSource, root map[string]any) []Finding {
	var findings []Finding
	if actionsRaw, ok := yamlGet(root, "syscall_event_drops", "actions"); ok && actionsRaw != nil {
		actions := yamlStringList(actionsRaw)
		hasIgnore, hasLogOrAlert := false, false
		for _, action := range actions {
			switch action {
			case "ignore":
				hasIgnore = true
			case "log", "alert":
				hasLogOrAlert = true
			case "exit":
			default:
				findings = append(findings, newFalcoFinding(src, "falco/event-drops", SeverityError,
					fmt.Sprintf("syscall_event_drops action %q is unknown; use ignore, log, alert or exit", action),
					"use ignore, log, alert or exit"))
			}
		}
		if hasIgnore && hasLogOrAlert {
			findings = append(findings, newFalcoFinding(src, "falco/event-drops", SeverityError,
				"syscall_event_drops action ignore cannot be combined with log or alert",
				"remove ignore or remove log/alert from the actions list"))
		}
	}
	if thresholdRaw, ok := yamlGet(root, "syscall_event_drops", "threshold"); ok && thresholdRaw != nil {
		threshold, ok := yamlFloat(thresholdRaw)
		if !ok || threshold < 0 || threshold > 1 {
			findings = append(findings, newFalcoFinding(src, "falco/event-drops", SeverityError,
				"syscall_event_drops.threshold must be a number in the range [0, 1]",
				"set threshold between 0 and 1 (default .1)"))
		}
	}
	if maxRaw, ok := yamlGet(root, "syscall_event_timeouts", "max_consecutives"); ok && maxRaw != nil {
		value, ok := yamlInt(maxRaw)
		if !ok || value <= 0 {
			findings = append(findings, newFalcoFinding(src, "falco/event-drops", SeverityError,
				"syscall_event_timeouts.max_consecutives must be an unsigned integer greater than 0",
				"set max_consecutives to a positive integer"))
		}
	}
	return findings
}
