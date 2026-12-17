package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// actionInput reads a GitHub Action input from the INPUT_* environment.
func actionInput(name string) string {
	return strings.TrimSpace(os.Getenv("INPUT_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))))
}

func actionEnabled(name string, fallback bool) bool {
	raw := strings.ToLower(actionInput(name))
	if raw == "" {
		return fallback
	}
	return raw == "true"
}

// runAction turns GitHub Action inputs into one preflight invocation. Docker
// container actions receive inputs as INPUT_* variables, so the image can serve
// both the default check and the render command without a shell.
func runAction(args []string, stdout, stderr io.Writer) int {
	command := strings.ToLower(actionInput("command"))
	if command == "" {
		command = "check"
	}
	var cliArgs []string
	switch command {
	case "check":
		cliArgs = append(cliArgs, "check")
		add := func(flag, value string) {
			if value != "" {
				cliArgs = append(cliArgs, "-"+flag+"="+value)
			}
		}
		add("adapter", orDefault(actionInput("adapter"), "auto"))
		add("path", orDefault(actionInput("path"), "."))
		add("env-file", actionInput("env-file"))
		add("baseline", actionInput("baseline"))
		add("fail-on", orDefault(actionInput("fail-on"), "error"))
		add("sarif-output", actionInput("sarif-output"))
		add("exclude", actionInput("exclude"))
		add("since", actionInput("since"))
		if actionEnabled("from-env", false) {
			cliArgs = append(cliArgs, "-from-env")
		}
		if actionEnabled("github-summary", true) {
			cliArgs = append(cliArgs, "-github-summary")
		}
		if actionEnabled("github-output", true) {
			cliArgs = append(cliArgs, "-github-output")
		}
		if actionEnabled("annotations", true) {
			cliArgs = append(cliArgs, "-annotations")
		}
		if actionEnabled("allow-empty", false) {
			cliArgs = append(cliArgs, "-allow-empty")
		}
		if actionEnabled("changed-only", false) {
			cliArgs = append(cliArgs, "-changed-only")
		}
	case "render":
		cliArgs = append(cliArgs, "render")
		add := func(flag, value string) {
			if value != "" {
				cliArgs = append(cliArgs, "-"+flag+"="+value)
			}
		}
		add("path", orDefault(actionInput("path"), "."))
		add("values", actionInput("values"))
		add("set", actionInput("set"))
		add("namespace", actionInput("namespace"))
		add("fail-on", orDefault(actionInput("fail-on"), "error"))
		add("format", orDefault(actionInput("format"), "yaml"))
		add("output", actionInput("output"))
		add("output-dir", actionInput("output-dir"))
		if actionEnabled("check", true) {
			cliArgs = append(cliArgs, "-check")
		}
	default:
		fmt.Fprintf(stderr, "unsupported command %q: use check or render\n", command)
		return 2
	}
	return run(cliArgs, stdout, stderr)
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
