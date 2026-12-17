package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// actionInput reads a GitHub Action input from the INPUT_* environment. Docker
// actions receive names verbatim, so both INPUT_FOO_BAR and INPUT_FOO-BAR are
// accepted.
func actionInput(name string) string {
	upper := strings.ToUpper(name)
	for _, key := range []string{
		"INPUT_" + strings.ReplaceAll(upper, "-", "_"),
		"INPUT_" + upper,
	} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

// actionOverrides parses -key=value pairs supplied by action.yml. GitHub only
// rewrites spaces in input names, so dashes are preserved in INPUT_* variables;
// passing the values as explicit arguments keeps every input reliable.
func actionOverrides(args []string, stderr io.Writer) (map[string]string, bool) {
	values := map[string]string{}
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			fmt.Fprintf(stderr, "unexpected action argument %q\n", arg)
			return nil, false
		}
		name := strings.TrimLeft(arg, "-")
		if key, value, ok := strings.Cut(name, "="); ok {
			values[key] = value
		} else {
			values[name] = "true"
		}
	}
	return values, true
}

// resolveActionInput prefers an explicit action.yml argument over the
// environment, then falls back to the given default.
func resolveActionInput(values map[string]string, name, fallback string) string {
	if value, ok := values[name]; ok {
		return strings.TrimSpace(value)
	}
	if value := actionInput(name); value != "" {
		return value
	}
	return fallback
}

func resolveActionFlag(values map[string]string, name string, fallback bool) bool {
	raw := strings.ToLower(resolveActionInput(values, name, ""))
	if raw == "" {
		return fallback
	}
	return raw == "true"
}

// runAction turns Action inputs into one preflight invocation. Docker container
// actions receive inputs as INPUT_* variables, so the image can serve both the
// default check and the render command without a shell.
func runAction(args []string, stdout, stderr io.Writer) int {
	values, ok := actionOverrides(args, stderr)
	if !ok {
		return 2
	}
	command := strings.ToLower(resolveActionInput(values, "command", "check"))
	var cliArgs []string
	add := func(flag, value string) {
		if value != "" {
			cliArgs = append(cliArgs, "-"+flag+"="+value)
		}
	}
	switch command {
	case "check":
		cliArgs = append(cliArgs, "check")
		add("adapter", resolveActionInput(values, "adapter", "auto"))
		add("path", resolveActionInput(values, "path", "."))
		add("env-file", resolveActionInput(values, "env-file", ""))
		add("baseline", resolveActionInput(values, "baseline", ""))
		add("fail-on", resolveActionInput(values, "fail-on", "error"))
		add("sarif-output", resolveActionInput(values, "sarif-output", ""))
		add("exclude", resolveActionInput(values, "exclude", ""))
		add("since", resolveActionInput(values, "since", ""))
		if resolveActionFlag(values, "from-env", false) {
			cliArgs = append(cliArgs, "-from-env")
		}
		if resolveActionFlag(values, "github-summary", true) {
			cliArgs = append(cliArgs, "-github-summary")
		}
		if resolveActionFlag(values, "github-output", true) {
			cliArgs = append(cliArgs, "-github-output")
		}
		if resolveActionFlag(values, "annotations", true) {
			cliArgs = append(cliArgs, "-annotations")
		}
		if resolveActionFlag(values, "allow-empty", false) {
			cliArgs = append(cliArgs, "-allow-empty")
		}
		if resolveActionFlag(values, "changed-only", false) {
			cliArgs = append(cliArgs, "-changed-only")
		}
	case "render":
		cliArgs = append(cliArgs, "render")
		add("path", resolveActionInput(values, "path", "."))
		add("values", resolveActionInput(values, "values", ""))
		add("set", resolveActionInput(values, "set", ""))
		add("namespace", resolveActionInput(values, "namespace", ""))
		add("fail-on", resolveActionInput(values, "fail-on", "error"))
		add("format", resolveActionInput(values, "format", "yaml"))
		add("output", resolveActionInput(values, "output", ""))
		add("output-dir", resolveActionInput(values, "output-dir", ""))
		if resolveActionFlag(values, "check", true) {
			cliArgs = append(cliArgs, "-check")
		}
	default:
		fmt.Fprintf(stderr, "unsupported command %q: use check or render\n", command)
		return 2
	}
	return run(cliArgs, stdout, stderr)
}
