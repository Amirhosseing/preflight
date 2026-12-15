package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Amirhosseing/preflight/internal/preflight"
)

const usage = `preflight - runtime-aware configuration preflight

Usage:
  preflight check [flags]
  preflight version

Flags for check:
  -adapter goiabada     configuration adapter: goiabada, oauth2-proxy or vaultwarden
  -path .               directory holding .env, or a dotenv file
  -env-file FILE        explicit dotenv file (overrides -path)
  -from-env             read the process environment instead of a file
  -format text          output format: text, json or sarif
  -output FILE          write the report to FILE instead of stdout
  -sarif-output FILE    also write a SARIF report to FILE
  -fail-on error        exit 1 on findings at or above: error, warning, note, none

Exit codes:
  0  no findings at or above -fail-on
  1  findings at or above -fail-on
  2  usage or I/O error

The adapters are goiabada, vaultwarden and oauth2-proxy. The checks mirror the
rules each product applies at start and on write; see docs/checks.md.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "preflight 0.2.0")
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", "goiabada", "configuration adapter")
	path := fs.String("path", ".", "directory holding .env, or a dotenv file")
	envFile := fs.String("env-file", "", "explicit dotenv file")
	fromEnv := fs.Bool("from-env", false, "read the process environment")
	format := fs.String("format", "text", "text, json or sarif")
	output := fs.String("output", "", "write the report to this file")
	sarifOutput := fs.String("sarif-output", "", "also write SARIF to this file")
	failOn := fs.String("fail-on", "error", "error, warning, note or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	threshold, err := preflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	target := *path
	if *envFile != "" {
		target = *envFile
	}
	report, err := preflight.Run(*adapter, target, *fromEnv)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}

	var rendered []byte
	switch *format {
	case "text":
		rendered = renderText(report)
	case "json":
		payload := struct {
			Adapter  string              `json:"adapter"`
			Path     string              `json:"path"`
			Summary  preflight.Summary   `json:"summary"`
			Findings []preflight.Finding `json:"findings"`
		}{report.Adapter, report.Path, report.Summarize(), report.Findings}
		if payload.Findings == nil {
			payload.Findings = []preflight.Finding{}
		}
		rendered, err = json.MarshalIndent(payload, "", "  ")
		if err == nil {
			rendered = append(rendered, '\n')
		}
	case "sarif":
		rules, rerr := preflight.Rules(*adapter)
		if rerr != nil {
			fmt.Fprintln(stderr, "preflight:", rerr)
			return 2
		}
		rendered, err = json.MarshalIndent(preflight.SARIF(rules, report), "", "  ")
		if err == nil {
			rendered = append(rendered, '\n')
		}
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json or sarif\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	if *output == "" {
		if _, err := stdout.Write(rendered); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	} else if err := os.WriteFile(*output, rendered, 0o644); err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}

	if *sarifOutput != "" {
		rules, rerr := preflight.Rules(*adapter)
		if rerr != nil {
			fmt.Fprintln(stderr, "preflight:", rerr)
			return 2
		}
		doc, jerr := json.MarshalIndent(preflight.SARIF(rules, report), "", "  ")
		if jerr != nil {
			fmt.Fprintln(stderr, "preflight:", jerr)
			return 2
		}
		if err := os.WriteFile(*sarifOutput, append(doc, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}

	if report.AtLeast(threshold) {
		return 1
	}
	return 0
}

func renderText(report preflight.Report) []byte {
	var b []byte
	buf := &sliceWriter{&b}
	_ = preflight.WriteText(buf, report)
	return b
}

type sliceWriter struct{ b *[]byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}
