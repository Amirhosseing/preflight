package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Amirhosseing/preflight/internal/preflight"
)

// runRender resolves a Helm chart or Kustomize root locally and either prints
// the rendered configuration or checks it with the detected adapters.
func runRender(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "Helm chart or Kustomize root directory")
	values := fs.String("values", "", "comma-separated Helm values overlays, applied in order")
	setValues := fs.String("set", "", "comma-separated Helm value overrides, e.g. image.tag=26.0")
	namespace := fs.String("namespace", "", "namespace written into rendered objects")
	check := fs.Bool("check", false, "run the detected adapters against rendered output")
	failOn := fs.String("fail-on", "error", "error, warning, note or none (with -check)")
	format := fs.String("format", "yaml", "yaml, json or markdown")
	output := fs.String("output", "", "write the rendered report to this file")
	outputDir := fs.String("output-dir", "", "write each rendered document to this directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	opts := preflight.RenderOptions{Namespace: *namespace}
	opts.ValueFiles = append(opts.ValueFiles, splitList(*values)...)
	if *setValues != "" {
		opts.SetValues = map[string]string{}
		for _, pair := range splitList(*setValues) {
			key, value, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(key) == "" {
				fmt.Fprintf(stderr, "invalid -set %q: use key=value\n", pair)
				return 2
			}
			opts.SetValues[strings.TrimSpace(key)] = value
		}
	}
	result, err := preflight.RenderAuto(*path, opts)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	if *outputDir != "" {
		written, err := preflight.WriteRendered(result, *outputDir)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "preflight: wrote %d rendered document(s) to %s\n", len(written), *outputDir)
	}
	var report preflight.Report
	var names []string
	if *check {
		report, names, err = preflight.CheckRendered(result)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		if len(names) == 0 {
			fmt.Fprintln(stderr, "preflight: no adapter config detected in rendered output")
		}
	}
	threshold, err := preflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var data []byte
	switch *format {
	case "yaml":
		data = renderRenderedYAML(result)
	case "json":
		type jsonDoc struct {
			Source string `json:"source"`
			Kind   string `json:"kind,omitempty"`
			Name   string `json:"name,omitempty"`
			YAML   string `json:"yaml"`
		}
		docs := make([]jsonDoc, 0, len(result.Docs))
		for _, doc := range result.Docs {
			docs = append(docs, jsonDoc{Source: doc.Source, Kind: doc.Kind, Name: doc.Name, YAML: string(doc.YAML)})
		}
		payload := struct {
			Kind       string                        `json:"kind"`
			Root       string                        `json:"root"`
			Notes      []string                      `json:"notes,omitempty"`
			Documents  []jsonDoc                     `json:"documents"`
			Detections []preflight.RenderedDetection `json:"detections,omitempty"`
			Findings   []preflight.Finding           `json:"findings,omitempty"`
			Adapters   []string                      `json:"adapters,omitempty"`
		}{
			Kind: result.Kind, Root: result.Root, Notes: result.Notes, Documents: docs,
			Detections: preflight.DetectRendered(result), Findings: report.Findings, Adapters: names,
		}
		data = renderJSON(payload)
	case "markdown":
		data = []byte(preflight.RenderMarkdown(result) + "\n")
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use yaml, json or markdown\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if *output == "" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	} else if err := os.WriteFile(*output, data, 0o644); err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	if *check && threshold != "" && report.AtLeast(threshold) {
		return 1
	}
	return 0
}

// renderRenderedYAML concatenates rendered documents with separators, in a
// stable order, so the output can be diffed or piped into another tool.
func renderRenderedYAML(result preflight.RenderResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# rendered %s: %s (%d document(s))\n", result.Kind, filepath.ToSlash(result.Root), len(result.Docs))
	for _, note := range result.Notes {
		fmt.Fprintf(&b, "# note: %s\n", note)
	}
	for _, doc := range result.Docs {
		fmt.Fprintf(&b, "---\n# source: %s\n", doc.Source)
		b.Write(doc.YAML)
	}
	return []byte(b.String())
}
