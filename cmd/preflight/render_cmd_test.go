package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exampleChart(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "examples", "render", "dex")
	if _, err := os.Stat(filepath.Join(dir, "Chart.yaml")); err != nil {
		t.Fatalf("example chart missing: %v", err)
	}
	return dir
}

func TestRenderCommandYAML(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"render", "-path", exampleChart(t), "-namespace", "identity"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("render exit=%d stderr=%s", code, errOut.String())
	}
	text := out.String()
	for _, want := range []string{"# rendered helm", "# source: configmap.yaml", "namespace: identity", "kind: ConfigMap"} {
		if !strings.Contains(text, want) {
			t.Fatalf("render output missing %q:\n%s", want, text)
		}
	}
}

func TestRenderCommandCheckJSON(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"render", "-path", exampleChart(t), "-check", "-format", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("render check exit=%d stderr=%s\n%s", code, errOut.String(), out.String())
	}
	var doc struct {
		Kind       string `json:"kind"`
		Documents  []any  `json:"documents"`
		Detections []struct {
			Adapter string `json:"adapter"`
			Source  string `json:"source"`
		} `json:"detections"`
		Adapters []string `json:"adapters"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("render JSON invalid: %v\n%s", err, out.String())
	}
	if doc.Kind != "helm" || len(doc.Documents) != 1 {
		t.Fatalf("unexpected render result: %+v", doc)
	}
	if len(doc.Adapters) != 1 || doc.Adapters[0] != "dex" {
		t.Fatalf("adapters=%v", doc.Adapters)
	}
	if len(doc.Detections) != 1 || !strings.Contains(doc.Detections[0].Source, "config.yaml") {
		t.Fatalf("detections=%+v", doc.Detections)
	}
}

func TestRenderCommandFailsOnUnsafeValues(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"render", "-path", exampleChart(t), "-set", "tlsMinVersion=1.0", "-check", "-format", "json"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("render check exit=%d, want 1; stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "dex/tls-options") {
		t.Fatalf("expected dex/tls-options finding:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"render", "-path", exampleChart(t), "-set", "tlsMinVersion=1.0", "-check", "-fail-on", "none"}, &out, &errOut); code != 0 {
		t.Fatalf("fail-on none exit=%d", code)
	}
}

func TestRenderCommandRequiredValue(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"render", "-path", exampleChart(t), "-set", "issuer=", "-check"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("render exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "issuer is required") {
		t.Fatalf("expected required() error: %s", errOut.String())
	}
}

func TestRenderCommandValuesOverlayAndOutputDir(t *testing.T) {
	t.Parallel()
	chart := exampleChart(t)
	outDir := t.TempDir()
	var out, errOut bytes.Buffer
	code := run([]string{"render", "-path", chart,
		"-values", filepath.Join(chart, "values-prod.yaml"),
		"-namespace", "identity",
		"-output-dir", outDir,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("render exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "issuer: https://sso.example.com") {
		t.Fatalf("overlay not applied:\n%s", out.String())
	}
	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("output dir has %d files: %v", len(entries), err)
	}
}

func TestRenderCommandRejectsPlainDirectory(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := run([]string{"render", "-path", t.TempDir()}, &out, &errOut); code != 2 {
		t.Fatalf("render exit=%d, want 2", code)
	}
}

func TestRenderCommandMarkdown(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := run([]string{"render", "-path", exampleChart(t), "-format", "markdown"}, &out, &errOut); code != 0 {
		t.Fatalf("render exit=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"Rendered helm", "configmap.yaml", "locally"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("markdown missing %q:\n%s", want, out.String())
		}
	}
}
