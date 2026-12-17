package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeHelmChart(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "Chart.yaml"), `apiVersion: v2
name: falco-config
version: 0.1.0
appVersion: "0.38.0"
`)
	writeFile(t, filepath.Join(dir, "values.yaml"), `falco:
  priority: notice
  rulesFiles:
    - /etc/falco/falco_rules.yaml
  output:
    rate: 0
    maxBurst: 1000
`)
	writeFile(t, filepath.Join(dir, "templates", "configmap.yaml"), `apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-falco
  namespace: {{ .Release.Namespace }}
  labels:
    app.kubernetes.io/managed-by: {{ .Release.Service }}
data:
  falco.yaml: |
    priority: {{ .Values.falco.priority }}
    rules_files:
{{ .Values.falco.rulesFiles | toYaml | indent 4 }}
    output_rate: {{ default 10 .Values.falco.output.rate }}
    output_max_burst: {{ .Values.falco.output.maxBurst }}
  summary.txt: |
    release={{ .Release.Name }} chart={{ .Chart.Name }} version={{ .Chart.Version }}
`)
	writeFile(t, filepath.Join(dir, "templates", "_helpers.tpl"), `{{- define "falco.name" -}}falco{{- end -}}`)
}

func TestRenderChartAndDetect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHelmChart(t, dir)
	if kind := RenderKindFor(dir); kind != "helm" {
		t.Fatalf("kind=%q", kind)
	}
	result, err := RenderChart(dir, RenderOptions{Namespace: "security"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Docs) == 0 {
		t.Fatalf("no documents rendered: %+v", result)
	}
	var found bool
	for _, doc := range result.Docs {
		if doc.Kind == "ConfigMap" && doc.Name == "release-falco" {
			found = true
			text := string(doc.YAML)
			for _, want := range []string{"namespace: security", "priority: notice", "output_max_burst: 1000"} {
				if !strings.Contains(text, want) {
					t.Fatalf("rendered ConfigMap missing %q:\n%s", want, text)
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected release-falco ConfigMap in %+v", result.Docs)
	}
	if len(result.Notes) == 0 {
		t.Fatalf("expected a note about the skipped partial template")
	}
	detections := DetectRendered(result)
	var falcoDetection bool
	for _, det := range detections {
		if det.Adapter == "falco" {
			falcoDetection = true
			if !strings.Contains(det.Source, "falco.yaml") {
				t.Fatalf("detection should point at the embedded config file: %+v", det)
			}
		}
	}
	if !falcoDetection {
		t.Fatalf("falco config not detected in rendered output: %+v", detections)
	}
	// The rendered priority is "notice", which is valid, so there are no findings.
	report, names, err := CheckRendered(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "falco" {
		t.Fatalf("adapters=%v", names)
	}
	for _, f := range report.Findings {
		t.Fatalf("valid rendered config produced findings: %+v", f)
	}
}

func TestRenderChartValueOverlay(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHelmChart(t, dir)
	overlay := filepath.Join(t.TempDir(), "prod.yaml")
	writeFile(t, overlay, `falco:
  priority: debug
`)
	result, err := RenderChart(dir, RenderOptions{
		ValueFiles: []string{overlay},
		SetValues:  map[string]string{"falco.output.maxBurst": "5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, doc := range result.Docs {
		joined += string(doc.YAML)
	}
	if !strings.Contains(joined, "priority: debug") {
		t.Fatalf("overlay not applied:\n%s", joined)
	}
	if !strings.Contains(joined, "output_max_burst: 5") {
		t.Fatalf("--set override not applied:\n%s", joined)
	}
}

func TestRenderChartFailsOnMissingRequired(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Chart.yaml"), "apiVersion: v2\nname: broken\nversion: 0.1.0\n")
	writeFile(t, filepath.Join(dir, "values.yaml"), "name: ''\n")
	writeFile(t, filepath.Join(dir, "templates", "cm.yaml"), `apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ required "name is required" .Values.name }}
`)
	if _, err := RenderChart(dir, RenderOptions{}); err == nil || !strings.Contains(err.Error(), "name is required") {
		t.Fatalf("expected required() error, got %v", err)
	}
}

func TestRenderKustomize(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "kustomization.yaml"), `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: identity
namePrefix: prod-
nameSuffix: -v1
resources:
  - dex.yaml
configMapGenerator:
  - name: dex-extra
    literals:
      - logoURL=https://example.com/logo.png
`)
	writeFile(t, filepath.Join(dir, "dex.yaml"), `apiVersion: v1
kind: ConfigMap
metadata:
  name: dex
data:
  config.yaml: |
    issuer: https://dex.example.com
    storage:
      type: kubernetes
      config:
        inCluster: true
    web:
      http: 0.0.0.0:5556
`)
	result, err := RenderKustomize(dir, RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Docs) != 2 {
		t.Fatalf("docs=%d: %+v", len(result.Docs), result.Docs)
	}
	joined := ""
	for _, doc := range result.Docs {
		joined += string(doc.YAML)
	}
	for _, want := range []string{"name: prod-dex-v1", "namespace: identity", "name: prod-dex-extra-v1", "logoURL"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rendered output missing %q:\n%s", want, joined)
		}
	}
	detections := DetectRendered(result)
	var dex bool
	for _, det := range detections {
		if det.Adapter == "dex" {
			dex = true
		}
	}
	if !dex {
		t.Fatalf("dex not detected: %+v", detections)
	}
}

func TestRenderAndCheckReportsFindings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHelmChart(t, dir)
	// Downgrade the chart so the rendered Falco config is unsafe.
	unsafe := filepath.Join(t.TempDir(), "unsafe.yaml")
	writeFile(t, unsafe, `falco:
  priority: verbose
`)
	report, result, names, err := RenderAndCheck(dir, RenderOptions{ValueFiles: []string{unsafe}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Docs) == 0 {
		t.Fatal("no documents rendered")
	}
	if !strings.Contains(strings.Join(names, ","), "falco") {
		t.Fatalf("expected falco adapter, got %v", names)
	}
	if len(report.Findings) == 0 {
		t.Fatalf("expected findings for priority: verbose")
	}
	var priorityFinding bool
	for _, f := range report.Findings {
		if f.RuleID == "falco/priority" {
			priorityFinding = true
			if !strings.Contains(f.File, "falco.yaml") {
				t.Fatalf("finding should point at the embedded config: %+v", f)
			}
		}
	}
	if !priorityFinding {
		t.Fatalf("falco/priority finding missing: %+v", report.Findings)
	}
}

func TestRenderAutoRejectsPlainDirs(t *testing.T) {
	t.Parallel()
	if _, err := RenderAuto(t.TempDir(), RenderOptions{}); err == nil {
		t.Fatal("expected an error for a plain directory")
	}
	if kind := RenderKindFor(t.TempDir()); kind != "" {
		t.Fatalf("kind=%q", kind)
	}
}

func TestWriteRenderedAndMarkdown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHelmChart(t, dir)
	result, err := RenderChart(dir, RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	written, err := WriteRendered(result, out)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != len(result.Docs) {
		t.Fatalf("written=%d docs=%d", len(written), len(result.Docs))
	}
	for _, path := range written {
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			t.Fatalf("rendered file %s missing or empty: %v", path, err)
		}
	}
	md := RenderMarkdown(result)
	for _, want := range []string{"Rendered helm", "ConfigMap", "release-falco", "locally"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestDeepMergeAndSetNested(t *testing.T) {
	t.Parallel()
	base := map[string]any{"a": map[string]any{"b": 1, "c": 2}, "d": "x"}
	merged := deepMerge(base, map[string]any{"a": map[string]any{"c": 3}, "e": true})
	a := merged["a"].(map[string]any)
	if a["b"] != 1 || a["c"] != 3 || merged["d"] != "x" || merged["e"] != true {
		t.Fatalf("merge=%+v", merged)
	}
	setNested(merged, "image.tag", "26.0")
	setNested(merged, "extraEnv[0].name", "SECRET")
	setNested(merged, "extraEnv[0].value", "x")
	image := merged["image"].(map[string]any)
	if image["tag"] != "26.0" {
		t.Fatalf("image=%+v", image)
	}
	list := merged["extraEnv"].([]any)
	if len(list) != 1 {
		t.Fatalf("extraEnv=%+v", list)
	}
	entry := list[0].(map[string]any)
	if entry["name"] != "SECRET" || entry["value"] != "x" {
		t.Fatalf("extraEnv[0]=%+v", entry)
	}
}

func TestSplitYAMLDocs(t *testing.T) {
	t.Parallel()
	raw := []byte("---\na: 1\n---\n# comment only\n---\nb: 2\n")
	docs, err := splitYAMLDocs(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 {
		t.Fatalf("docs=%d: %q", len(docs), docs)
	}
}
