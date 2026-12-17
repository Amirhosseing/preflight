package preflight

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// RenderedDetection is one adapter found in a rendered document.
type RenderedDetection struct {
	Adapter string `json:"adapter"`
	Source  string `json:"source"`
	Kind    string `json:"kind,omitempty"`
	Name    string `json:"name,omitempty"`
}

// renderedPayload is the configuration an adapter should inspect. For a
// Kubernetes ConfigMap or Secret holding an embedded config file under data or
// stringData, this is the embedded file; otherwise it is the document itself.
type renderedPayload struct {
	// File is the display name used for findings, e.g. "cm.yaml:falco.yaml".
	File string
	Kind string
	Name string
	Raw  []byte
}

// payloads expands rendered documents into the configuration files they carry.
func payloads(result RenderResult) []renderedPayload {
	var out []renderedPayload
	for _, doc := range result.Docs {
		meta := objectMeta(doc.YAML)
		if meta.kind != "ConfigMap" && meta.kind != "Secret" {
			out = append(out, renderedPayload{File: doc.Source, Kind: meta.kind, Name: meta.name, Raw: doc.YAML})
			continue
		}
		var root map[string]any
		if err := yaml.Unmarshal(doc.YAML, &root); err != nil || root == nil {
			continue
		}
		found := false
		for _, field := range []string{"data", "stringData"} {
			data, ok := root[field].(map[string]any)
			if !ok {
				continue
			}
			keys := make([]string, 0, len(data))
			for key := range data {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				text, ok := data[key].(string)
				if !ok || strings.TrimSpace(text) == "" {
					continue
				}
				lower := strings.ToLower(key)
				if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".toml") && !strings.HasSuffix(lower, ".hcl") {
					continue
				}
				found = true
				out = append(out, renderedPayload{
					File: doc.Source + ":" + key,
					Kind: meta.kind,
					Name: meta.name,
					Raw:  []byte(text),
				})
			}
		}
		if !found {
			// No embedded config file: leave the object itself for adapters that
			// inspect whole Kubernetes manifests.
			out = append(out, renderedPayload{File: doc.Source, Kind: meta.kind, Name: meta.name, Raw: doc.YAML})
		}
	}
	return out
}

// DetectRendered finds adapters in rendered Helm/Kustomize documents without
// running any external tooling.
func DetectRendered(result RenderResult) []RenderedDetection {
	var out []RenderedDetection
	seen := map[string]bool{}
	for _, payload := range payloads(result) {
		base := payload.File
		if i := strings.LastIndex(base, ":"); i >= 0 {
			base = base[i+1:]
		}
		adapter, ok := detectYAMLBytes(strings.ToLower(filepath.Base(base)), payload.Raw, 0)
		if !ok {
			continue
		}
		key := adapter + "|" + payload.File
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, RenderedDetection{Adapter: adapter, Source: payload.File, Kind: payload.Kind, Name: payload.Name})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Adapter != out[j].Adapter {
			return out[i].Adapter < out[j].Adapter
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// CheckRendered runs every adapter detected in the rendered documents and
// returns one combined report. Findings point at the rendered source name so
// reviewers can map them back to the chart or kustomization.
func CheckRendered(result RenderResult) (Report, []string, error) {
	report := Report{Adapter: "render", Path: result.Root}
	detections := DetectRendered(result)
	if len(detections) == 0 {
		return report, nil, nil
	}
	byPayload := map[string]renderedPayload{}
	for _, payload := range payloads(result) {
		byPayload[payload.File] = payload
	}
	var names []string
	seen := map[string]bool{}
	for _, detection := range detections {
		adapter, ok := adapters[detection.Adapter]
		if !ok || adapter.CheckFile == nil {
			continue
		}
		payload, ok := byPayload[detection.Source]
		if !ok {
			continue
		}
		findings, err := adapter.CheckFile(FileSource{File: payload.File, Dir: result.Root, Raw: payload.Raw})
		if err != nil {
			return Report{}, nil, fmt.Errorf("check rendered %s: %w", payload.File, err)
		}
		report.Findings = append(report.Findings, findings...)
		if !seen[detection.Adapter] {
			seen[detection.Adapter] = true
			names = append(names, detection.Adapter)
		}
	}
	SortFindings(report.Findings)
	sort.Strings(names)
	return report, names, nil
}

// RenderAndCheck renders a Helm chart or Kustomize root and runs the detected
// adapters against the rendered output.
func RenderAndCheck(dir string, opts RenderOptions) (Report, RenderResult, []string, error) {
	result, err := RenderAuto(dir, opts)
	if err != nil {
		return Report{}, RenderResult{}, nil, err
	}
	report, names, err := CheckRendered(result)
	if err != nil {
		return Report{}, result, nil, err
	}
	return report, result, names, nil
}
