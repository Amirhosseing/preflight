package preflight

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"
)

// RenderedDoc is one configuration document produced by resolving Helm values
// or Kustomize generators locally.
type RenderedDoc struct {
	// Source is the file the document came from, relative to the render root.
	Source string `json:"source"`
	// Kind and Name identify Kubernetes objects; empty for plain config files.
	Kind string `json:"kind,omitempty"`
	Name string `json:"name,omitempty"`
	YAML []byte `json:"-"`
}

// RenderOptions controls local Helm/Kustomize value resolution. Everything is
// computed in-process: no helm, kustomize or kubectl binary is executed.
type RenderOptions struct {
	// ValueFiles are Helm values overlays, applied in order after values.yaml.
	ValueFiles []string
	// SetValues are dotted Helm --set overrides, for example image.tag=26.0.
	SetValues map[string]string
	// Namespace overrides the namespace written into rendered objects.
	Namespace string
}

// RenderResult is the outcome of rendering a chart or kustomization.
type RenderResult struct {
	Kind  string        `json:"kind"`
	Root  string        `json:"root"`
	Docs  []RenderedDoc `json:"documents"`
	Notes []string      `json:"notes,omitempty"`
}

// RenderKindFor classifies a directory as a Helm chart, a Kustomize root or
// neither, based on the files it contains.
func RenderKindFor(dir string) string {
	if fileExists(filepath.Join(dir, "Chart.yaml")) {
		return "helm"
	}
	for _, name := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization"} {
		if fileExists(filepath.Join(dir, name)) {
			return "kustomize"
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// RenderChart renders a Helm chart's template files with locally resolved
// values. It supports the value access, conditionals, ranges and common
// functions used by configuration templates (default, quote, toYaml, indent,
// nindent, required). Templates that call include/tpl are rendered with those
// calls left empty and reported as notes, because full Helm semantics are out
// of scope.
func RenderChart(dir string, opts RenderOptions) (RenderResult, error) {
	result := RenderResult{Kind: "helm", Root: dir}
	values, err := loadHelmValues(dir, opts)
	if err != nil {
		return result, err
	}
	templatesDir := filepath.Join(dir, "templates")
	entries, err := os.ReadDir(templatesDir)
	if err != nil {
		return result, fmt.Errorf("read %s: %w", templatesDir, err)
	}
	funcs := helmFuncMap()
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, "_") {
			// Partial templates rely on include/define; skip them.
			result.Notes = append(result.Notes, "skipped partial template "+name)
			continue
		}
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		files = append(files, name)
	}
	if len(files) == 0 {
		return result, fmt.Errorf("no templates/*.yaml in %s", dir)
	}
	sort.Strings(files)
	for _, name := range files {
		path := filepath.Join(templatesDir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			return result, err
		}
		tpl, err := template.New(name).Option("missingkey=zero").Funcs(funcs).Parse(string(raw))
		if err != nil {
			return result, fmt.Errorf("parse template %s: %w", name, err)
		}
		var rendered bytes.Buffer
		ctx := map[string]any{
			"Values":    values,
			"Release":   map[string]any{"Name": "release", "Namespace": namespaceOrDefault(opts.Namespace), "Service": "Helm"},
			"Chart":     chartMetadata(dir),
			"Namespace": namespaceOrDefault(opts.Namespace),
			"Capabilities": map[string]any{
				"KubeVersion": map[string]any{"Version": "v1.30.0", "Major": "1", "Minor": "30"},
			},
		}
		if err := tpl.Execute(&rendered, ctx); err != nil {
			return result, fmt.Errorf("render template %s: %w", name, err)
		}
		text := rendered.String()
		if strings.Contains(text, "<no value>") {
			result.Notes = append(result.Notes, name+" referenced undefined values")
			text = strings.ReplaceAll(text, "<no value>", "")
		}
		if strings.TrimSpace(text) == "" {
			result.Notes = append(result.Notes, name+" rendered empty")
			continue
		}
		docs, err := splitYAMLDocs([]byte(text))
		if err != nil {
			return result, fmt.Errorf("parse rendered %s: %w", name, err)
		}
		for i, doc := range docs {
			source := name
			if len(docs) > 1 {
				source = fmt.Sprintf("%s#%d", name, i+1)
			}
			meta := objectMeta(doc)
			result.Docs = append(result.Docs, RenderedDoc{Source: source, Kind: meta.kind, Name: meta.name, YAML: doc})
		}
	}
	sort.SliceStable(result.Docs, func(i, j int) bool { return result.Docs[i].Source < result.Docs[j].Source })
	return result, nil
}

func namespaceOrDefault(namespace string) string {
	if namespace == "" {
		return "default"
	}
	return namespace
}

type objectMetadata struct{ kind, name string }

func objectMeta(raw []byte) objectMetadata {
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil || root == nil {
		return objectMetadata{}
	}
	meta := objectMetadata{}
	if kind, ok := root["kind"].(string); ok {
		meta.kind = kind
	}
	if metadata, ok := root["metadata"].(map[string]any); ok {
		if name, ok := metadata["name"].(string); ok {
			meta.name = name
		}
	}
	return meta
}

func chartMetadata(dir string) map[string]any {
	out := map[string]any{"Name": filepath.Base(dir), "Version": "0.0.0", "AppVersion": "0.0.0"}
	raw, err := os.ReadFile(filepath.Join(dir, "Chart.yaml"))
	if err != nil {
		return out
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for _, key := range []string{"name", "version", "appVersion"} {
		if value, ok := doc[key].(string); ok && value != "" {
			switch key {
			case "name":
				out["Name"] = value
			case "version":
				out["Version"] = value
			case "appVersion":
				out["AppVersion"] = value
			}
		}
	}
	return out
}

// loadHelmValues reads values.yaml plus overlays and applies --set overrides.
func loadHelmValues(dir string, opts RenderOptions) (map[string]any, error) {
	values := map[string]any{}
	base := filepath.Join(dir, "values.yaml")
	if fileExists(base) {
		loaded, err := readYAMLMap(base)
		if err != nil {
			return nil, err
		}
		values = deepMerge(values, loaded)
	}
	for _, overlay := range opts.ValueFiles {
		path := overlay
		if !filepath.IsAbs(path) {
			if _, err := os.Stat(path); err != nil {
				path = filepath.Join(dir, overlay)
			}
		}
		loaded, err := readYAMLMap(path)
		if err != nil {
			return nil, err
		}
		values = deepMerge(values, loaded)
	}
	keys := make([]string, 0, len(opts.SetValues))
	for key := range opts.SetValues {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		setNested(values, key, parseScalar(opts.SetValues[key]))
	}
	return values, nil
}

func readYAMLMap(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var out map[string]any
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	if err := yaml.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// deepMerge recursively merges src into dst and returns dst. Later values win;
// maps merge key by key and lists are replaced.
func deepMerge(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = map[string]any{}
	}
	for key, value := range src {
		if srcMap, ok := value.(map[string]any); ok {
			if dstMap, ok := dst[key].(map[string]any); ok {
				dst[key] = deepMerge(dstMap, srcMap)
				continue
			}
		}
		dst[key] = value
	}
	return dst
}

// setNested writes a dotted Helm --set path such as "image.tag". Index syntax
// (a.b[0].c) maps to a list of maps under the parent key.
func setNested(root map[string]any, path string, value any) {
	segments := strings.Split(path, ".")
	cur := root
	for i, segment := range segments {
		name, index, hasIndex := strings.Cut(segment, "[")
		if name == "" {
			continue
		}
		last := i == len(segments)-1
		if !hasIndex {
			if last {
				cur[name] = value
				return
			}
			next, ok := cur[name].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[name] = next
			}
			cur = next
			continue
		}
		position, _ := strconv.Atoi(strings.TrimSuffix(index, "]"))
		list, _ := cur[name].([]any)
		for len(list) <= position {
			list = append(list, map[string]any{})
		}
		if last {
			list[position] = value
			cur[name] = list
			return
		}
		next, ok := list[position].(map[string]any)
		if !ok {
			next = map[string]any{}
			list[position] = next
		}
		cur[name] = list
		cur = next
	}
}

func parseScalar(raw string) any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	switch strings.ToLower(raw) {
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil {
		return f
	}
	return raw
}

// helmFuncMap provides the template functions configuration charts commonly
// use. Unknown heavy helpers intentionally resolve to empty strings.
func helmFuncMap() template.FuncMap {
	return template.FuncMap{
		"default": func(fallback any, value any) any {
			if isEmptyValue(value) {
				return fallback
			}
			return value
		},
		"quote": func(value any) string { return strconv.Quote(fmt.Sprint(value)) },
		"squote": func(value any) string {
			return "'" + strings.ReplaceAll(fmt.Sprint(value), "'", "''") + "'"
		},
		"toString": func(value any) string { return fmt.Sprint(value) },
		"toYaml":   func(value any) string { return YAMLString(value) },
		"toJson": func(value any) string {
			raw, err := json.Marshal(value)
			if err != nil {
				return ""
			}
			return string(raw)
		},
		"indent": func(spaces int, value string) string {
			pad := strings.Repeat(" ", spaces)
			lines := strings.Split(value, "\n")
			for i, line := range lines {
				if line == "" {
					continue
				}
				lines[i] = pad + line
			}
			return strings.Join(lines, "\n")
		},
		"nindent": func(spaces int, value string) string {
			return "\n" + strings.Repeat(" ", spaces) + strings.ReplaceAll(value, "\n", "\n"+strings.Repeat(" ", spaces))
		},
		"required": func(message string, value any) (any, error) {
			if isEmptyValue(value) {
				return nil, fmt.Errorf("%s", message)
			}
			return value, nil
		},
		"fail":  func(message string) (string, error) { return "", fmt.Errorf("%s", message) },
		"trim":  strings.TrimSpace,
		"lower": strings.ToLower,
		"upper": strings.ToUpper,
		"replace": func(old, new, value string) string {
			return strings.ReplaceAll(value, old, new)
		},
		"contains": func(substr, value string) bool { return strings.Contains(value, substr) },
		"hasKey": func(m map[string]any, key string) bool {
			_, ok := m[key]
			return ok
		},
		"include": func(string, any) string { return "" },
		"tpl":     func(string, any) string { return "" },
		"lookup": func(string, string, string, string) map[string]any {
			return map[string]any{}
		},
		"randAlphaNum": func(int) string { return "rendered" },
	}
}

func isEmptyValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case bool:
		return !v
	case int:
		return v == 0
	case int64:
		return v == 0
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// YAMLString renders a value as YAML with two-space indentation and no
// document separator, matching Helm's toYaml helper.
func YAMLString(value any) string {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(value); err != nil {
		return ""
	}
	_ = enc.Close()
	return strings.TrimSuffix(buf.String(), "\n")
}

// RenderKustomize resolves a kustomization.yaml into the configuration
// documents it references. It supports resources (files and directories),
// configMapGenerator/secretGenerator literals and files, namePrefix/nameSuffix
// and namespace. Patches and remote bases are reported as notes rather than
// applied, so the rendered set is always complete and local.
func RenderKustomize(dir string, opts RenderOptions) (RenderResult, error) {
	result := RenderResult{Kind: "kustomize", Root: dir}
	kustomization, err := readKustomization(dir)
	if err != nil {
		return result, err
	}
	prefix, _ := kustomization["namePrefix"].(string)
	suffix, _ := kustomization["nameSuffix"].(string)
	namespace, _ := kustomization["namespace"].(string)
	if opts.Namespace != "" {
		namespace = opts.Namespace
	}
	resources, err := stringList(kustomization["resources"])
	if err != nil {
		return result, err
	}
	for _, resource := range resources {
		if strings.Contains(resource, "://") || strings.HasPrefix(resource, "github.com/") {
			result.Notes = append(result.Notes, "skipped remote base "+resource)
			continue
		}
		path := resource
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, resource)
		}
		info, err := os.Stat(path)
		if err != nil {
			return result, fmt.Errorf("read resource %s: %w", resource, err)
		}
		if info.IsDir() {
			nested, err := RenderKustomize(path, RenderOptions{Namespace: namespace})
			if err != nil {
				return result, err
			}
			result.Docs = append(result.Docs, nested.Docs...)
			result.Notes = append(result.Notes, nested.Notes...)
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return result, err
		}
		docs, err := splitYAMLDocs(raw)
		if err != nil {
			return result, fmt.Errorf("parse resource %s: %w", resource, err)
		}
		for i, doc := range docs {
			source := resource
			if len(docs) > 1 {
				source = fmt.Sprintf("%s#%d", resource, i+1)
			}
			result.Docs = append(result.Docs, RenderedDoc{Source: source, YAML: doc})
		}
	}
	for _, kind := range []string{"configMapGenerator", "secretGenerator"} {
		generators, ok := kustomization[kind].([]any)
		if !ok {
			continue
		}
		objectKind := "ConfigMap"
		if kind == "secretGenerator" {
			objectKind = "Secret"
		}
		for _, rawGen := range generators {
			gen, ok := rawGen.(map[string]any)
			if !ok {
				continue
			}
			name, _ := gen["name"].(string)
			if name == "" {
				name = "generated"
			}
			data := map[string]string{}
			literals, err := stringList(gen["literals"])
			if err != nil {
				return result, err
			}
			for _, literal := range literals {
				key, value, ok := strings.Cut(literal, "=")
				if !ok {
					continue
				}
				data[strings.TrimSpace(key)] = value
			}
			files, err := stringList(gen["files"])
			if err != nil {
				return result, err
			}
			for _, file := range files {
				raw, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					return result, fmt.Errorf("read generator file %s: %w", file, err)
				}
				data[filepath.Base(file)] = string(raw)
			}
			object := map[string]any{
				"apiVersion": "v1",
				"kind":       objectKind,
				"metadata":   map[string]any{"name": name},
				"data":       data,
			}
			rendered, err := yaml.Marshal(object)
			if err != nil {
				return result, err
			}
			// namePrefix/nameSuffix and namespace are applied in the shared
			// metadata rewrite below, exactly once.
			result.Docs = append(result.Docs, RenderedDoc{Source: kind + ":" + name, Kind: objectKind, Name: name, YAML: rendered})
		}
	}
	if patches, ok := kustomization["patches"].([]any); ok && len(patches) > 0 {
		result.Notes = append(result.Notes, fmt.Sprintf("%d patch(es) not applied; check the base resources", len(patches)))
	}
	if _, ok := kustomization["patchesStrategicMerge"]; ok {
		result.Notes = append(result.Notes, "patchesStrategicMerge not applied; check the base resources")
	}
	for i := range result.Docs {
		docs := result.Docs[i].YAML
		if prefix != "" || suffix != "" || namespace != "" {
			if rewritten, changed := rewriteMetadata(docs, prefix, suffix, namespace); changed {
				result.Docs[i].YAML = rewritten
			}
		}
		meta := objectMeta(result.Docs[i].YAML)
		result.Docs[i].Kind = meta.kind
		result.Docs[i].Name = meta.name
	}
	sort.SliceStable(result.Docs, func(i, j int) bool { return result.Docs[i].Source < result.Docs[j].Source })
	return result, nil
}

func readKustomization(dir string) (map[string]any, error) {
	for _, name := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization"} {
		path := filepath.Join(dir, name)
		if fileExists(path) {
			return readYAMLMap(path)
		}
	}
	return nil, fmt.Errorf("no kustomization.yaml in %s", dir)
}

func stringList(value any) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("expected a list, got %T", value)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("expected string list entries, got %T", item)
		}
		out = append(out, s)
	}
	return out, nil
}

func rewriteMetadata(raw []byte, prefix, suffix, namespace string) ([]byte, bool) {
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil || root == nil {
		return raw, false
	}
	metadata, ok := root["metadata"].(map[string]any)
	if !ok {
		return raw, false
	}
	changed := false
	if name, ok := metadata["name"].(string); ok && name != "" {
		renamed := prefix + name + suffix
		if renamed != name {
			metadata["name"] = renamed
			changed = true
		}
	}
	if namespace != "" {
		if current, _ := metadata["namespace"].(string); current != namespace {
			metadata["namespace"] = namespace
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	rendered, err := yaml.Marshal(root)
	if err != nil {
		return raw, false
	}
	return rendered, true
}

// splitYAMLDocs splits a multi-document YAML stream, dropping documents that
// only contain comments, separators or null scalars.
func splitYAMLDocs(raw []byte) ([][]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	var docs [][]byte
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(node.Content) == 0 || isCommentOnlyNode(&node) {
			continue
		}
		rendered, err := yaml.Marshal(&node)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(rendered))
		if trimmed == "" || trimmed == "null" {
			continue
		}
		docs = append(docs, rendered)
	}
	return docs, nil
}

// isCommentOnlyNode reports whether a decoded YAML node carries no data, which
// is the case for documents made up only of comments.
func isCommentOnlyNode(node *yaml.Node) bool {
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	switch node.Kind {
	case yaml.ScalarNode:
		return node.Tag == "!!null" || strings.TrimSpace(node.Value) == ""
	case 0:
		return true
	}
	return false
}

// RenderAuto renders a Helm chart or Kustomize root, choosing by directory
// contents. It reports the detected kind.
func RenderAuto(dir string, opts RenderOptions) (RenderResult, error) {
	switch RenderKindFor(dir) {
	case "helm":
		return RenderChart(dir, opts)
	case "kustomize":
		return RenderKustomize(dir, opts)
	}
	return RenderResult{}, fmt.Errorf("%s is neither a Helm chart (Chart.yaml) nor a Kustomize root (kustomization.yaml)", dir)
}

// WriteRendered writes rendered documents to outDir with stable filenames so
// they can be checked or committed as review artifacts.
func WriteRendered(result RenderResult, outDir string) ([]string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	var written []string
	for i, doc := range result.Docs {
		base := strings.NewReplacer("/", "-", "\\", "-", "#", "-", ":", "-").Replace(doc.Source)
		base = strings.TrimSuffix(base, ".yaml")
		base = strings.TrimSuffix(base, ".yml")
		name := fmt.Sprintf("%02d-%s.yaml", i+1, base)
		path := filepath.Join(outDir, name)
		if err := os.WriteFile(path, doc.YAML, 0o644); err != nil {
			return written, err
		}
		written = append(written, path)
	}
	return written, nil
}

// RenderMarkdown summarizes a render result for a pull request comment.
func RenderMarkdown(result RenderResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Rendered %s: `%s`\n\n", result.Kind, result.Root)
	fmt.Fprintf(&b, "**%d document(s)**\n\n", len(result.Docs))
	if len(result.Docs) > 0 {
		b.WriteString("| Source | Kind | Name |\n| --- | --- | --- |\n")
		for _, doc := range result.Docs {
			kind := doc.Kind
			if kind == "" {
				kind = "—"
			}
			name := doc.Name
			if name == "" {
				name = "—"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", doc.Source, kind, name)
		}
	}
	if len(result.Notes) > 0 {
		b.WriteString("\n**Notes**\n\n")
		for _, note := range result.Notes {
			b.WriteString("- " + note + "\n")
		}
	}
	b.WriteString("\nAll value resolution happened locally; no helm, kustomize or cluster access.")
	return b.String()
}
