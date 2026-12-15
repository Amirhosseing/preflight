package preflight

import (
	"bytes"
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

func parseYAML(src FileSource) (map[string]any, error) {
	var raw any
	dec := yaml.NewDecoder(bytes.NewReader(src.Raw))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", src.File, err)
	}
	if raw == nil {
		return map[string]any{}, nil
	}
	root, ok := normalizeYAML(raw).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("parse %s: top-level document must be a mapping", src.File)
	}
	return root, nil
}

func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeYAML(val)
		}
		return out
	default:
		return v
	}
}

// yamlGet walks nested maps by key path.
func yamlGet(root map[string]any, path ...string) (any, bool) {
	var current any = root
	for _, key := range path {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[key]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func yamlMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func yamlList(v any) ([]any, bool) {
	l, ok := v.([]any)
	return l, ok
}

func yamlString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func yamlBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func yamlInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
	}
	return 0, false
}

func yamlStringList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := yamlString(item); ok {
				out = append(out, s)
			} else if n, ok := yamlInt(item); ok {
				out = append(out, strconv.Itoa(n))
			}
		}
		return out
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	default:
		return nil
	}
}

func yamlOptionalString(root map[string]any, path ...string) (string, bool) {
	v, ok := yamlGet(root, path...)
	if !ok || v == nil {
		return "", false
	}
	s, ok := yamlString(v)
	return s, ok
}

func yamlOptionalBool(root map[string]any, path ...string) (bool, bool) {
	v, ok := yamlGet(root, path...)
	if !ok || v == nil {
		return false, false
	}
	b, ok := yamlBool(v)
	return b, ok
}

func yamlOptionalInt(root map[string]any, path ...string) (int, bool) {
	v, ok := yamlGet(root, path...)
	if !ok || v == nil {
		return 0, false
	}
	n, ok := yamlInt(v)
	return n, ok
}

func yamlFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

func yamlOptionalFloat(root map[string]any, path ...string) (float64, bool) {
	v, ok := yamlGet(root, path...)
	if !ok || v == nil {
		return 0, false
	}
	f, ok := yamlFloat(v)
	return f, ok
}
