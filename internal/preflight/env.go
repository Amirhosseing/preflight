package preflight

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Env is a configuration environment: values loaded from a dotenv file or
// from the process environment, with the source line of each key when known.
type Env struct {
	File    string
	Dir     string
	Values  map[string]string
	Lines   map[string]int
	FromEnv bool
}

// Lookup returns the value and whether it was set.
func (e Env) Lookup(key string) (string, bool) {
	v, ok := e.Values[key]
	return v, ok
}

// Value returns the value or "" when unset.
func (e Env) Value(key string) string {
	return e.Values[key]
}

// Line returns the 1-based source line for key, or 0.
func (e Env) Line(key string) int {
	return e.Lines[key]
}

// LoadEnv loads a dotenv file. When path is a directory, the first of .env,
// goiabada.env or .env.local is used. Missing files are an error so a typo in
// the path never looks like a clean deployment.
func LoadEnv(path string) (Env, error) {
	if path == "" {
		path = "."
	}
	info, err := os.Stat(path)
	if err != nil {
		return Env{}, fmt.Errorf("read %s: %w", path, err)
	}
	file := path
	if info.IsDir() {
		file = ""
		for _, name := range []string{".env", "goiabada.env", ".env.local"} {
			candidate := filepath.Join(path, name)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				file = candidate
				break
			}
		}
		if file == "" {
			return Env{}, fmt.Errorf("no .env, goiabada.env or .env.local in %s; pass --env-file", path)
		}
	}
	return parseEnvFile(file)
}

func parseEnvFile(file string) (Env, error) {
	f, err := os.Open(file)
	if err != nil {
		return Env{}, fmt.Errorf("open %s: %w", file, err)
	}
	defer f.Close()

	env := Env{
		File:   file,
		Dir:    filepath.Dir(file),
		Values: map[string]string{},
		Lines:  map[string]int{},
	}
	scanner := bufio.NewScanner(f)
	// Configuration values (certificates, DSNs) can be long.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, raw, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		env.Values[key] = unquoteEnvValue(strings.TrimSpace(raw))
		env.Lines[key] = lineNo
	}
	if err := scanner.Err(); err != nil {
		return Env{}, fmt.Errorf("read %s: %w", file, err)
	}
	return env, nil
}

func unquoteEnvValue(v string) string {
	if len(v) < 2 {
		return v
	}
	q := v[0]
	if (q != '"' && q != '\'') || v[len(v)-1] != q {
		return v
	}
	inner := v[1 : len(v)-1]
	if q == '\'' {
		return inner
	}
	// Minimal double-quote unescaping: the escapes that appear in generated
	// env files (newline, tab, quote, backslash).
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			switch inner[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 't':
				b.WriteByte('\t')
				i++
				continue
			case '"', '\\':
				b.WriteByte(inner[i+1])
				i++
				continue
			}
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

// EnvFromProcess reads the process environment. Used when there is no env
// file, as in a CI job that exports its configuration directly.
func EnvFromProcess() Env {
	env := Env{
		Values:  map[string]string{},
		Lines:   map[string]int{},
		FromEnv: true,
	}
	for _, kv := range os.Environ() {
		key, val, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		env.Values[key] = val
	}
	return env
}

// Keys returns the sorted keys, for deterministic notes.
func (e Env) Keys() []string {
	keys := make([]string, 0, len(e.Values))
	for k := range e.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
