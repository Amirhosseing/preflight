package preflight

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls which discovered files are scanned.
type Options struct {
	Exclude     []string
	ChangedOnly bool
	Since       string
}

// DetectOptions is Detect with path filtering.
func DetectOptions(target string, fromEnv bool, opts Options) ([]Detection, error) {
	dets, err := Detect(target, fromEnv)
	if err != nil {
		return nil, err
	}
	if fromEnv || (!opts.ChangedOnly && len(opts.Exclude) == 0) {
		return dets, nil
	}
	root := target
	if target == "" {
		root = "."
	}
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		root = filepath.Dir(root)
	}
	allow, err := pathFilter(root, opts)
	if err != nil {
		return nil, err
	}
	var filtered []Detection
	for _, d := range dets {
		if allow(d.Path) {
			filtered = append(filtered, d)
		}
	}
	if len(filtered) == 0 {
		return nil, nil
	}
	return filtered, nil
}

// RunAutoOptions detects adapters and runs their checks with path filtering.
func RunAutoOptions(target string, fromEnv bool, opts Options) (Report, []string, error) {
	dets, err := DetectOptions(target, fromEnv, opts)
	if err != nil {
		return Report{}, nil, err
	}
	report := Report{Adapter: "auto", Path: target}
	if fromEnv {
		report.Path = "(process environment)"
	}
	var names []string
	seen := map[string]bool{}
	for _, d := range dets {
		var r Report
		if fromEnv {
			r, err = Run(d.Adapter, "", true)
		} else {
			r, err = Run(d.Adapter, d.Path, false)
		}
		if err != nil {
			return Report{}, nil, err
		}
		report.Findings = append(report.Findings, r.Findings...)
		if !seen[d.Adapter] {
			seen[d.Adapter] = true
			names = append(names, d.Adapter)
		}
	}
	sortFindings(report.Findings)
	sort.Strings(names)
	return report, names, nil
}

// FilterFindings drops findings whose file is excluded or unchanged. Findings
// without a file (process environment) are kept.
func FilterFindings(findings []Finding, root string, opts Options) ([]Finding, error) {
	if !opts.ChangedOnly && len(opts.Exclude) == 0 {
		return findings, nil
	}
	allow, err := pathFilter(root, opts)
	if err != nil {
		return nil, err
	}
	var kept []Finding
	for _, f := range findings {
		if f.File == "" || allow(f.File) {
			kept = append(kept, f)
		}
	}
	return kept, nil
}

func pathFilter(root string, opts Options) (func(string) bool, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		rootAbs = root
	}
	var changed map[string]bool
	if opts.ChangedOnly {
		changed, err = changedFiles(rootAbs, opts.Since)
		if err != nil {
			return nil, err
		}
	}
	return func(p string) bool {
		if matchesExclude(p, rootAbs, opts.Exclude) {
			return false
		}
		if changed == nil {
			return true
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		rel, err := filepath.Rel(rootAbs, abs)
		if err != nil {
			return false
		}
		return changed[filepath.ToSlash(rel)]
	}, nil
}

func matchesExclude(file, root string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	rel, err := filepath.Rel(root, file)
	if err != nil {
		rel = file
	}
	targets := []string{filepath.ToSlash(file), filepath.ToSlash(rel), filepath.Base(file)}
	for _, raw := range patterns {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		for _, target := range targets {
			if globMatch(pattern, target) {
				return true
			}
		}
	}
	return false
}

func globMatch(pattern, target string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "**") {
		ok, err := path.Match(pattern, target)
		return err == nil && ok
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				if i+2 < len(pattern) && pattern[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(filepath.ToSlash(target))
}

func changedFiles(root, since string) (map[string]bool, error) {
	top, err := gitOutput(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("changed-only requires a git repository: %w", err)
	}
	top = strings.TrimSpace(top)
	if top == "" {
		top = root
	}
	prefix, err := gitOutput(root, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, fmt.Errorf("changed-only prefix: %w", err)
	}
	prefix = filepath.ToSlash(strings.TrimSpace(prefix))
	seen := map[string]bool{}
	add := func(out string) {
		for _, line := range strings.Split(out, "\n") {
			line = filepath.ToSlash(strings.TrimSpace(line))
			if line == "" {
				continue
			}
			if prefix != "" {
				if !strings.HasPrefix(line, prefix) {
					continue
				}
				line = strings.TrimPrefix(line, prefix)
			}
			seen[line] = true
		}
	}
	var outputs []string
	if since != "" {
		out, err := gitOutput(top, "diff", "--name-only", since+"...HEAD")
		if err != nil {
			return nil, fmt.Errorf("changed-only diff %s...HEAD: %w", since, err)
		}
		outputs = append(outputs, out)
	}
	for _, args := range [][]string{
		{"diff", "--name-only", "HEAD"},
		{"diff", "--name-only", "--cached"},
		{"ls-files", "--others", "--exclude-standard"},
	} {
		out, err := gitOutput(top, args...)
		if err != nil {
			return nil, fmt.Errorf("changed-only %s: %w", strings.Join(args, " "), err)
		}
		outputs = append(outputs, out)
	}
	for _, out := range outputs {
		add(out)
	}
	return seen, nil
}

func gitOutput(dir string, args ...string) (string, error) {
	full := append([]string{"-C", dir}, args...)
	out, err := exec.Command("git", full...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SortFindings orders findings deterministically.
func SortFindings(findings []Finding) {
	sortFindings(findings)
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}
