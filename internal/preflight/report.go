package preflight

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// WriteText writes the human-readable report.
func WriteText(w io.Writer, r Report) error {
	header := fmt.Sprintf("preflight %s: %s", r.Adapter, r.Path)
	if _, err := fmt.Fprintln(w, header); err != nil {
		return err
	}
	for _, f := range r.Findings {
		location := ""
		if f.File != "" {
			location = filepath.Base(f.File)
			if f.Line > 0 {
				location = fmt.Sprintf("%s:%d", location, f.Line)
			}
			location = " (" + location + ")"
		}
		if _, err := fmt.Fprintf(w, "%-7s %s%s\n        %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, location, f.Message); err != nil {
			return err
		}
		if f.Suggestion != "" {
			if _, err := fmt.Fprintf(w, "        fix: %s\n", f.Suggestion); err != nil {
				return err
			}
		}
	}
	s := r.Summarize()
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	_, err := fmt.Fprintf(w, "%d finding(s): %d error(s), %d warning(s), %d note(s)\n", len(r.Findings), s.Errors, s.Warnings, s.Notes)
	return err
}

type jsonReport struct {
	Adapter  string    `json:"adapter"`
	Path     string    `json:"path"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
}

// WriteJSON writes the machine-readable report.
func WriteJSON(w io.Writer, r Report) error {
	payload := jsonReport{
		Adapter:  r.Adapter,
		Path:     r.Path,
		Summary:  r.Summarize(),
		Findings: r.Findings,
	}
	if payload.Findings == nil {
		payload.Findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

// WriteMarkdown writes a GitHub-flavored summary.
func WriteMarkdown(w io.Writer, r Report) error {
	s := r.Summarize()
	if _, err := fmt.Fprintf(w, "## Preflight: `%s`\n\n`%s`\n\n", r.Adapter, r.Path); err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	if _, err := fmt.Fprintf(w, "**%d finding(s):** %d error(s), %d warning(s), %d note(s)\n\n| Severity | Rule | Location | Message | Fix |\n| --- | --- | --- | --- | --- |\n",
		len(r.Findings), s.Errors, s.Warnings, s.Notes); err != nil {
		return err
	}
	for _, f := range r.Findings {
		location := f.File
		if location != "" {
			if f.Line > 0 {
				location = fmt.Sprintf("%s:%d", location, f.Line)
			}
		}
		locCell := mdCell(location)
		if locCell != "" {
			locCell = "`" + locCell + "`"
		}
		if _, err := fmt.Fprintf(w, "| %s | `%s` | %s | %s | %s |\n",
			f.Severity, mdCell(f.RuleID), locCell, mdCell(f.Message), mdCell(f.Suggestion)); err != nil {
			return err
		}
	}
	return nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// WriteJUnit writes a JUnit XML report with one failing testcase per finding
// and a passing testcase for each rule that did not fire.
func WriteJUnit(w io.Writer, r Report, rules []Rule) error {
	byRule := map[string][]Finding{}
	for _, f := range r.Findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	var body strings.Builder
	tests, failures := 0, 0
	seen := map[string]bool{}
	var emit func(ruleID string, fs []Finding)
	emit = func(ruleID string, fs []Finding) {
		seen[ruleID] = true
		if len(fs) == 0 {
			tests++
			fmt.Fprintf(&body, "    <testcase classname=%s name=%s/>\n", xmlAttr(r.Adapter), xmlAttr(ruleID))
			return
		}
		for _, f := range fs {
			tests++
			failures++
			fmt.Fprintf(&body, "    <testcase classname=%s name=%s>\n", xmlAttr(r.Adapter), xmlAttr(ruleID))
			fmt.Fprintf(&body, "      <failure message=%s type=%s>", xmlAttr(f.Message), xmlAttr(string(f.Severity)))
			detail := f.Message
			if f.File != "" {
				detail += fmt.Sprintf("\nlocation: %s", f.File)
				if f.Line > 0 {
					detail += fmt.Sprintf(":%d", f.Line)
				}
			}
			if f.Suggestion != "" {
				detail += "\nfix: " + f.Suggestion
			}
			body.WriteString(xmlText(detail))
			body.WriteString("</failure>\n    </testcase>\n")
		}
	}
	for _, rule := range rules {
		emit(rule.ID, byRule[rule.ID])
	}
	for ruleID, fs := range byRule {
		if !seen[ruleID] {
			emit(ruleID, fs)
		}
	}
	fmt.Fprint(w, xml.Header)
	fmt.Fprintf(w, "<testsuites tests=\"%d\" failures=\"%d\" errors=\"0\" name=\"preflight\">\n", tests, failures)
	fmt.Fprintf(w, "  <testsuite name=%s tests=\"%d\" failures=\"%d\" errors=\"0\" skipped=\"0\">\n", xmlAttr("preflight "+r.Adapter), tests, failures)
	_, err := io.WriteString(w, body.String()+"  </testsuite>\n</testsuites>\n")
	return err
}

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func xmlAttr(s string) string {
	return `"` + xmlText(s) + `"`
}
