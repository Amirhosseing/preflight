package preflight

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

type codeClimateIssue struct {
	Description string              `json:"description"`
	CheckName   string              `json:"check_name"`
	Fingerprint string              `json:"fingerprint"`
	Severity    string              `json:"severity"`
	Location    codeClimateLocation `json:"location"`
}

type codeClimateLocation struct {
	Path  string           `json:"path"`
	Lines codeClimateLines `json:"lines"`
}

type codeClimateLines struct {
	Begin int `json:"begin"`
}

func codeClimateSeverity(s Severity) string {
	switch s {
	case SeverityError:
		return "critical"
	case SeverityWarning:
		return "major"
	case SeverityNote:
		return "minor"
	default:
		return "major"
	}
}

// WriteCodeClimate writes a Code Climate / GitLab Code Quality JSON report.
func WriteCodeClimate(w io.Writer, r Report) error {
	issues := make([]codeClimateIssue, 0, len(r.Findings))
	for _, f := range r.Findings {
		description := f.Message
		if f.Suggestion != "" {
			description += " Fix: " + f.Suggestion
		}
		path := filepath.ToSlash(f.File)
		if path == "" {
			path = "(environment)"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		issues = append(issues, codeClimateIssue{
			Description: description,
			CheckName:   f.RuleID,
			Fingerprint: sarifFingerprint(f),
			Severity:    codeClimateSeverity(f.Severity),
			Location: codeClimateLocation{
				Path:  path,
				Lines: codeClimateLines{Begin: line},
			},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}

// WriteCSV writes findings as CSV with one row per finding.
func WriteCSV(w io.Writer, r Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"severity", "rule_id", "title", "file", "line", "message", "suggestion"}); err != nil {
		return err
	}
	for _, f := range r.Findings {
		line := ""
		if f.Line > 0 {
			line = strconv.Itoa(f.Line)
		}
		if err := cw.Write([]string{
			string(f.Severity), f.RuleID, f.Title, filepath.ToSlash(f.File), line, f.Message, f.Suggestion,
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteHTML writes a standalone HTML report suitable for CI artifacts.
func WriteHTML(w io.Writer, r Report) error {
	s := r.Summarize()
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	b.WriteString("<title>Preflight report</title>")
	b.WriteString("<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#0f172a;background:#f8fafc}")
	b.WriteString("h1{font-size:1.4rem}table{border-collapse:collapse;width:100%;background:#fff}")
	b.WriteString("th,td{border:1px solid #cbd5e1;padding:.5rem;text-align:left;vertical-align:top;font-size:.9rem}")
	b.WriteString("th{background:#e2e8f0}code{font-family:ui-monospace,monospace;font-size:.85rem}")
	b.WriteString(".error{color:#b91c1c}.warning{color:#b45309}.note{color:#1d4ed8}</style></head><body>\n")
	fmt.Fprintf(&b, "<h1>Preflight: <code>%s</code></h1>\n<p>%s</p>\n", html.EscapeString(r.Adapter), html.EscapeString(r.Path))
	if len(r.Findings) == 0 {
		b.WriteString("<p>No findings.</p>\n")
	} else {
		fmt.Fprintf(&b, "<p><strong>%d finding(s):</strong> %d error(s), %d warning(s), %d note(s)</p>\n",
			len(r.Findings), s.Errors, s.Warnings, s.Notes)
		b.WriteString("<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th><th>Fix</th></tr></thead><tbody>\n")
		for _, f := range r.Findings {
			loc := filepath.ToSlash(f.File)
			if loc != "" && f.Line > 0 {
				loc += fmt.Sprintf(":%d", f.Line)
			}
			fmt.Fprintf(&b, "<tr><td class=\"%s\">%s</td><td><code>%s</code><br>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(string(f.Severity)), html.EscapeString(string(f.Severity)),
				html.EscapeString(f.RuleID), html.EscapeString(f.Title),
				html.EscapeString(loc), html.EscapeString(f.Message), html.EscapeString(f.Suggestion))
		}
		b.WriteString("</tbody></table>\n")
	}
	b.WriteString("</body></html>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
