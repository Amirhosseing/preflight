package preflight

import (
	"encoding/json"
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
