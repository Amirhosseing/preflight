package preflight

import (
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	ignoreDirective = regexp.MustCompile(`(?i)(?:preflight|agent-preflight)\s*:\s*(ignore-file|ignore)\s+([^\s]+)(.*)$`)
	directiveAttr   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_-]*)=(?:"([^"]*)"|'([^']*)'|(\S+))`)
)

type waiver struct {
	ruleIDs  []string
	fileWide bool
	expires  string
	owner    string
	reason   string
}

// ApplyInlineWaivers removes findings suppressed by a directive near the
// finding:
//
//	# preflight:ignore authelia/access-control reason="legacy" expires=2027-01-01
//	// preflight:ignore-file dex/tls-options
//
// An expired directive does not suppress the finding.
func ApplyInlineWaivers(findings []Finding, now time.Time) (kept []Finding, suppressed, expired int) {
	cache := map[string][]string{}
	today := now.Format("2006-01-02")
	for _, f := range findings {
		if f.File == "" || f.Line < 1 {
			kept = append(kept, f)
			continue
		}
		lines, ok := cache[f.File]
		if !ok {
			raw, err := os.ReadFile(f.File)
			if err != nil {
				kept = append(kept, f)
				continue
			}
			lines = strings.Split(string(raw), "\n")
			cache[f.File] = lines
		}
		matched, expiredMatch := false, false
		for _, w := range waiversFor(lines, f.Line) {
			if !w.matches(f.RuleID) {
				continue
			}
			if w.expires != "" && w.expires < today {
				expiredMatch = true
				continue
			}
			matched = true
			break
		}
		if matched {
			suppressed++
			continue
		}
		if expiredMatch {
			expired++
		}
		kept = append(kept, f)
	}
	return kept, suppressed, expired
}

func waiversFor(lines []string, line int) []waiver {
	var out []waiver
	for i := 0; i < len(lines) && i < 5; i++ {
		if w, ok := parseWaiver(lines[i]); ok && w.fileWide {
			out = append(out, w)
		}
	}
	start := line - 3
	if start < 0 {
		start = 0
	}
	end := line
	if end > len(lines) {
		end = len(lines)
	}
	for i := start; i < end; i++ {
		if w, ok := parseWaiver(lines[i]); ok && !w.fileWide {
			out = append(out, w)
		}
	}
	return out
}

func parseWaiver(line string) (waiver, bool) {
	m := ignoreDirective.FindStringSubmatch(line)
	if m == nil {
		return waiver{}, false
	}
	w := waiver{fileWide: strings.EqualFold(m[1], "ignore-file")}
	for _, id := range strings.Split(m[2], ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			w.ruleIDs = append(w.ruleIDs, id)
		}
	}
	for _, attr := range directiveAttr.FindAllStringSubmatch(m[3], -1) {
		value := attr[2]
		if value == "" {
			value = attr[3]
		}
		if value == "" {
			value = attr[4]
		}
		switch strings.ToLower(attr[1]) {
		case "expires":
			w.expires = strings.TrimSpace(value)
		case "owner":
			w.owner = strings.TrimSpace(value)
		case "reason":
			w.reason = strings.TrimSpace(value)
		}
	}
	return w, len(w.ruleIDs) > 0
}

func (w waiver) matches(ruleID string) bool {
	for _, id := range w.ruleIDs {
		if id == "*" || strings.EqualFold(id, "all") || id == ruleID {
			return true
		}
	}
	return false
}
