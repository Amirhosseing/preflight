package preflight

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Baseline is a list of accepted findings. Entries expire on a date so an
// exception cannot live forever.
type Baseline struct {
	Entries []BaselineEntry `json:"entries"`
}

// BaselineEntry suppresses findings matching rule_id, optionally narrowed by
// file and message_contains. Expires is an ISO date (YYYY-MM-DD).
type BaselineEntry struct {
	RuleID          string `json:"rule_id"`
	File            string `json:"file,omitempty"`
	MessageContains string `json:"message_contains,omitempty"`
	Expires         string `json:"expires"`
	Reason          string `json:"reason,omitempty"`
	Owner           string `json:"owner,omitempty"`
}

// LoadBaseline reads and validates a baseline JSON file.
func LoadBaseline(path string) (*Baseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	for i, e := range b.Entries {
		if strings.TrimSpace(e.RuleID) == "" {
			return nil, fmt.Errorf("baseline %s entry %d: rule_id is required", path, i)
		}
		if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
			return nil, fmt.Errorf("baseline %s entry %d (%s): expires must be YYYY-MM-DD: %w", path, i, e.RuleID, err)
		}
	}
	return &b, nil
}

// Apply returns findings not suppressed by an unexpired entry, the number of
// suppressed findings, and any expired entries. An entry expires at the end of
// the day written in Expires, in the local timezone.
func (b *Baseline) Apply(findings []Finding, now time.Time) (remaining []Finding, suppressed int, expired []BaselineEntry) {
	if b == nil {
		return append([]Finding(nil), findings...), 0, nil
	}
	today := now.Format("2006-01-02")
	var active []BaselineEntry
	for _, e := range b.Entries {
		if e.Expires < today {
			expired = append(expired, e)
			continue
		}
		active = append(active, e)
	}
	for _, f := range findings {
		matched := false
		for _, e := range active {
			if e.RuleID != f.RuleID {
				continue
			}
			if e.File != "" && !baselineFileMatch(e.File, f.File) {
				continue
			}
			if e.MessageContains != "" && !strings.Contains(f.Message, e.MessageContains) {
				continue
			}
			matched = true
			break
		}
		if matched {
			suppressed++
			continue
		}
		remaining = append(remaining, f)
	}
	return remaining, suppressed, expired
}

// Prune removes entries that have expired as of now and returns the remaining
// baseline and the removed entries. An entry is expired at the start of the
// day after its Expires date, matching Apply.
func (b *Baseline) Prune(now time.Time) (Baseline, []BaselineEntry) {
	if b == nil {
		return Baseline{}, nil
	}
	today := now.Format("2006-01-02")
	pruned := Baseline{Entries: make([]BaselineEntry, 0, len(b.Entries))}
	var removed []BaselineEntry
	for _, e := range b.Entries {
		if e.Expires < today {
			removed = append(removed, e)
			continue
		}
		pruned.Entries = append(pruned.Entries, e)
	}
	return pruned, removed
}

// Expiring returns active entries expiring within the next days days,
// soonest first. Entries already expired are not included.
func (b *Baseline) Expiring(now time.Time, days int) []BaselineEntry {
	if b == nil || days < 1 {
		return nil
	}
	today := now.Format("2006-01-02")
	limit := now.AddDate(0, 0, days).Format("2006-01-02")
	var out []BaselineEntry
	for _, e := range b.Entries {
		if e.Expires >= today && e.Expires <= limit {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Expires != out[j].Expires {
			return out[i].Expires < out[j].Expires
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// GenerateBaseline builds a baseline accepting every finding until expires.
// Findings with the same rule and file share one entry.
func GenerateBaseline(findings []Finding, expires time.Time, reason string) Baseline {
	return GenerateBaselineWithOwner(findings, expires, reason, "")
}

// GenerateBaselineWithOwner builds a baseline and records an optional owner
// for each accepted risk.
func GenerateBaselineWithOwner(findings []Finding, expires time.Time, reason, owner string) Baseline {
	date := expires.Format("2006-01-02")
	seen := map[string]bool{}
	var entries []BaselineEntry
	for _, f := range findings {
		key := f.RuleID + "\x00" + f.File
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, BaselineEntry{
			RuleID:  f.RuleID,
			File:    filepath.ToSlash(f.File),
			Expires: date,
			Reason:  reason,
			Owner:   owner,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].RuleID != entries[j].RuleID {
			return entries[i].RuleID < entries[j].RuleID
		}
		return entries[i].File < entries[j].File
	})
	return Baseline{Entries: entries}
}

func baselineFileMatch(pattern, finding string) bool {
	if finding == "" {
		return false
	}
	p := filepath.ToSlash(filepath.Clean(pattern))
	f := filepath.ToSlash(filepath.Clean(finding))
	if p == f {
		return true
	}
	if strings.Contains(p, "/") {
		return strings.HasSuffix(f, "/"+strings.TrimPrefix(p, "./"))
	}
	return filepath.Base(f) == p
}
