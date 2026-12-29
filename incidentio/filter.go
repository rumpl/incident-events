package incidentio

import (
	"slices"
	"strconv"
	"strings"
)

// Filter selects events. Values match IDs or names, case-insensitively.
// Empty lists match everything; non-empty lists must all match (AND), and
// any value within a list may match (OR).
type Filter struct {
	Services     []string `json:"services,omitempty"`
	Teams        []string `json:"teams,omitempty"`
	AlertSources []string `json:"alert_sources,omitempty"`
	// MinSeverity is a severity name or rank. Alerts have no severity and are
	// not filtered by it; incidents without a severity (triage) are dropped.
	MinSeverity string `json:"min_severity,omitempty"`
}

// Match reports whether ev passes f. severities resolves MinSeverity names to
// ranks; an unknown name matches nothing.
func (f Filter) Match(ev Event, severities []Severity) bool {
	if !matchRefs(f.Services, ev.Services) || !matchRefs(f.Teams, ev.Teams) {
		return false
	}
	if len(f.AlertSources) > 0 {
		if ev.AlertSource == nil || !matchRefs(f.AlertSources, []Ref{*ev.AlertSource}) {
			return false
		}
	}
	if f.MinSeverity == "" || ev.Kind == KindAlert {
		return true
	}
	minRank, ok := severityRank(f.MinSeverity, severities)
	return ok && ev.Severity != nil && ev.Severity.Rank >= minRank
}

func matchRefs(want []string, have []Ref) bool {
	if len(want) == 0 {
		return true
	}
	return slices.ContainsFunc(have, func(r Ref) bool {
		return slices.ContainsFunc(want, func(w string) bool {
			return strings.EqualFold(w, r.ID) || strings.EqualFold(w, r.Name)
		})
	})
}

func severityRank(name string, severities []Severity) (int, bool) {
	if rank, err := strconv.Atoi(name); err == nil {
		return rank, true
	}
	for _, s := range severities {
		if strings.EqualFold(s.Name, name) || s.ID == name {
			return s.Rank, true
		}
	}
	return 0, false
}
