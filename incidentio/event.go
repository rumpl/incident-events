// Package incidentio watches incident.io alerts and incidents and reports
// changes as typed events. It polls the public REST API, receives signed
// webhooks, or both; either way one change detector decides what is new.
package incidentio

import (
	"encoding/json"
	"time"
)

// Event names.
const (
	EventAlertFiring           = "incidentio.alert.firing"
	EventAlertResolved         = "incidentio.alert.resolved"
	EventIncidentCreated       = "incidentio.incident.created"
	EventIncidentUpdated       = "incidentio.incident.updated"
	EventIncidentStatusChanged = "incidentio.incident.status_changed"
	EventIncidentResolved      = "incidentio.incident.resolved"
)

// EventNames lists every event a Watcher can emit.
var EventNames = []string{
	EventAlertFiring,
	EventAlertResolved,
	EventIncidentCreated,
	EventIncidentUpdated,
	EventIncidentStatusChanged,
	EventIncidentResolved,
}

// Kinds of entity.
const (
	KindAlert    = "alert"
	KindIncident = "incident"
)

// Ref names a team, service or alert source.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Severity is an incident severity. Higher ranks are more severe.
type Severity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Rank int    `json:"rank"`
}

// Change is the old and new value of an updated incident field.
type Change struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Item is the compact, normalized view of an alert or incident.
type Item struct {
	Kind           string    `json:"kind"`
	ID             string    `json:"id"`
	Reference      string    `json:"reference,omitempty"`
	Title          string    `json:"title"`
	Summary        string    `json:"summary,omitempty"`
	Severity       *Severity `json:"severity,omitempty"`
	Status         string    `json:"status"`
	StatusCategory string    `json:"status_category,omitempty"`
	Services       []Ref     `json:"services,omitempty"`
	Teams          []Ref     `json:"teams,omitempty"`
	AlertSource    *Ref      `json:"alert_source,omitempty"`
	// Priority is an alert's priority, when its AlertSource provides one.
	Priority   *Ref       `json:"priority,omitempty"`
	URL        string     `json:"url,omitempty"`
	SourceURL  string     `json:"source_url,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// Event is one detected change.
type Event struct {
	// ID is stable for a given change, whichever mode observed it.
	ID   string `json:"event_id"`
	Name string `json:"name"`
	Item
	// PreviousStatus is set on status_changed and resolved events.
	PreviousStatus string            `json:"previous_status,omitempty"`
	Changes        map[string]Change `json:"changes,omitempty"`
	// Origin is "poll" or "webhook".
	Origin     string    `json:"origin"`
	DetectedAt time.Time `json:"detected_at"`
}

// Data returns the event payload as a JSON object.
func (e Event) Data() map[string]any {
	raw, _ := json.Marshal(e)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	delete(out, "event_id")
	delete(out, "name")
	return out
}
