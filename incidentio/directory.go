package incidentio

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// APIIncident is the subset of an incident.io IncidentV2 used here.
type APIIncident struct {
	ID                 string         `json:"id"`
	Reference          string         `json:"reference"`
	Name               string         `json:"name"`
	Summary            string         `json:"summary"`
	Permalink          string         `json:"permalink"`
	Mode               string         `json:"mode"`
	Severity           *Severity      `json:"severity"`
	IncidentStatus     IncidentStatus `json:"incident_status"`
	TeamIDs            []string       `json:"team_ids"`
	CustomFieldEntries []struct {
		Values []struct {
			ValueCatalogEntry *Ref `json:"value_catalog_entry"`
		} `json:"values"`
	} `json:"custom_field_entries"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// APIAlert is the subset of an incident.io AlertV2 used here.
type APIAlert struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	Status        string `json:"status"`
	AlertSourceID string `json:"alert_source_id"`
	SourceURL     string `json:"source_url"`
	Attributes    []struct {
		Value      *alertAttributeValue  `json:"value"`
		ArrayValue []alertAttributeValue `json:"array_value"`
	} `json:"attributes"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

type alertAttributeValue struct {
	CatalogEntry *struct {
		ID            string `json:"id"`
		CatalogTypeID string `json:"catalog_type_id"`
		Name          string `json:"name"`
	} `json:"catalog_entry"`
}

// Incident status categories that end an incident.
var (
	resolvedCategories = []string{"learning", "closed"}
	inactiveCategories = []string{"learning", "closed", "declined", "canceled", "merged"}
)

func isActiveIncident(category string) bool { return !slices.Contains(inactiveCategories, category) }

// directory resolves team, service, alert source and severity names.
type directory struct {
	mu            sync.RWMutex
	severities    []Severity
	statuses      []IncidentStatus
	sources       map[string]apiAlertSource
	teams         map[string]Ref
	teamTypes     map[string]bool
	serviceTypeID string
	services      map[string]Ref
}

func (d *directory) refresh(ctx context.Context, c *Client, serviceType string) error {
	var errs []error
	severities, err := c.Severities(ctx)
	errs = append(errs, err)
	statuses, err := c.IncidentStatuses(ctx)
	errs = append(errs, err)
	sourceList, err := c.alertSources(ctx)
	errs = append(errs, err)
	teamList, err := c.teams(ctx)
	errs = append(errs, err)
	types, err := c.catalogTypes(ctx)
	errs = append(errs, err)

	sources := map[string]apiAlertSource{}
	for _, s := range sourceList {
		sources[s.ID] = s
	}
	teams := map[string]Ref{}
	for _, t := range teamList {
		teams[t.ID] = Ref{ID: t.ID, Name: t.Name}
		if t.CatalogEntry.ID != "" {
			teams[t.CatalogEntry.ID] = Ref{ID: t.ID, Name: t.Name}
		}
	}
	teamTypes := map[string]bool{}
	serviceTypeID := ""
	for _, t := range types {
		if t.IsTeamType {
			teamTypes[t.ID] = true
		}
		if strings.EqualFold(t.Name, serviceType) || t.TypeName == `Custom["`+serviceType+`"]` {
			serviceTypeID = t.ID
		}
	}
	services := map[string]Ref{}
	if serviceTypeID != "" {
		entries, err := c.catalogEntries(ctx, serviceTypeID)
		errs = append(errs, err)
		for _, e := range entries {
			services[e.ID] = e
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.severities, d.statuses, d.sources = severities, statuses, sources
	d.teams, d.teamTypes, d.serviceTypeID, d.services = teams, teamTypes, serviceTypeID, services
	return errors.Join(errs...)
}

func (d *directory) severityList() []Severity {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.severities
}

func (d *directory) team(id string) Ref {
	if t, ok := d.teams[id]; ok {
		return t
	}
	return Ref{ID: id}
}

func (d *directory) incident(in APIIncident) Item {
	d.mu.RLock()
	defer d.mu.RUnlock()
	item := Item{
		Kind:           KindIncident,
		ID:             in.ID,
		Reference:      in.Reference,
		Title:          in.Name,
		Summary:        in.Summary,
		Severity:       in.Severity,
		Status:         in.IncidentStatus.Name,
		StatusCategory: in.IncidentStatus.Category,
		URL:            in.Permalink,
		CreatedAt:      in.CreatedAt,
		UpdatedAt:      in.UpdatedAt,
	}
	for _, id := range in.TeamIDs {
		item.Teams = appendRef(item.Teams, d.team(id))
	}
	for _, entry := range in.CustomFieldEntries {
		for _, v := range entry.Values {
			if e := v.ValueCatalogEntry; e != nil {
				if _, ok := d.services[e.ID]; ok {
					item.Services = appendRef(item.Services, Ref{ID: e.ID, Name: e.Name})
				}
			}
		}
	}
	return item
}

func (d *directory) alert(in APIAlert) Item {
	d.mu.RLock()
	defer d.mu.RUnlock()
	item := Item{
		Kind:        KindAlert,
		ID:          in.ID,
		Title:       in.Title,
		Summary:     in.Description,
		Status:      in.Status,
		AlertSource: &Ref{ID: in.AlertSourceID},
		URL:         AlertURL(in.ID),
		SourceURL:   in.SourceURL,
		CreatedAt:   in.CreatedAt,
		UpdatedAt:   in.UpdatedAt,
		ResolvedAt:  in.ResolvedAt,
	}
	if src, ok := d.sources[in.AlertSourceID]; ok {
		item.AlertSource.Name = src.Name
		for _, id := range src.OwningTeamIDs {
			item.Teams = appendRef(item.Teams, d.team(id))
		}
	}
	for _, attr := range in.Attributes {
		values := attr.ArrayValue
		if attr.Value != nil {
			values = append(values, *attr.Value)
		}
		for _, v := range values {
			e := v.CatalogEntry
			switch {
			case e == nil:
			case d.serviceTypeID != "" && e.CatalogTypeID == d.serviceTypeID:
				item.Services = appendRef(item.Services, Ref{ID: e.ID, Name: e.Name})
			case d.teamTypes[e.CatalogTypeID]:
				item.Teams = appendRef(item.Teams, d.team(e.ID))
			}
		}
	}
	return item
}

func appendRef(refs []Ref, r Ref) []Ref {
	if slices.ContainsFunc(refs, func(x Ref) bool { return x.ID == r.ID }) {
		return refs
	}
	return append(refs, r)
}
