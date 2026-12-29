package mcpserver

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/url"

	"github.com/rumpl/gh-events/mcpevents"

	"github.com/rumpl/incident-events/incidentio"
)

func (s *Server) Tools() []mcpevents.Tool {
	c := s.watcher.Client()
	idSchema := func(desc string, extra map[string]any) map[string]any {
		props := map[string]any{"id": map[string]any{"type": "string", "description": desc}}
		maps.Copy(props, extra)
		return map[string]any{"type": "object", "properties": props, "required": []string{"id"}}
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

	return []mcpevents.Tool{
		{
			Name:        "incidentio_incident_list",
			Description: "List incidents. Defaults to open ones (triage, active, paused).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{
				"status_category": map[string]any{
					"type": "array", "items": map[string]any{"type": "string"},
					"description": "Status categories to include: triage, live, paused, learning, closed, declined, canceled, merged.",
				},
			}},
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				q := url.Values{"status_category[not_in]": {"learning", "closed", "declined", "canceled", "merged"}}
				if cats := stringList(args, "status_category"); len(cats) > 0 {
					q = url.Values{"status_category[one_of]": cats}
				}
				incidents, err := c.ListIncidents(ctx, q)
				if err != nil {
					return "", err
				}
				items := make([]incidentio.Item, 0, len(incidents))
				for _, in := range incidents {
					items = append(items, s.watcher.IncidentItem(in))
				}
				return jsonText(items)
			},
		},
		{
			Name:        "incidentio_incident_show",
			Description: "Show one incident by ID.",
			InputSchema: idSchema("Incident ID.", nil),
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				in, err := c.GetIncident(ctx, stringArg(args, "id"))
				if err != nil {
					return "", err
				}
				return jsonText(s.watcher.IncidentItem(in))
			},
		},
		{
			Name:        "incidentio_alert_list",
			Description: "List alerts. Defaults to firing alerts.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{
				"status":       map[string]any{"type": "string", "enum": []string{"firing", "resolved"}, "description": "Alert status (default firing)."},
				"alert_source": str("Alert source ID."),
			}},
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				q := url.Values{"status[one_of]": {cmp.Or(stringArg(args, "status"), "firing")}}
				if src := stringArg(args, "alert_source"); src != "" {
					q.Set("alert_source[one_of]", src)
				}
				alerts, err := c.ListAlerts(ctx, q)
				if err != nil {
					return "", err
				}
				items := make([]incidentio.Item, 0, len(alerts))
				for _, a := range alerts {
					items = append(items, s.watcher.AlertItem(a))
				}
				return jsonText(items)
			},
		},
		{
			Name:        "incidentio_alert_show",
			Description: "Show one alert by ID.",
			InputSchema: idSchema("Alert ID.", nil),
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				a, err := c.GetAlert(ctx, stringArg(args, "id"))
				if err != nil {
					return "", err
				}
				return jsonText(s.watcher.AlertItem(a))
			},
		},
		{
			Name:        "incidentio_alert_resolve",
			Description: "Resolve a firing alert.",
			InputSchema: idSchema("Alert ID.", nil),
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				a, err := c.ResolveAlert(ctx, stringArg(args, "id"))
				if err != nil {
					return "", err
				}
				return jsonText(s.watcher.AlertItem(a))
			},
		},
		{
			Name:        "incidentio_incident_update",
			Description: "Change an incident's status, severity or summary. Set notify_channel to announce it in the incident channel.",
			InputSchema: idSchema("Incident ID.", map[string]any{
				"status":         str("New status name or ID."),
				"severity":       str("New severity name or ID."),
				"summary":        str("New summary."),
				"notify_channel": map[string]any{"type": "boolean", "description": "Announce the change in the incident channel (default false)."},
			}),
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				edit := incidentio.IncidentEdit{Summary: stringArg(args, "summary")}
				var err error
				if edit.IncidentStatusID, edit.SeverityID, err = s.resolve(ctx, args); err != nil {
					return "", err
				}
				if edit == (incidentio.IncidentEdit{}) {
					return "", errors.New("nothing to change: set status, severity or summary")
				}
				notify, _ := args["notify_channel"].(bool)
				in, err := c.EditIncident(ctx, stringArg(args, "id"), edit, notify)
				if err != nil {
					return "", err
				}
				return jsonText(s.watcher.IncidentItem(in))
			},
		},
		{
			Name:        "incidentio_incident_post_update",
			Description: "Share an incident update: a message, optionally moving the incident to a new status or severity.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":       str("Incident ID."),
					"message":  str("Update message."),
					"status":   str("Optional new status name or ID."),
					"severity": str("Optional new severity name or ID."),
				},
				"required": []string{"id", "message"},
			},
			Call: func(ctx context.Context, args map[string]any) (string, error) {
				update := incidentio.IncidentUpdate{
					IncidentID:     stringArg(args, "id"),
					IdempotencyKey: rand.Text(),
					Message:        stringArg(args, "message"),
				}
				var err error
				if update.ToIncidentStatusID, update.ToSeverityID, err = s.resolve(ctx, args); err != nil {
					return "", err
				}
				raw, err := c.CreateIncidentUpdate(ctx, update)
				return string(raw), err
			},
		},
	}
}

// resolve maps the optional "status" and "severity" arguments to IDs.
func (s *Server) resolve(ctx context.Context, args map[string]any) (statusID, severityID string, err error) {
	if v := stringArg(args, "status"); v != "" {
		if statusID, err = s.watcher.ResolveStatus(ctx, v); err != nil {
			return "", "", err
		}
	}
	if v := stringArg(args, "severity"); v != "" {
		if severityID, err = s.watcher.ResolveSeverity(ctx, v); err != nil {
			return "", "", err
		}
	}
	return statusID, severityID, nil
}

func jsonText(v any) (string, error) {
	raw, err := json.Marshal(v)
	return string(raw), err
}
