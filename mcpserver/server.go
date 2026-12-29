// Package mcpserver exposes an incidentio.Watcher as an MCP events server.
package mcpserver

import (
	"context"
	"io"
	"log/slog"

	"github.com/rumpl/gh-events/mcpevents"

	"github.com/rumpl/incident-events/incidentio"
)

// Name is the MCP server name reported during initialization.
const Name = "incident-events"

// Server serves a watcher's events and tools. It does not own the watcher.
type Server struct {
	*mcpevents.Server

	watcher *incidentio.Watcher
}

// Listen reserves addr without serving; call Start. An empty addr picks an
// ephemeral loopback port.
func Listen(addr string, w *incidentio.Watcher) (*Server, error) {
	s := &Server{watcher: w}
	srv, err := mcpevents.Listen(addr, Name, s)
	if err != nil {
		return nil, err
	}
	s.Server = srv
	return s, nil
}

// ServeStdio serves over newline-delimited JSON-RPC on r and w.
func ServeStdio(ctx context.Context, watcher *incidentio.Watcher, r io.Reader, w io.Writer) error {
	return mcpevents.ServeStdio(ctx, Name, &Server{watcher: watcher}, r, w)
}

func (s *Server) Logger() *slog.Logger { return s.watcher.Config().Logger }

var descriptions = map[string]string{
	incidentio.EventAlertFiring:           "An alert started firing (or fired again after resolving).",
	incidentio.EventAlertResolved:         "A firing alert resolved.",
	incidentio.EventIncidentCreated:       "A new open incident appeared (including triage).",
	incidentio.EventIncidentUpdated:       "An incident's title, summary or severity changed; see changes{field:{from,to}}.",
	incidentio.EventIncidentStatusChanged: "An incident moved to another status; see previous_status.",
	incidentio.EventIncidentResolved:      "An incident moved to a resolved status category (post-incident or closed).",
}

func (*Server) Events() []mcpevents.EventDescriptor {
	out := make([]mcpevents.EventDescriptor, 0, len(incidentio.EventNames))
	for _, name := range incidentio.EventNames {
		out = append(out, mcpevents.EventDescriptor{
			Name:        name,
			Description: descriptions[name] + " Payload: id, title, summary, severity, status, services, teams, alert_source, url and timestamps.",
			InputSchema: filterSchema(),
		})
	}
	return out
}

func (s *Server) Subscribe(ctx context.Context, eventName string, arguments map[string]any) (<-chan mcpevents.Event, func(), error) {
	filter := incidentio.Filter{
		Services:     stringList(arguments, "services"),
		Teams:        stringList(arguments, "teams"),
		AlertSources: stringList(arguments, "alert_sources"),
		MinSeverity:  stringArg(arguments, "min_severity"),
	}
	in, unsubscribe := s.watcher.Subscribe(filter, 64)
	out := make(chan mcpevents.Event, 64)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-in:
				if !ok {
					return
				}
				if ev.Name != eventName {
					continue
				}
				select {
				case out <- mcpevents.Event{ID: ev.ID, Name: ev.Name, Timestamp: ev.DetectedAt, Data: ev.Data()}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, unsubscribe, nil
}

func filterSchema() map[string]any {
	list := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"services":      list("Catalog service names or IDs; any may match."),
			"teams":         list("Team names or IDs; any may match."),
			"alert_sources": list("Alert source names or IDs; any may match."),
			"min_severity": map[string]any{
				"type":        "string",
				"description": "Minimum incident severity, by name (e.g. 'Major') or rank. Does not filter alerts.",
			},
		},
	}
}

func stringArg(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func stringList(args map[string]any, key string) []string {
	switch v := args[key].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
