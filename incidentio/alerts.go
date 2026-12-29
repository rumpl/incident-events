package incidentio

import (
	"context"
	"errors"
	"net/url"
)

// ErrNotFound reports an alert or incident that no longer exists.
var ErrNotFound = errors.New("not found")

// AlertSource supplies the alert snapshots a poll observes. The default reads
// the REST API with Config.APIKey; set Config.Alerts to read them elsewhere,
// such as from incident.io's MCP server.
type AlertSource interface {
	// FiringAlerts returns the alerts firing now.
	FiringAlerts(ctx context.Context) ([]Item, error)
	// Alert returns one alert's current state, used to see how an alert that
	// left the firing list ended. It returns an error wrapping ErrNotFound
	// when the alert is gone.
	Alert(ctx context.Context, id string) (Item, error)
}

// AlertURL is an alert's page in the incident.io dashboard.
func AlertURL(id string) string { return "https://app.incident.io/alerts/" + id }

// restAlerts reads alerts from the REST API and names them with the directory.
type restAlerts struct {
	client *Client
	dir    *directory
}

func (r restAlerts) FiringAlerts(ctx context.Context) ([]Item, error) {
	alerts, err := r.client.ListAlerts(ctx, url.Values{"status[one_of]": {"firing"}})
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(alerts))
	for _, a := range alerts {
		items = append(items, r.dir.alert(a))
	}
	return items, nil
}

func (r restAlerts) Alert(ctx context.Context, id string) (Item, error) {
	a, err := r.client.GetAlert(ctx, id)
	if err != nil {
		return Item{}, err
	}
	return r.dir.alert(a), nil
}
