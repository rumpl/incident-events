package incidentio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client is a small incident.io REST client.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
	logger  *slog.Logger

	mu    sync.Mutex
	etags map[string]cached
}

type cached struct {
	etag string
	body []byte
}

// NewClient returns a client for baseURL (DefaultBaseURL if empty).
func NewClient(baseURL, apiKey string, httpClient *http.Client, logger *slog.Logger) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		http:    httpClient,
		logger:  logger,
		etags:   map[string]cached{},
	}
}

// APIError is a non-2xx response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("incident.io API: HTTP %d: %s", e.Status, e.Body)
}

// Is makes a 404 match ErrNotFound.
func (e *APIError) Is(target error) bool {
	return target == ErrNotFound && e.Status == http.StatusNotFound
}

const maxAttempts = 4

// do sends a request, retrying 429 and 5xx responses with backoff. GET
// responses carrying an ETag are revalidated with If-None-Match.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	if c.apiKey == "" {
		return fmt.Errorf("incident.io API key is not configured")
	}
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return err
		}
	}
	backoff := time.Second
	for attempt := 1; ; attempt++ {
		body, retryAfter, err := c.once(ctx, method, u, payload)
		if err == nil {
			if out == nil || len(body) == 0 {
				return nil
			}
			return json.Unmarshal(body, out)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || attempt == maxAttempts || (apiErr.Status != http.StatusTooManyRequests && apiErr.Status < 500) {
			return err
		}
		wait := backoff
		if retryAfter > 0 {
			wait = retryAfter
		}
		c.logger.Warn("incident.io API retry", "status", apiErr.Status, "wait", wait, "path", path)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
	}
}

func (c *Client) once(ctx context.Context, method, u string, payload []byte) ([]byte, time.Duration, error) {
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.mu.Lock()
	prev, hasPrev := c.etags[u]
	c.mu.Unlock()
	if method == http.MethodGet && hasPrev {
		req.Header.Set("If-None-Match", prev.etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, 0, err
	}
	switch {
	case resp.StatusCode == http.StatusNotModified && hasPrev:
		return prev.body, 0, nil
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if etag := resp.Header.Get("ETag"); method == http.MethodGet && etag != "" {
			c.mu.Lock()
			c.etags[u] = cached{etag: etag, body: body}
			c.mu.Unlock()
		}
		return body, 0, nil
	}
	retryAfter := time.Duration(0)
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		retryAfter = time.Duration(s) * time.Second
	}
	return nil, retryAfter, &APIError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
}

type paginationMeta struct {
	PaginationMeta struct {
		After string `json:"after"`
	} `json:"pagination_meta"`
}

// list follows "after" cursors and calls page with each raw page.
func (c *Client) list(ctx context.Context, path string, query url.Values, pageSize int, page func([]byte) (int, error)) error {
	q := url.Values{}
	maps.Copy(q, query)
	q.Set("page_size", strconv.Itoa(pageSize))
	for {
		var raw json.RawMessage
		if err := c.do(ctx, http.MethodGet, path, q, nil, &raw); err != nil {
			return err
		}
		n, err := page(raw)
		if err != nil {
			return err
		}
		var meta paginationMeta
		_ = json.Unmarshal(raw, &meta)
		if n == 0 || meta.PaginationMeta.After == "" || meta.PaginationMeta.After == q.Get("after") {
			return nil
		}
		q.Set("after", meta.PaginationMeta.After)
	}
}

func listAll[T any](ctx context.Context, c *Client, path, key string, query url.Values, pageSize int) ([]T, error) {
	var out []T
	err := c.list(ctx, path, query, pageSize, func(raw []byte) (int, error) {
		var page map[string]json.RawMessage
		if err := json.Unmarshal(raw, &page); err != nil {
			return 0, err
		}
		var items []T
		if err := json.Unmarshal(page[key], &items); err != nil {
			return 0, err
		}
		out = append(out, items...)
		return len(items), nil
	})
	return out, err
}

// ListIncidents lists incidents matching the bracket-syntax query filters,
// e.g. "status_category[not_in]".
func (c *Client) ListIncidents(ctx context.Context, query url.Values) ([]APIIncident, error) {
	return listAll[APIIncident](ctx, c, "/v2/incidents", "incidents", query, 250)
}

func (c *Client) GetIncident(ctx context.Context, id string) (APIIncident, error) {
	var out struct {
		Incident APIIncident `json:"incident"`
	}
	err := c.do(ctx, http.MethodGet, "/v2/incidents/"+url.PathEscape(id), nil, nil, &out)
	return out.Incident, err
}

// ListAlerts lists alerts matching the bracket-syntax query filters, e.g.
// "status[one_of]".
func (c *Client) ListAlerts(ctx context.Context, query url.Values) ([]APIAlert, error) {
	return listAll[APIAlert](ctx, c, "/v2/alerts", "alerts", query, 50)
}

func (c *Client) GetAlert(ctx context.Context, id string) (APIAlert, error) {
	var out struct {
		Alert APIAlert `json:"alert"`
	}
	err := c.do(ctx, http.MethodGet, "/v2/alerts/"+url.PathEscape(id), nil, nil, &out)
	return out.Alert, err
}

func (c *Client) ResolveAlert(ctx context.Context, id string) (APIAlert, error) {
	var out struct {
		Alert APIAlert `json:"alert"`
	}
	err := c.do(ctx, http.MethodPost, "/v2/alerts/"+url.PathEscape(id)+"/actions/resolve", nil, nil, &out)
	return out.Alert, err
}

// IncidentEdit holds the incident fields to change; empty fields are kept.
type IncidentEdit struct {
	IncidentStatusID string `json:"incident_status_id,omitempty"`
	SeverityID       string `json:"severity_id,omitempty"`
	Summary          string `json:"summary,omitempty"`
}

func (c *Client) EditIncident(ctx context.Context, id string, edit IncidentEdit, notifyChannel bool) (APIIncident, error) {
	var out struct {
		Incident APIIncident `json:"incident"`
	}
	in := map[string]any{"incident": edit, "notify_incident_channel": notifyChannel}
	err := c.do(ctx, http.MethodPost, "/v2/incidents/"+url.PathEscape(id)+"/actions/edit", nil, in, &out)
	return out.Incident, err
}

// IncidentUpdate is a status update shared on an incident.
type IncidentUpdate struct {
	IncidentID         string `json:"incident_id"`
	IdempotencyKey     string `json:"idempotency_key"`
	Message            string `json:"message,omitempty"`
	ToIncidentStatusID string `json:"to_incident_status_id,omitempty"`
	ToSeverityID       string `json:"to_severity_id,omitempty"`
}

func (c *Client) CreateIncidentUpdate(ctx context.Context, update IncidentUpdate) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.do(ctx, http.MethodPost, "/v2/incident_updates", nil, update, &out)
	return out, err
}

func (c *Client) Severities(ctx context.Context) ([]Severity, error) {
	var out struct {
		Severities []Severity `json:"severities"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/severities", nil, nil, &out)
	return out.Severities, err
}

// IncidentStatus is a configured incident status.
type IncidentStatus struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

func (c *Client) IncidentStatuses(ctx context.Context) ([]IncidentStatus, error) {
	var out struct {
		IncidentStatuses []IncidentStatus `json:"incident_statuses"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/incident_statuses", nil, nil, &out)
	return out.IncidentStatuses, err
}

type apiAlertSource struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	OwningTeamIDs []string `json:"owning_team_ids"`
}

func (c *Client) alertSources(ctx context.Context) ([]apiAlertSource, error) {
	var out struct {
		AlertSources []apiAlertSource `json:"alert_sources"`
	}
	err := c.do(ctx, http.MethodGet, "/v2/alert_sources", nil, nil, &out)
	return out.AlertSources, err
}

type apiTeam struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	CatalogEntry struct {
		ID string `json:"id"`
	} `json:"catalog_entry"`
}

func (c *Client) teams(ctx context.Context) ([]apiTeam, error) {
	return listAll[apiTeam](ctx, c, "/v3/teams", "teams", nil, 250)
}

type apiCatalogType struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TypeName   string `json:"type_name"`
	IsTeamType bool   `json:"is_team_type"`
}

func (c *Client) catalogTypes(ctx context.Context) ([]apiCatalogType, error) {
	var out struct {
		CatalogTypes []apiCatalogType `json:"catalog_types"`
	}
	err := c.do(ctx, http.MethodGet, "/v3/catalog_types", nil, nil, &out)
	return out.CatalogTypes, err
}

func (c *Client) catalogEntries(ctx context.Context, typeID string) ([]Ref, error) {
	return listAll[Ref](ctx, c, "/v3/catalog_entries", "catalog_entries", url.Values{"catalog_type_id": {typeID}}, 250)
}
