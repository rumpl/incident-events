package incidentio

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSecret = "whsec_" + "c2VjcmV0LXNpZ25pbmcta2V5" // base64("secret-signing-key")

// fakeAPI serves the incident.io endpoints the watcher uses.
type fakeAPI struct {
	mu        sync.Mutex
	incidents map[string]map[string]any
	alerts    map[string]map[string]any
}

func newFakeAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{incidents: map[string]map[string]any{}, alerts: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-key" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	var body any
	switch path := r.URL.Path; {
	case path == "/v1/severities":
		body = map[string]any{"severities": []map[string]any{
			{"id": "sev-minor", "name": "Minor", "rank": 1},
			{"id": "sev-major", "name": "Major", "rank": 2},
			{"id": "sev-critical", "name": "Critical", "rank": 3},
		}}
	case path == "/v1/incident_statuses":
		body = map[string]any{"incident_statuses": []any{}}
	case path == "/v2/alert_sources":
		body = map[string]any{"alert_sources": []map[string]any{{"id": "src-1", "name": "Datadog", "owning_team_ids": []string{"team-1"}}}}
	case path == "/v3/teams":
		body = map[string]any{"teams": []map[string]any{{"id": "team-1", "name": "Payments", "catalog_entry": map[string]any{"id": "cat-team-1"}}}, "pagination_meta": map[string]any{}}
	case path == "/v3/catalog_types":
		body = map[string]any{"catalog_types": []map[string]any{{"id": "type-svc", "name": "Service", "type_name": `Custom["Service"]`}}}
	case path == "/v3/catalog_entries":
		body = map[string]any{"catalog_entries": []map[string]any{{"id": "svc-api", "name": "payments-api"}}, "pagination_meta": map[string]any{}}
	case path == "/v2/incidents":
		var list []map[string]any
		for _, in := range f.incidents {
			cat := in["incident_status"].(map[string]any)["category"].(string)
			if !slices.Contains(q["status_category[not_in]"], cat) {
				list = append(list, in)
			}
		}
		body = map[string]any{"incidents": list, "pagination_meta": map[string]any{}}
	case strings.HasPrefix(path, "/v2/incidents/"):
		body = map[string]any{"incident": f.incidents[strings.TrimPrefix(path, "/v2/incidents/")]}
	case path == "/v2/alerts":
		var list []map[string]any
		for _, a := range f.alerts {
			if slices.Contains(q["status[one_of]"], a["status"].(string)) {
				list = append(list, a)
			}
		}
		body = map[string]any{"alerts": list, "pagination_meta": map[string]any{}}
	case strings.HasPrefix(path, "/v2/alerts/"):
		body = map[string]any{"alert": f.alerts[strings.TrimPrefix(path, "/v2/alerts/")]}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeAPI) setIncident(id, status, category string, updated time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.incidents[id] = incidentJSON(id, status, category, updated)
}

func (f *fakeAPI) setAlert(status string, updated time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts["a1"] = alertJSON(status, updated)
}

func incidentJSON(id, status, category string, updated time.Time) map[string]any {
	return map[string]any{
		"id": id, "reference": "INC-1", "name": "Payments down", "summary": "Checkout fails",
		"permalink":       "https://app.incident.io/incidents/1",
		"severity":        map[string]any{"id": "sev-major", "name": "Major", "rank": 2},
		"incident_status": map[string]any{"id": "st-" + status, "name": status, "category": category},
		"team_ids":        []string{"team-1"},
		"custom_field_entries": []map[string]any{{"values": []map[string]any{
			{"value_catalog_entry": map[string]any{"id": "svc-api", "name": "payments-api"}},
		}}},
		"created_at": updated.Add(-time.Hour), "updated_at": updated,
	}
}

func alertJSON(status string, updated time.Time) map[string]any {
	return map[string]any{
		"id": "a1", "title": "High error rate", "status": status, "alert_source_id": "src-1",
		"attributes": []map[string]any{{"value": map[string]any{
			"catalog_entry": map[string]any{"id": "svc-api", "catalog_type_id": "type-svc", "name": "payments-api"},
		}}},
		"created_at": updated.Add(-time.Minute), "updated_at": updated,
	}
}

func newTestWatcher(t *testing.T, baseURL string, mode Mode) (*Watcher, <-chan Event) {
	t.Helper()
	w, err := New(t.Context(), Config{APIKey: "test-key", BaseURL: baseURL, Mode: mode, WebhookSecret: testSecret})
	require.NoError(t, err)
	events, _ := w.Subscribe(Filter{}, 100)
	return w, events
}

func drain(events <-chan Event) []string {
	var names []string
	for {
		select {
		case ev := <-events:
			names = append(names, ev.Name)
		default:
			return names
		}
	}
}

func TestPollDetectsAlertAndIncidentChanges(t *testing.T) {
	api, srv := newFakeAPI(t)
	w, events := newTestWatcher(t, srv.URL, ModePoll)
	ctx := t.Context()
	t0 := time.Now().UTC()

	api.setAlert("firing", t0)
	api.setIncident("i1", "Investigating", "live", t0)
	require.NoError(t, w.PollOnce(ctx))
	assert.ElementsMatch(t, []string{EventAlertFiring, EventIncidentCreated}, drain(events))

	require.NoError(t, w.PollOnce(ctx))
	assert.Empty(t, drain(events), "unchanged polls must not repeat events")

	api.setAlert("resolved", t0.Add(time.Minute))
	api.setIncident("i1", "Monitoring", "live", t0.Add(time.Minute))
	require.NoError(t, w.PollOnce(ctx))
	assert.ElementsMatch(t, []string{EventAlertResolved, EventIncidentStatusChanged}, drain(events))

	api.setIncident("i1", "Closed", "closed", t0.Add(2*time.Minute))
	require.NoError(t, w.PollOnce(ctx))
	assert.ElementsMatch(t, []string{EventIncidentStatusChanged, EventIncidentResolved}, drain(events))

	require.NoError(t, w.PollOnce(ctx))
	assert.Empty(t, drain(events))
}

func TestPollEventPayload(t *testing.T) {
	api, srv := newFakeAPI(t)
	w, events := newTestWatcher(t, srv.URL, ModePoll)
	api.setAlert("firing", time.Now().UTC())
	require.NoError(t, w.PollOnce(t.Context()))

	ev := <-events
	assert.Equal(t, EventAlertFiring, ev.Name)
	assert.Equal(t, "High error rate", ev.Title)
	assert.Equal(t, &Ref{ID: "src-1", Name: "Datadog"}, ev.AlertSource)
	assert.Equal(t, []Ref{{ID: "team-1", Name: "Payments"}}, ev.Teams)
	assert.Equal(t, []Ref{{ID: "svc-api", Name: "payments-api"}}, ev.Services)
	assert.Equal(t, "poll", ev.Origin)
}

func signedRequest(t *testing.T, body string, ts time.Time) *http.Request {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(testSecret, "whsec_"))
	require.NoError(t, err)
	stamp := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("msg_1." + stamp + "." + body))
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
	req.Header.Set("webhook-id", "msg_1")
	req.Header.Set("webhook-timestamp", stamp)
	req.Header.Set("webhook-signature", "v1,bm90LXRoaXMtb25l v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return req
}

func webhookBody(t *testing.T, eventType string, payload any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"event_type": eventType, eventType: payload})
	require.NoError(t, err)
	return string(raw)
}

func TestWebhookVerifiesSignatureAndMapsEvents(t *testing.T) {
	_, srv := newFakeAPI(t)
	w, events := newTestWatcher(t, srv.URL, ModeWebhook)
	h := w.WebhookHandler()
	t0 := time.Now().UTC()

	created := webhookBody(t, "public_incident.incident_created_v2", incidentJSON("i1", "Investigating", "live", t0))
	tampered := signedRequest(t, created, t0)
	tampered.Body = http.NoBody
	for name, req := range map[string]*http.Request{
		"tampered": tampered,
		"stale":    signedRequest(t, created, t0.Add(-time.Hour)),
		"unsigned": httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(created)),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, name)
	}
	assert.Empty(t, drain(events))

	statusUpdated := webhookBody(t, "public_incident.incident_status_updated_v2", map[string]any{
		"incident": incidentJSON("i1", "Closed", "closed", t0.Add(time.Minute)),
	})
	for _, body := range []string{created, statusUpdated} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, body, t0))
		require.Equal(t, http.StatusNoContent, rec.Code)
	}
	ev := <-events
	assert.Equal(t, EventIncidentCreated, ev.Name)
	assert.Equal(t, "webhook", ev.Origin)
	assert.Equal(t, "Major", ev.Severity.Name)
	assert.Equal(t, []Ref{{ID: "svc-api", Name: "payments-api"}}, ev.Services)
	ev = <-events
	assert.Equal(t, EventIncidentStatusChanged, ev.Name)
	assert.Equal(t, "Investigating", ev.PreviousStatus)
	assert.Equal(t, []string{EventIncidentResolved}, drain(events))
}

func TestWebhookAndPollDoNotDuplicate(t *testing.T) {
	api, srv := newFakeAPI(t)
	w, events := newTestWatcher(t, srv.URL, ModeBoth)
	h := w.WebhookHandler()
	ctx := t.Context()
	t0 := time.Now().UTC()
	send := func(eventType string, payload any) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, webhookBody(t, eventType, payload), time.Now()))
		require.Equal(t, http.StatusNoContent, rec.Code)
	}

	api.setAlert("firing", t0)
	send("public_alert.alert_created_v1", alertJSON("firing", t0))
	require.NoError(t, w.PollOnce(ctx))
	assert.Equal(t, []string{EventAlertFiring}, drain(events))

	api.setAlert("resolved", t0.Add(time.Minute))
	require.NoError(t, w.PollOnce(ctx))
	send("public_alert.alert_resolved_v1", alertJSON("resolved", t0.Add(time.Minute)))
	send("public_alert.alert_created_v1", alertJSON("firing", t0)) // late delivery
	assert.Equal(t, []string{EventAlertResolved}, drain(events))
}

func TestFilterMatch(t *testing.T) {
	severities := []Severity{{ID: "s1", Name: "Minor", Rank: 1}, {ID: "s2", Name: "Major", Rank: 2}}
	incident := Event{Item: Item{
		Kind:     KindIncident,
		Severity: &severities[1],
		Services: []Ref{{ID: "svc-api", Name: "payments-api"}},
		Teams:    []Ref{{ID: "team-1", Name: "Payments"}},
	}}
	alert := Event{Item: Item{Kind: KindAlert, AlertSource: &Ref{ID: "src-1", Name: "Datadog"}}}

	for _, tc := range []struct {
		name   string
		filter Filter
		ev     Event
		want   bool
	}{
		{"empty matches", Filter{}, incident, true},
		{"service by name", Filter{Services: []string{"PAYMENTS-API"}}, incident, true},
		{"team by id", Filter{Teams: []string{"other", "team-1"}}, incident, true},
		{"wrong team", Filter{Teams: []string{"Search"}}, incident, false},
		{"service and team must both match", Filter{Services: []string{"payments-api"}, Teams: []string{"Search"}}, incident, false},
		{"alert source", Filter{AlertSources: []string{"datadog"}}, alert, true},
		{"incident has no alert source", Filter{AlertSources: []string{"datadog"}}, incident, false},
		{"severity at minimum", Filter{MinSeverity: "Major"}, incident, true},
		{"severity below minimum", Filter{MinSeverity: "3"}, incident, false},
		{"unknown severity", Filter{MinSeverity: "SEV0"}, incident, false},
		{"alerts ignore severity", Filter{MinSeverity: "Major"}, alert, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.filter.Match(tc.ev, severities))
		})
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	api, srv := newFakeAPI(t)
	state := FileState{Path: t.TempDir() + "/state.json"}
	api.setAlert("firing", time.Now().UTC())
	for i, want := range [][]string{{EventAlertFiring}, nil} {
		w, err := New(context.Background(), Config{APIKey: "test-key", BaseURL: srv.URL, State: state})
		require.NoError(t, err)
		events, _ := w.Subscribe(Filter{}, 10)
		require.NoError(t, w.PollOnce(t.Context()))
		assert.Equal(t, want, drain(events), "run %d", i)
	}
}
