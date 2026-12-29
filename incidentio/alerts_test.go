package incidentio

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staticAlerts is an AlertSource holding one alert the test changes.
type staticAlerts struct {
	mu    sync.Mutex
	alert Item
}

func (s *staticAlerts) set(status string, updated time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alert = Item{Kind: KindAlert, ID: "a1", Title: "High error rate", Status: status, UpdatedAt: updated}
}

func (s *staticAlerts) FiringAlerts(context.Context) ([]Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.alert.Status != "firing" {
		return nil, nil
	}
	return []Item{s.alert}, nil
}

func (s *staticAlerts) Alert(context.Context, string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alert, nil
}

func TestCustomAlertSourceDrivesPolling(t *testing.T) {
	source := &staticAlerts{}
	w, err := New(t.Context(), Config{Alerts: source})
	require.NoError(t, err)
	events, _ := w.Subscribe(Filter{}, 10)
	t0 := time.Now().UTC()

	source.set("firing", t0)
	require.NoError(t, w.PollOnce(t.Context()))
	require.NoError(t, w.PollOnce(t.Context()))
	assert.Equal(t, []string{EventAlertFiring}, drain(events))

	source.set("resolved", t0.Add(time.Minute))
	require.NoError(t, w.PollOnce(t.Context()))
	assert.Equal(t, []string{EventAlertResolved}, drain(events))
}
