package incidentio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// recordRetention is how long records of finished alerts and incidents are kept.
const recordRetention = 7 * 24 * time.Hour

// Detector turns observed alerts and incidents into change events. Polling
// and webhooks both feed it, so a change is reported once whichever mode sees
// it first.
type Detector struct {
	mu      sync.Mutex
	state   State
	records map[string]Record
	now     func() time.Time
}

// NewDetector loads previously reported records from state.
func NewDetector(ctx context.Context, state State) (*Detector, error) {
	records, err := state.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading state: %w", err)
	}
	if records == nil {
		records = map[string]Record{}
	}
	return &Detector{state: state, records: records, now: time.Now}, nil
}

// Known reports whether an item has been seen and whether it is still open.
func (d *Detector) Known(kind, id string) (seen, open bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec, ok := d.records[kind+":"+id]
	return ok, ok && isOpen(kind, rec)
}

// Open returns the IDs of items of kind last seen open.
func (d *Detector) Open(kind string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var ids []string
	for key, rec := range d.records {
		if id, ok := cutKind(key, kind); ok && isOpen(kind, rec) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// Observe records item and returns the events its change produces. Items
// older than the last observation are ignored, so late webhooks cannot undo
// newer state.
func (d *Detector) Observe(ctx context.Context, item Item, origin string) ([]Event, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := item.Kind + ":" + item.ID
	prev, seen := d.records[key]
	if seen && item.UpdatedAt.Before(prev.UpdatedAt) {
		return nil, nil
	}
	next := recordOf(item)
	if seen && next == prev {
		return nil, nil
	}

	var events []Event
	emit := func(name string, mutate func(*Event)) {
		ev := Event{Name: name, Item: item, Origin: origin, DetectedAt: d.now().UTC()}
		if mutate != nil {
			mutate(&ev)
		}
		ev.ID = eventID(name, item)
		events = append(events, ev)
	}
	if item.Kind == KindAlert {
		alertEvents(seen, prev, item, emit)
	} else {
		incidentEvents(seen, prev, item, emit)
	}

	d.records[key] = next
	d.prune()
	if err := d.state.Save(ctx, maps.Clone(d.records)); err != nil {
		return events, fmt.Errorf("saving state: %w", err)
	}
	return events, nil
}

func alertEvents(seen bool, prev Record, item Item, emit func(string, func(*Event))) {
	firing := item.Status == "firing"
	wasFiring := seen && prev.Status == "firing"
	switch {
	case firing && !wasFiring:
		emit(EventAlertFiring, nil)
	case !firing && wasFiring:
		emit(EventAlertResolved, func(ev *Event) { ev.PreviousStatus = prev.Status })
	}
}

func incidentEvents(seen bool, prev Record, item Item, emit func(string, func(*Event))) {
	if !seen {
		if isActiveIncident(item.StatusCategory) {
			emit(EventIncidentCreated, nil)
		}
		return
	}
	changes := map[string]Change{}
	addChange := func(field, from, to string) {
		if from != to {
			changes[field] = Change{From: from, To: to}
		}
	}
	addChange("title", prev.Title, item.Title)
	addChange("summary", prev.Summary, item.Summary)
	addChange("severity", prev.Severity, severityName(item.Severity))
	if len(changes) > 0 {
		emit(EventIncidentUpdated, func(ev *Event) { ev.Changes = changes })
	}
	if prev.Status != item.Status {
		emit(EventIncidentStatusChanged, func(ev *Event) { ev.PreviousStatus = prev.Status })
	}
	if slices.Contains(resolvedCategories, item.StatusCategory) && !slices.Contains(resolvedCategories, prev.StatusCategory) {
		emit(EventIncidentResolved, func(ev *Event) { ev.PreviousStatus = prev.Status })
	}
}

func (d *Detector) prune() {
	cutoff := d.now().Add(-recordRetention)
	maps.DeleteFunc(d.records, func(key string, rec Record) bool {
		kind := KindIncident
		if _, ok := cutKind(key, KindAlert); ok {
			kind = KindAlert
		}
		return !isOpen(kind, rec) && rec.UpdatedAt.Before(cutoff)
	})
}

func recordOf(item Item) Record {
	return Record{
		Status:         item.Status,
		StatusCategory: item.StatusCategory,
		Title:          item.Title,
		Summary:        item.Summary,
		Severity:       severityName(item.Severity),
		UpdatedAt:      item.UpdatedAt,
	}
}

func isOpen(kind string, rec Record) bool {
	if kind == KindAlert {
		return rec.Status == "firing"
	}
	return isActiveIncident(rec.StatusCategory)
}

func cutKind(key, kind string) (string, bool) {
	prefix := kind + ":"
	if len(key) > len(prefix) && key[:len(prefix)] == prefix {
		return key[len(prefix):], true
	}
	return "", false
}

func severityName(s *Severity) string {
	if s == nil {
		return ""
	}
	return s.Name
}

func eventID(name string, item Item) string {
	sum := sha256.Sum256([]byte(name + "|" + item.ID + "|" + item.Status + "|" + item.UpdatedAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:12])
}
