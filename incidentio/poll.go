package incidentio

import (
	"context"
	"errors"
	"net/url"
	"slices"
)

// PollOnce fetches open incidents and firing alerts, re-checks items that
// left those sets, and feeds everything to the detector. Incidents are only
// polled with an API key.
func (w *Watcher) PollOnce(ctx context.Context) error {
	var errs []error
	if err := w.refreshDirectory(ctx); err != nil {
		errs = append(errs, err) // names are best effort; keep polling
	}
	if w.cfg.APIKey != "" {
		errs = append(errs, w.pollIncidents(ctx))
	}
	errs = append(errs, w.pollAlerts(ctx))
	return errors.Join(errs...)
}

func (w *Watcher) pollIncidents(ctx context.Context) error {
	incidents, err := w.client.ListIncidents(ctx, url.Values{"status_category[not_in]": inactiveCategories})
	if err != nil {
		return err
	}
	var seen []string
	var errs []error
	for _, in := range incidents {
		seen = append(seen, in.ID)
		errs = append(errs, w.observe(ctx, w.dir.incident(in), "poll"))
	}
	for _, id := range w.det.Open(KindIncident) {
		if slices.Contains(seen, id) {
			continue
		}
		in, err := w.client.GetIncident(ctx, id)
		if err != nil {
			errs = append(errs, ignoreNotFound(err))
			continue
		}
		errs = append(errs, w.observe(ctx, w.dir.incident(in), "poll"))
	}
	return errors.Join(errs...)
}

func (w *Watcher) pollAlerts(ctx context.Context) error {
	alerts, err := w.alerts.FiringAlerts(ctx)
	if err != nil {
		return err
	}
	var seen []string
	var errs []error
	for _, a := range alerts {
		seen = append(seen, a.ID)
		errs = append(errs, w.observe(ctx, a, "poll"))
	}
	for _, id := range w.det.Open(KindAlert) {
		if slices.Contains(seen, id) {
			continue
		}
		a, err := w.alerts.Alert(ctx, id)
		if err != nil {
			errs = append(errs, ignoreNotFound(err))
			continue
		}
		errs = append(errs, w.observe(ctx, a, "poll"))
	}
	return errors.Join(errs...)
}

func ignoreNotFound(err error) error {
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
