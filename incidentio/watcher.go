package incidentio

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// directoryRefresh is how often team, service and severity names are reloaded.
const directoryRefresh = 10 * time.Minute

// Watcher observes incident.io and delivers filtered events to subscribers.
type Watcher struct {
	cfg    Config
	client *Client
	dir    directory
	det    *Detector
	alerts AlertSource

	mu      sync.Mutex
	subs    map[int]*subscriber
	nextSub int
	dirAt   time.Time
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	// shutdownErr is written before wg is done, so Close reads it after wg.Wait.
	shutdownErr error
}

type subscriber struct {
	filter Filter
	ch     chan Event
}

// New validates cfg and loads the detector state. Nothing runs until Start.
func New(ctx context.Context, cfg Config) (*Watcher, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	det, err := NewDetector(ctx, cfg.State)
	if err != nil {
		return nil, err
	}
	w := &Watcher{
		cfg:    cfg,
		client: NewClient(cfg.BaseURL, cfg.APIKey, cfg.HTTPClient, cfg.Logger),
		det:    det,
		alerts: cfg.Alerts,
		subs:   map[int]*subscriber{},
	}
	if w.alerts == nil {
		w.alerts = restAlerts{client: w.client, dir: &w.dir}
	}
	return w, nil
}

// Client returns the API client used by the watcher.
func (w *Watcher) Client() *Client { return w.client }

// Config returns the effective configuration.
func (w *Watcher) Config() Config { return w.cfg }

// Severities returns the cached severity list, used to resolve MinSeverity.
func (w *Watcher) Severities() []Severity { return w.dir.severityList() }

// Statuses returns the cached incident status list.
func (w *Watcher) Statuses() []IncidentStatus {
	w.dir.mu.RLock()
	defer w.dir.mu.RUnlock()
	return w.dir.statuses
}

// Start begins polling and, if WebhookAddr is set, serves webhooks.
func (w *Watcher) Start(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return errors.New("watcher already started")
	}
	w.started = true
	ctx, w.cancel = context.WithCancel(ctx)

	if w.cfg.Mode != ModePoll && w.cfg.WebhookAddr != "" {
		ln, err := net.Listen("tcp", w.cfg.WebhookAddr)
		if err != nil {
			return fmt.Errorf("listening for webhooks on %s: %w", w.cfg.WebhookAddr, err)
		}
		mux := http.NewServeMux()
		mux.Handle("/webhook", w.WebhookHandler())
		server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		w.wg.Go(func() {
			if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				w.cfg.Logger.Error("webhook server stopped", "error", err)
			}
		})
		w.wg.Go(func() {
			<-ctx.Done()
			shutdownCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer done()
			w.shutdownErr = server.Shutdown(shutdownCtx)
		})
		w.cfg.Logger.Info("incident.io webhook endpoint listening", "url", "http://"+ln.Addr().String()+"/webhook")
	}

	w.wg.Go(func() { w.loop(ctx) })
	return nil
}

// Close stops polling and the webhook server. Subscriber channels are closed.
func (w *Watcher) Close() error {
	w.mu.Lock()
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, s := range w.subs {
		close(s.ch)
		delete(w.subs, id)
	}
	return w.shutdownErr
}

// Subscribe returns a channel of events passing both the configured filter
// and f. Events are dropped, with a warning, if the buffer is full.
func (w *Watcher) Subscribe(f Filter, buffer int) (<-chan Event, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	id := w.nextSub
	w.nextSub++
	s := &subscriber{filter: f, ch: make(chan Event, max(buffer, 1))}
	w.subs[id] = s
	return s.ch, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if _, ok := w.subs[id]; ok {
			close(s.ch)
			delete(w.subs, id)
		}
	}
}

func (w *Watcher) loop(ctx context.Context) {
	interval := w.cfg.PollInterval
	if w.cfg.Mode == ModeWebhook {
		interval = directoryRefresh
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		var err error
		if w.cfg.Mode == ModeWebhook {
			err = w.refreshDirectory(ctx)
		} else {
			err = w.PollOnce(ctx)
		}
		if err != nil && ctx.Err() == nil {
			w.cfg.Logger.Warn("incident.io poll failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Watcher) refreshDirectory(ctx context.Context) error {
	if w.cfg.APIKey == "" {
		return nil
	}
	w.mu.Lock()
	due := time.Since(w.dirAt) >= directoryRefresh
	if due {
		w.dirAt = time.Now()
	}
	w.mu.Unlock()
	if !due {
		return nil
	}
	if err := w.dir.refresh(ctx, w.client, w.cfg.ServiceCatalogType); err != nil {
		return fmt.Errorf("refreshing teams, services and severities: %w", err)
	}
	return nil
}

func (w *Watcher) observe(ctx context.Context, item Item, origin string) error {
	events, err := w.det.Observe(ctx, item, origin)
	w.publish(events)
	return err
}

func (w *Watcher) publish(events []Event) {
	if len(events) == 0 {
		return
	}
	severities := w.Severities()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ev := range events {
		if !w.cfg.Filter.Match(ev, severities) {
			continue
		}
		for _, s := range w.subs {
			if !s.filter.Match(ev, severities) {
				continue
			}
			select {
			case s.ch <- ev:
			default:
				w.cfg.Logger.Warn("dropping incident.io event for slow subscriber", "event", ev.Name, "id", ev.ID)
			}
		}
	}
}

// IncidentItem normalizes an API incident with team and service names.
func (w *Watcher) IncidentItem(in APIIncident) Item { return w.dir.incident(in) }

// AlertItem normalizes an API alert with source, team and service names.
func (w *Watcher) AlertItem(in APIAlert) Item { return w.dir.alert(in) }

// ResolveStatus returns the ID of the incident status named or identified by s.
func (w *Watcher) ResolveStatus(ctx context.Context, s string) (string, error) {
	if err := w.refreshDirectory(ctx); err != nil {
		w.cfg.Logger.Warn("incident.io directory refresh failed", "error", err)
	}
	for _, st := range w.Statuses() {
		if st.ID == s || strings.EqualFold(st.Name, s) {
			return st.ID, nil
		}
	}
	return "", fmt.Errorf("unknown incident status %q", s)
}

// ResolveSeverity returns the ID of the severity named or identified by s.
func (w *Watcher) ResolveSeverity(ctx context.Context, s string) (string, error) {
	if err := w.refreshDirectory(ctx); err != nil {
		w.cfg.Logger.Warn("incident.io directory refresh failed", "error", err)
	}
	for _, sev := range w.Severities() {
		if sev.ID == s || strings.EqualFold(sev.Name, s) {
			return sev.ID, nil
		}
	}
	return "", fmt.Errorf("unknown severity %q", s)
}
