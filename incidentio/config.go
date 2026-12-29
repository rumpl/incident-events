package incidentio

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Mode selects how changes are observed.
type Mode string

const (
	ModePoll    Mode = "poll"
	ModeWebhook Mode = "webhook"
	// ModeBoth polls and accepts webhooks; duplicates are suppressed.
	ModeBoth Mode = "both"
)

// DefaultBaseURL is the incident.io public API.
const DefaultBaseURL = "https://api.incident.io"

// Config configures a Watcher.
type Config struct {
	// APIKey is an incident.io API key. Required for polling and tools unless
	// Alerts is set; in webhook mode it is used to resolve names and private
	// incidents.
	APIKey string
	// Alerts replaces the REST API as the source of polled alerts. Without
	// an API key, polling then watches alerts only.
	Alerts  AlertSource
	BaseURL string
	Mode    Mode
	// PollInterval defaults to 30s.
	PollInterval time.Duration
	// WebhookAddr, if set, makes Start serve the webhook handler on this
	// address at /webhook. Embedders can mount WebhookHandler instead.
	WebhookAddr string
	// WebhookSecret is the endpoint's Svix signing secret ("whsec_...").
	WebhookSecret string
	// Filter applies to every subscriber, before per-subscription filters.
	Filter Filter
	// ServiceCatalogType is the name of the catalog type holding services.
	// Defaults to "Service".
	ServiceCatalogType string
	HTTPClient         *http.Client
	Logger             *slog.Logger
	// State persists what was already reported. Defaults to memory only.
	State State
}

func (c Config) withDefaults() (Config, error) {
	c.Mode = cmp.Or(c.Mode, ModePoll)
	c.BaseURL = cmp.Or(c.BaseURL, DefaultBaseURL)
	c.PollInterval = cmp.Or(c.PollInterval, 30*time.Second)
	c.ServiceCatalogType = cmp.Or(c.ServiceCatalogType, "Service")
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.State == nil {
		c.State = &MemoryState{}
	}
	switch c.Mode {
	case ModePoll, ModeWebhook, ModeBoth:
	default:
		return c, fmt.Errorf("unknown mode %q (expected poll, webhook or both)", c.Mode)
	}
	if c.Mode != ModeWebhook && c.APIKey == "" && c.Alerts == nil {
		return c, fmt.Errorf("an API key or an alert source is required in %s mode", c.Mode)
	}
	if c.Mode != ModePoll && c.WebhookSecret == "" {
		return c, fmt.Errorf("a webhook signing secret is required in %s mode", c.Mode)
	}
	return c, nil
}
