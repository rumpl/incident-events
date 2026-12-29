package incidentio

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// webhookTolerance bounds the age of a signed webhook timestamp.
const webhookTolerance = 5 * time.Minute

// ErrInvalidSignature is returned for webhooks that fail verification.
var ErrInvalidSignature = errors.New("invalid webhook signature")

// VerifyWebhook checks a Svix-style signature: base64 HMAC-SHA256 of
// "id.timestamp.body" keyed with the base64 part of a "whsec_" secret.
func VerifyWebhook(secret string, header http.Header, body []byte, now time.Time) error {
	get := func(name string) string {
		return strings.TrimSpace(cmp.Or(header.Get("webhook-"+name), header.Get("svix-"+name)))
	}
	id, ts, sigs := get("id"), get("timestamp"), get("signature")
	if id == "" || ts == "" || sigs == "" {
		return fmt.Errorf("%w: missing headers", ErrInvalidSignature)
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: bad timestamp", ErrInvalidSignature)
	}
	if d := now.Sub(time.Unix(sec, 0)); d > webhookTolerance || d < -webhookTolerance {
		return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalidSignature)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return fmt.Errorf("decoding webhook secret: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	for sig := range strings.FieldsSeq(sigs) {
		version, value, ok := strings.Cut(sig, ",")
		if !ok || version != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(value)
		if err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return ErrInvalidSignature
}

// WebhookHandler verifies incident.io webhooks and feeds them to the detector.
func (w *Watcher) WebhookHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := VerifyWebhook(w.cfg.WebhookSecret, r.Header, body, time.Now()); err != nil {
			w.cfg.Logger.Warn("rejected incident.io webhook", "error", err)
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := w.handleWebhook(r.Context(), body); err != nil {
			w.cfg.Logger.Error("processing incident.io webhook", "error", err)
			rw.WriteHeader(http.StatusInternalServerError) // Svix retries
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	})
}

func (w *Watcher) handleWebhook(ctx context.Context, body []byte) error {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return err
	}
	var eventType string
	if err := json.Unmarshal(envelope["event_type"], &eventType); err != nil {
		return fmt.Errorf("reading event_type: %w", err)
	}
	payload := envelope[eventType]
	if err := w.refreshDirectory(ctx); err != nil {
		w.cfg.Logger.Warn("incident.io directory refresh failed", "error", err)
	}

	switch eventType {
	case "public_alert.alert_created_v1", "public_alert.alert_resolved_v1",
		"private_alert.alert_created_v1", "private_alert.alert_resolved_v1":
		var a APIAlert
		if err := json.Unmarshal(payload, &a); err != nil {
			return err
		}
		if strings.HasPrefix(eventType, "private_") {
			var err error
			if a, err = w.client.GetAlert(ctx, a.ID); err != nil {
				return err
			}
		}
		return w.observe(ctx, w.dir.alert(a), "webhook")
	case "public_incident.incident_created_v2", "public_incident.incident_updated_v2":
		var in APIIncident
		if err := json.Unmarshal(payload, &in); err != nil {
			return err
		}
		return w.observe(ctx, w.dir.incident(in), "webhook")
	case "public_incident.incident_status_updated_v2":
		var change struct {
			Incident APIIncident `json:"incident"`
		}
		if err := json.Unmarshal(payload, &change); err != nil {
			return err
		}
		return w.observe(ctx, w.dir.incident(change.Incident), "webhook")
	case "private_incident.incident_created_v2", "private_incident.incident_updated_v2":
		var ref struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(payload, &ref); err != nil {
			return err
		}
		in, err := w.client.GetIncident(ctx, ref.ID)
		if err != nil {
			return err
		}
		return w.observe(ctx, w.dir.incident(in), "webhook")
	default:
		return nil // not an event this server reports
	}
}
