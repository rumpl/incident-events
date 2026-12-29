package incidentio

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is what the detector remembers about one alert or incident.
type Record struct {
	Status         string    `json:"status"`
	StatusCategory string    `json:"status_category,omitempty"`
	Title          string    `json:"title,omitempty"`
	Summary        string    `json:"summary,omitempty"`
	Severity       string    `json:"severity,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// State persists detector records across restarts, keyed by "kind:id".
// Save receives the full set after every change.
type State interface {
	Load(ctx context.Context) (map[string]Record, error)
	Save(ctx context.Context, records map[string]Record) error
}

// MemoryState keeps records in memory only.
type MemoryState struct {
	mu      sync.Mutex
	records map[string]Record
}

func (s *MemoryState) Load(context.Context) (map[string]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.records), nil
}

func (s *MemoryState) Save(_ context.Context, records map[string]Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = maps.Clone(records)
	return nil
}

// FileState stores records as JSON in a file.
type FileState struct {
	Path string
}

func (s FileState) Load(context.Context) (map[string]Record, error) {
	raw, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records map[string]Record
	return records, json.Unmarshal(raw, &records)
}

func (s FileState) Save(_ context.Context, records map[string]Record) error {
	raw, err := json.Marshal(records)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
