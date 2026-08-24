// Package store loads seed data and the runtime scan journal. Seeds are read
// at startup and can be reloaded via POST /api/admin/reload; runtime scans are
// always read fresh from disk so the Node flows worker can append to them.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"secops/core-api/internal/model"
)

type Store struct {
	mu         sync.Mutex
	SeedDir    string
	RuntimeDir string

	Services   []model.Service
	Vulns      []model.Vulnerability
	Findings   []model.Finding
	Controls   []model.Control
	Images     []model.Image
	MCPServers []model.MCPServer
	Websites   []model.Website
	Endpoints  []model.Endpoint
	IPs        []model.IPAsset
	Events     []model.AttackEvent
	ScansSeed  []model.ScanRecord
	SaasApps   []model.SaasApp
	Cloud      []model.CloudAccount
}

func New(seedDir, runtimeDir string) *Store {
	return &Store{SeedDir: seedDir, RuntimeDir: runtimeDir}
}

func readJSON[T any](path string, dest *[]T) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	var out []T
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	if out == nil {
		out = make([]T, 0)
	}
	*dest = out
	return nil
}

// Load (re)reads every seed file.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	steps := []struct {
		name string
		fn   func() error
	}{
		{"services.json", func() error { return readJSON(filepath.Join(s.SeedDir, "services.json"), &s.Services) }},
		{"vulnerabilities.json", func() error { return readJSON(filepath.Join(s.SeedDir, "vulnerabilities.json"), &s.Vulns) }},
		{"findings.json", func() error { return readJSON(filepath.Join(s.SeedDir, "findings.json"), &s.Findings) }},
		{"controls.json", func() error { return readJSON(filepath.Join(s.SeedDir, "controls.json"), &s.Controls) }},
		{"images.json", func() error { return readJSON(filepath.Join(s.SeedDir, "images.json"), &s.Images) }},
		{"mcp-servers.json", func() error { return readJSON(filepath.Join(s.SeedDir, "mcp-servers.json"), &s.MCPServers) }},
		{"websites.json", func() error { return readJSON(filepath.Join(s.SeedDir, "websites.json"), &s.Websites) }},
		{"endpoints.json", func() error { return readJSON(filepath.Join(s.SeedDir, "endpoints.json"), &s.Endpoints) }},
		{"ips.json", func() error { return readJSON(filepath.Join(s.SeedDir, "ips.json"), &s.IPs) }},
		{"events.json", func() error { return readJSON(filepath.Join(s.SeedDir, "events.json"), &s.Events) }},
		{"scans.json", func() error { return readJSON(filepath.Join(s.SeedDir, "scans.json"), &s.ScansSeed) }},
		{"saas-apps.json", func() error { return readJSON(filepath.Join(s.SeedDir, "saas-apps.json"), &s.SaasApps) }},
		{"cloud-inventory.json", func() error { return readJSON(filepath.Join(s.SeedDir, "cloud-inventory.json"), &s.Cloud) }},
	}
	for _, st := range steps {
		if err := st.fn(); err != nil {
			return err
		}
	}
	return nil
}

func readJSONL[T any](path string) ([]T, error) {
	out := make([]T, 0)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err == nil {
			out = append(out, v)
		}
	}
	return out, nil
}

// RuntimeScans reads scans appended by scheduled/manual runs.
func (s *Store) RuntimeScans() ([]model.ScanRecord, error) {
	return readJSONL[model.ScanRecord](filepath.Join(s.RuntimeDir, "scans.jsonl"))
}

// AllScans merges seed + runtime scans chronologically (oldest first).
func (s *Store) AllScans() ([]model.ScanRecord, error) {
	rt, err := s.RuntimeScans()
	if err != nil {
		return nil, err
	}
	all := make([]model.ScanRecord, 0, len(s.ScansSeed)+len(rt))
	all = append(all, s.ScansSeed...)
	all = append(all, rt...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Timestamp < all[j].Timestamp })
	return all, nil
}

// AppendScan persists one scan record to the runtime journal (JSONL).
func (s *Store) AppendScan(rec model.ScanRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.RuntimeDir, 0o755); err != nil {
		return err
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	path := filepath.Join(s.RuntimeDir, "scans.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// ---------- generic runtime JSON helpers (CTI snapshot etc.) ----------

// WriteRuntimeJSON atomically persists any value under the runtime dir.
func (s *Store) WriteRuntimeJSON(name string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.RuntimeDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.RuntimeDir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.RuntimeDir, name))
}

// ReadRuntimeJSON loads a runtime JSON file into dest. Returns false when absent.
func (s *Store) ReadRuntimeJSON(name string, dest any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(filepath.Join(s.RuntimeDir, name))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, json.Unmarshal(data, dest)
}
