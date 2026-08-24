// Threat-intelligence and multi-cloud landscape handlers.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"secops/core-api/internal/cloud"
	"secops/core-api/internal/cti"
	"secops/core-api/internal/model"
)

const ctiSnapshotFile = "cti-latest.json"

func (s *Server) ctiSamplePath() string {
	return filepath.Join(s.cfg.SeedDir, "cti-bulletin-sample.json")
}

// ---------- SaaS inventory ----------

func (s *Server) handleSaasApps(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.SaasApps)
}

// ---------- CTI ----------

func (s *Server) loadCtiSnapshot() (cti.Snapshot, bool, error) {
	var snap cti.Snapshot
	found, err := s.store.ReadRuntimeJSON(ctiSnapshotFile, &snap)
	return snap, found, err
}

func (s *Server) handleCTIStatus(w http.ResponseWriter, _ *http.Request) {
	snap, found, err := s.loadCtiSnapshot()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if !found {
		writeJSON(w, 200, map[string]any{
			"checked_ever":       false,
			"schedule_hint":      "weekly via flows worker (job: cti) or POST /api/cti/check",
			"sources_configured": []string{"cisa_kev", "nvd"},
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"checked_ever":  true,
		"generated_at":  snap.Bulletin.GeneratedAt,
		"trigger":       snap.Bulletin.Trigger,
		"window_days":   snap.Bulletin.WindowDays,
		"sources":       snap.Bulletin.Sources,
		"stats":         snap.Stats,
		"fallback_used": snap.FallbackUsed,
	})
}

func (s *Server) handleCTIMatches(w http.ResponseWriter, r *http.Request) {
	snap, found, err := s.loadCtiSnapshot()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if !found {
		writeJSON(w, 200, map[string]any{
			"matches": []any{},
			"note":    "no check has been run yet; POST /api/cti/check",
		})
		return
	}
	q := r.URL.Query()
	status := q.Get("status") // confirmed | possible | all
	minScore, _ := strconv.Atoi(q.Get("min_score"))
	source := strings.ToLower(q.Get("source"))

	out := make([]cti.Match, 0, len(snap.Matches))
	for _, m := range snap.Matches {
		if status != "" && status != "all" && m.Status != status {
			continue
		}
		if m.Score < minScore {
			continue
		}
		if source != "" && m.Entry.Source != source {
			continue
		}
		out = append(out, m)
	}
	writeJSON(w, 200, map[string]any{
		"generated_at": snap.Bulletin.GeneratedAt,
		"window_days":  snap.Bulletin.WindowDays,
		"stats":        snap.Stats,
		"matches":      out,
	})
}

// handleCTICheck runs the weekly intelligence cycle.
//
//	{"source":"auto"}  live CISA KEV + NVD fetch; falls back to the bundled
//	                   sample snapshot when both live fetches fail (air-gapped envs)
//	{"source":"demo"}  bundled sample snapshot only (offline demos/tests)
func (s *Server) handleCTICheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Source  string `json:"source"`
		Trigger string `json:"trigger"`
	}
	body2, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if len(body2) > 0 {
		_ = json.Unmarshal(body2, &body)
	}
	mode := body.Source
	if mode == "" {
		mode = "auto"
	}
	trigger := body.Trigger
	if trigger == "" {
		trigger = "manual"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()

	window := 7
	var entries []cti.Entry
	sources := make([]cti.SourceStatus, 0, 2)
	fallback := false

	switch mode {
	case "demo":
		b, err := cti.LoadSample(s.ctiSamplePath())
		if err != nil {
			fail(w, 500, "sample bulletin unavailable: "+err.Error())
			return
		}
		entries = b.Entries
		sources = b.Sources
	default:
		liveOK := false
		if kevEntries, st := cti.FetchCISA(ctx, window); st.OK {
			entries = append(entries, kevEntries...)
			sources = append(sources, st)
			liveOK = true
		} else {
			sources = append(sources, st)
		}
		if nvdEntries, st := cti.FetchNVD(ctx, os.Getenv("SECOPS_NVD_API_KEY"), window); st.OK {
			entries = append(entries, nvdEntries...)
			sources = append(sources, st)
			liveOK = true
		} else {
			sources = append(sources, st)
		}
		if !liveOK {
			fallback = true
			if b, err := cti.LoadSample(s.ctiSamplePath()); err == nil {
				entries = b.Entries
				for i := range sources {
					sources[i].Note += " | live fetch failed; used bundled sample"
				}
			}
		}
	}

	auditOK := !fallback
	_ = s.auditor.WriteAudit(&model.AuditRecord{
		Server: "core-api", Tool: "fetch_cti_bulletins", OperationType: "read", Success: auditOK,
		RequestSummary: "cti check mode=" + mode + " advisories=" + itoa(len(entries)),
	})

	snap := cti.BuildSnapshot(cti.Bulletin{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Trigger:     trigger,
		WindowDays:  window,
		Sources:     sources,
	}, entries, s.store.SaasApps, fallback)

	if err := s.store.WriteRuntimeJSON(ctiSnapshotFile, snap); err != nil {
		fail(w, 500, "cannot persist CTI snapshot: "+err.Error())
		return
	}
	writeJSON(w, 200, snap)
}

// ---------- multi-cloud landscape ----------

func (s *Server) handleCloudAccounts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Cloud)
}

func (s *Server) handleCloudGaps(w http.ResponseWriter, _ *http.Request) {
	res := cloud.Analyze(s.store.Cloud)
	writeJSON(w, 200, res)
}
