// Package api wires the HTTP surface of the SecOps AI platform:
// the JSON API (backward compatible with the PowerShell server), the new
// attack-surface endpoints, the guarded MCP invocation endpoint and the
// static dashboard hosting.
package api

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"secops/core-api/internal/asm"
	"secops/core-api/internal/catalog"
	"secops/core-api/internal/guard"
	"secops/core-api/internal/model"
	"secops/core-api/internal/risk"
	"secops/core-api/internal/store"
)

const Version = "2.0.0"

type Config struct {
	Bind                string
	Port                int
	SeedDir             string
	RuntimeDir          string
	AuditDir            string
	AppsDir             string
	AllowPrivateTargets bool
}

type Server struct {
	cfg     Config
	store   *store.Store
	auditor *guard.Auditor
	guard   *guard.Guard
	engine  *asm.Engine
	started time.Time
	mux     *http.ServeMux
}

func New(cfg Config) (*Server, error) {
	st := store.New(cfg.SeedDir, cfg.RuntimeDir)
	if err := st.Load(); err != nil {
		return nil, err
	}
	aud := guard.NewAuditor(cfg.AuditDir)
	s := &Server{
		cfg: cfg, store: st, auditor: aud,
		guard:   &guard.Guard{Servers: st.MCPServers, Auditor: aud},
		engine:  asm.New(st.Services, st.Websites, st.Endpoints, st.IPs, st.Events, st),
		started: time.Now(),
	}
	s.routes()
	return s, nil
}

// Reload re-reads seeds and rebuilds dependent state.
func (s *Server) Reload() error {
	if err := s.store.Load(); err != nil {
		return err
	}
	s.guard.Servers = s.store.MCPServers
	s.engine = asm.New(s.store.Services, s.store.Websites, s.store.Endpoints, s.store.IPs, s.store.Events, s.store)
	return nil
}

func (s *Server) Handler() http.Handler {
	return withSecurityHeaders(recovery(logLine)(s.mux))
}

// ---------- middleware ----------

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'")
		next.ServeHTTP(w, r)
	})
}

var reqCounter uint64

func logLine(r *http.Request, status int, dur time.Duration) {
	n := atomic.AddUint64(&reqCounter, 1)
	fmt.Printf(`{"ts":%q,"req":%d,"method":%q,"path":%q,"status":%d,"duration_ms":%.1f,"remote":%q}`+"\n",
		time.Now().UTC().Format(time.RFC3339Nano), n, r.Method, r.URL.Path, status,
		float64(dur.Microseconds())/1000.0, r.RemoteAddr)
}

func recovery(logger func(*http.Request, int, time.Duration)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w, status: 200}
			defer func() {
				if rec := recover(); rec != nil {
					fmt.Printf("panic: %v on %s\n", rec, r.URL.Path)
					writeJSON(sw, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("%v", rec)})
				}
				logger(r, sw.status, time.Since(start))
			}()
			next.ServeHTTP(sw, r)
		})
	}
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// scoredVulns returns a fresh scored copy of seed vulnerabilities.
func (s *Server) scoredVulns() []model.Vulnerability {
	vulns := make([]model.Vulnerability, len(s.store.Vulns))
	copy(vulns, s.store.Vulns)
	risk.ApplyToVulns(vulns, s.store.Services)
	return vulns
}

func protectedServiceIDs(controls []model.Control) []string {
	out := make([]string, 0)
	for _, c := range controls {
		if strings.Contains(c.Description, "ASM") || strings.Contains(strings.ToLower(c.Description), "protection") {
			for _, id := range c.ServicesProtected {
				if id != "all" && !containsStr(out, id) {
					out = append(out, id)
				}
			}
		}
	}
	return out
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------- routes ----------

func (s *Server) routes() {
	mux := http.NewServeMux()

	get(mux, "/api/health", s.handleHealth)
	get(mux, "/api/version", s.handleVersion)

	get(mux, "/api/services", s.handleServices)
	get(mux, "/api/vulnerabilities", s.handleVulnerabilities)
	get(mux, "/api/findings", s.handleFindings)
	get(mux, "/api/controls", s.handleControls)
	get(mux, "/api/images", s.handleImages)

	get(mux, "/api/anomalies", s.handleAnomalies)
	get(mux, "/api/heatmap", s.handleHeatmap)
	get(mux, "/api/protection-audit", s.handleProtectionAudit)
	get(mux, "/api/sla", s.handleSLA)
	get(mux, "/api/mitre", s.handleMITRE)
	get(mux, "/api/exec-summary", s.handleExecSummary)
	get(mux, "/api/topology", s.handleTopology)
	get(mux, "/api/search", s.handleSearch)
	get(mux, "/api/inventory/gaps", s.handleGaps)

	get(mux, "/api/mcp/servers", s.handleMCPServers)
	get(mux, "/api/mcp/audit", s.handleMCPAudit)
	get(mux, "/api/mcp/alerts", s.handleMCPAlerts)
	get(mux, "/api/mcp/summary", s.handleMCPSummary)
	post(mux, "/api/mcp/invoke", s.handleMCPInvoke)

	get(mux, "/api/asm/websites", s.handleASMWebsites)
	get(mux, "/api/asm/endpoints", s.handleASMEndpoints)
	get(mux, "/api/asm/ips", s.handleASMIPs)
	get(mux, "/api/asm/exposure", s.handleASMExposure)
	get(mux, "/api/asm/events", s.handleASMEvents)
	// /api/asm/scans: GET lists history, POST triggers a run — same path, dual method
	mux.HandleFunc("/api/asm/scans", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.handleASMScans(w, r)
		case http.MethodPost:
			s.handleASMRunScan(w, r)
		default:
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
	get(mux, "/api/asm/diff", s.handleASMDiff)
	get(mux, "/api/asm/http-check", s.handleHTTPCheck)

	// threat intelligence
	get(mux, "/api/saas/apps", s.handleSaasApps)
	get(mux, "/api/cti/status", s.handleCTIStatus)
	get(mux, "/api/cti/matches", s.handleCTIMatches)
	mux.HandleFunc("/api/cti/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleCTICheck(w, r)
	})

	// multi-cloud inventory landscape
	get(mux, "/api/cloud/accounts", s.handleCloudAccounts)
	get(mux, "/api/cloud/gaps", s.handleCloudGaps)

	post(mux, "/api/admin/reload", s.handleReload)

	// JSON 404 for any unmatched /api/* path (more specific patterns win)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusNotFound, `{"error":"not found"}`)
	})

	static := &staticFiles{root: s.cfg.AppsDir}
	mux.Handle("/", static)

	s.mux = mux
}

func get(mux *http.ServeMux, path string, h http.HandlerFunc) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h(w, r)
	})
}

func post(mux *http.ServeMux, path string, h http.HandlerFunc) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h(w, r)
	})
}

// ---------- basic handlers ----------

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"version":  Version,
		"go":       runtime.Version(),
		"uptime_s": int(time.Since(s.started).Seconds()),
	})
}

func (s *Server) handleServices(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Services)
}
func (s *Server) handleFindings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Findings)
}
func (s *Server) handleControls(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Controls)
}
func (s *Server) handleImages(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Images)
}

func (s *Server) handleVulnerabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.scoredVulns())
}

func (s *Server) handleAnomalies(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, catalog.Anomalies(s.store.Services))
}

func (s *Server) handleHeatmap(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("source")
	var gridMap map[string]map[string]int
	if source == "findings" {
		gridMap = risk.GridFromFindings(s.store.Findings)
	} else {
		gridMap = risk.GridFromVulns(s.scoredVulns())
	}
	writeJSON(w, 200, gridMap)
}

func (s *Server) handleProtectionAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, catalog.ProtectionAudit(s.store.Services, protectedServiceIDs(s.store.Controls)))
}

func (s *Server) handleGaps(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, catalog.InventoryGaps(s.store.Services, s.store.Endpoints, s.store.Websites, s.store.IPs))
}

func (s *Server) handleTopology(w http.ResponseWriter, _ *http.Request) {
	nodes := make([]map[string]any, 0, len(s.store.Services))
	for _, svc := range s.store.Services {
		nodes = append(nodes, map[string]any{
			"id": svc.ID, "tier": svc.Tier, "type": svc.Type,
			"internet_exposed": svc.InternetExposed, "pod": svc.OwningPod,
		})
	}
	edges := make([]map[string]string, 0)
	for _, svc := range s.store.Services {
		for _, dep := range svc.Dependencies {
			edges = append(edges, map[string]string{"from": svc.ID, "to": dep})
		}
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes, "edges": edges})
}

// ---------- SLA ----------

func (s *Server) handleSLA(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	vulnItems := risk.VulnSLAs(s.scoredVulns(), now)
	findItems := risk.FindingSLAs(s.store.Findings, now)
	items := append(append([]risk.SLAItem{}, vulnItems...), findItems...)

	breached, dueSoon, onTrack, trackOnly := 0, 0, 0, 0
	for _, it := range items {
		switch it.State {
		case risk.SLABreached:
			breached++
		case risk.SLADueSoon:
			dueSoon++
		case risk.SLAOnTrack:
			onTrack++
		case risk.SLATrackOnly:
			trackOnly++
		}
	}
	writeJSON(w, 200, map[string]any{
		"generated_at": now.Format(time.RFC3339),
		"items":        items,
		"counts": map[string]int{
			"breached": breached, "due_soon": dueSoon, "on_track": onTrack, "track_only": trackOnly,
		},
	})
}

// ---------- MITRE coverage ----------

func (s *Server) handleMITRE(w http.ResponseWriter, _ *http.Request) {
	type technique struct {
		Name    string   `json:"name"`
		CVEIDs  []string `json:"cves"`
		Count   int      `json:"count"`
		RiskMax int      `json:"max_risk_score"`
	}
	order := make([]string, 0)
	byTech := map[string]*technique{}
	for _, v := range s.scoredVulns() {
		for _, t := range v.MITRE {
			rec, ok := byTech[t]
			if !ok {
				rec = &technique{Name: t, CVEIDs: make([]string, 0)}
				byTech[t] = rec
				order = append(order, t)
			}
			rec.Count++
			rec.CVEIDs = append(rec.CVEIDs, v.CVEID)
			if v.RiskScore > rec.RiskMax {
				rec.RiskMax = v.RiskScore
			}
		}
	}
	out := make([]*technique, 0, len(order))
	for _, name := range order {
		out = append(out, byTech[name])
	}
	writeJSON(w, 200, out)
}

// ---------- MCP control plane ----------

func (s *Server) handleMCPServers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.MCPServers)
}

func (s *Server) handleMCPAudit(w http.ResponseWriter, r *http.Request) {
	recs, err := s.auditor.ReadAudits()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	q := r.URL.Query()
	server := strings.ToLower(q.Get("server"))
	opType := strings.ToLower(q.Get("operation_type"))
	success := q.Get("success")
	contains := strings.ToLower(q.Get("q"))
	limit, _ := strconv.Atoi(q.Get("limit"))

	filtered := make([]model.AuditRecord, 0, len(recs))
	for _, rec := range recs {
		if server != "" && rec.Server != server {
			continue
		}
		if opType != "" && rec.OperationType != opType {
			continue
		}
		if success == "true" && !rec.Success {
			continue
		}
		if success == "false" && rec.Success {
			continue
		}
		if contains != "" {
			hay := strings.ToLower(rec.Tool + " " + rec.Server + " " + rec.RequestSummary + " " + deref(rec.ErrorMessage))
			if !strings.Contains(hay, contains) {
				continue
			}
		}
		filtered = append(filtered, rec)
	}
	// newest first for triage; apply limit after reversal
	for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
		filtered[i], filtered[j] = filtered[j], filtered[i]
	}
	if limit > 0 && limit < len(filtered) {
		filtered = filtered[:limit]
	}
	writeJSON(w, 200, filtered)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *Server) handleMCPAlerts(w http.ResponseWriter, _ *http.Request) {
	alerts, err := s.auditor.ReadAlerts()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	// newest first
	for i, j := 0, len(alerts)-1; i < j; i, j = i+1, j-1 {
		alerts[i], alerts[j] = alerts[j], alerts[i]
	}
	writeJSON(w, 200, alerts)
}

func (s *Server) handleMCPSummary(w http.ResponseWriter, _ *http.Request) {
	recs, err := s.auditor.ReadAudits()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	out := make([]model.MCPServerSummary, 0, len(s.store.MCPServers))
	for _, srv := range s.store.MCPServers {
		sum := model.MCPServerSummary{MCPServer: srv}
		var last *string
		for _, r := range recs {
			if r.Server != srv.Server {
				continue
			}
			sum.RequestCount++
			switch r.OperationType {
			case "read":
				sum.ReadCount++
			case "write":
				sum.WriteCount++
			}
			if !r.Success {
				sum.BlockedCount++
			}
			ts := r.Timestamp
			if last == nil || ts > *last {
				t := ts
				last = &t
			}
		}
		sum.LastActivity = last
		out = append(out, sum)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleMCPInvoke(w http.ResponseWriter, r *http.Request) {
	var req guard.InvokeRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		fail(w, 400, "cannot read body")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Server == "" || req.Tool == "" {
		fail(w, 400, `body must be JSON: {"server","tool","payload"?,"operation_type"?}`)
		return
	}
	res := s.guard.Invoke(req)
	code := http.StatusOK
	if res.Blocked {
		code = http.StatusForbidden
	} else if !res.Audit.Success {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, res)
}

// ---------- ASM ----------

func (s *Server) handleASMWebsites(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.engine.Websites())
}

func (s *Server) handleASMEndpoints(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.engine.Endpoints())
}

func (s *Server) handleASMIPs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.engine.IPs())
}

func (s *Server) handleASMExposure(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.engine.Portfolio())
}

func (s *Server) handleASMEvents(w http.ResponseWriter, r *http.Request) {
	asset := r.URL.Query().Get("asset")
	out := make([]model.AttackEvent, 0, len(s.store.Events))
	for _, ev := range s.store.Events {
		if asset != "" && ev.Asset != asset {
			continue
		}
		out = append(out, ev)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleASMScans(w http.ResponseWriter, _ *http.Request) {
	scans, err := s.store.AllScans()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, scans)
}

func (s *Server) handleASMRunScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Trigger string `json:"trigger"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
	trigger := body.Trigger
	if trigger == "" {
		trigger = "manual"
	}
	rec, err := s.engine.RunScan(trigger)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	// audit the scan as a read operation against the internal scanner tool
	_ = s.auditor.WriteAudit(&model.AuditRecord{
		Server: "core-api", Tool: "run_surface_scan", OperationType: "read", Success: true,
		RequestSummary: fmt.Sprintf("surface scan %s (%d assets, %d issues)", rec.ID, rec.AssetsScanned, rec.IssuesFound),
	})
	all, err := s.store.AllScans()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scan": rec, "diff_vs_previous": asm.ComputeDiff(all)})
}

func (s *Server) handleASMDiff(w http.ResponseWriter, _ *http.Request) {
	scans, err := s.store.AllScans()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, asm.ComputeDiff(scans))
}

// ---------- exec summary / search ----------

func (s *Server) handleExecSummary(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	vulns := s.scoredVulns()
	findings := s.store.Findings
	portfolio := s.engine.Portfolio()

	critSvc, highSvc, exposedSvc := 0, 0, 0
	for _, svc := range s.store.Services {
		switch svc.Tier {
		case "critical":
			critSvc++
		case "high":
			highSvc++
		}
		if svc.InternetExposed {
			exposedSvc++
		}
	}

	bandCount := func(band string) int {
		n := 0
		for _, v := range vulns {
			if v.RiskBand == band && v.Status == "open" {
				n++
			}
		}
		return n
	}
	findingBand := func(band string) int {
		n := 0
		for _, f := range findings {
			if risk.BandOf(f.Impact*f.Likelihood) == band {
				n++
			}
		}
		return n
	}

	openStatus := func() (open, inProg int) {
		for _, v := range vulns {
			switch v.Status {
			case "open":
				open++
			case "in_progress":
				inProg++
			}
		}
		return
	}
	openV, inProgV := openStatus()

	knowExploited := 0
	for _, v := range vulns {
		if v.KnownExploited {
			knowExploited++
		}
	}

	controls30d := 0
	cutoff := now.AddDate(0, 0, -30)
	for _, c := range s.store.Controls {
		if d, ok := parseDay(c.DateApplied); ok && d.After(cutoff) {
			controls30d++
		}
	}

	sla := risk.VulnSLAs(vulns, now)
	fsla := risk.FindingSLAs(findings, now)
	breachedIDs := make([]string, 0)
	breachCount, dueSoon := 0, 0
	for _, it := range sla {
		if it.State == risk.SLABreached {
			breachCount++
			breachedIDs = append(breachedIDs, it.ID)
		}
		if it.State == risk.SLADueSoon {
			dueSoon++
		}
	}
	for _, it := range fsla {
		if it.State == risk.SLABreached {
			breachCount++
			breachedIDs = append(breachedIDs, it.ID)
		}
		if it.State == risk.SLADueSoon {
			dueSoon++
		}
	}

	alerts7d := 0
	alertCut := now.AddDate(0, 0, -7)
	if alerts, err := s.auditor.ReadAlerts(); err == nil {
		for _, a := range alerts {
			if t, ok := parseDay(a.Timestamp); ok && t.After(alertCut) {
				alerts7d++
			}
		}
	}

	top := make([]map[string]any, 0)
	for _, v := range vulns {
		top = append(top, map[string]any{"kind": "vulnerability", "id": v.CVEID,
			"label": v.CVEID + " (" + firstService(v) + ")", "score": v.RiskScore, "band": v.RiskBand})
	}
	for _, f := range findings {
		top = append(top, map[string]any{"kind": "finding", "id": f.ID,
			"label": f.Description, "score": f.Impact * f.Likelihood, "band": risk.BandOf(f.Impact * f.Likelihood)})
	}
	sortTop(top)

	writeJSON(w, 200, map[string]any{
		"generated_at": now.Format(time.RFC3339),
		"services": map[string]any{
			"total": len(s.store.Services), "critical": critSvc, "high": highSvc,
			"internet_exposed": exposedSvc,
		},
		"vulnerabilities": map[string]any{
			"total": len(vulns), "open": openV, "in_progress": inProgV,
			"by_band": map[string]int{"Critical": bandCount("Critical"), "High": bandCount("High"),
				"Medium": bandCount("Medium"), "Low": bandCount("Low")},
			"known_exploited": knowExploited,
		},
		"findings": map[string]any{
			"total": len(findings),
			"by_band": map[string]int{"Critical": findingBand("Critical"), "High": findingBand("High"),
				"Medium": findingBand("Medium"), "Low": findingBand("Low")},
		},
		"controls_applied_last_30d": controls30d,
		"sla": map[string]any{
			"breached_count": breachCount, "breached_ids": breachedIDs, "due_soon_count": dueSoon,
		},
		"attack_surface":     portfolio,
		"security_alerts_7d": alerts7d,
		"top_risks":          topN(top, 5),
	})
}

func parseDay(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func firstService(v model.Vulnerability) string {
	if len(v.AffectedServices) > 0 {
		return v.AffectedServices[0].ServiceName
	}
	return ""
}

func sortTop(top []map[string]any) {
	scoreOf := func(i, j int) bool {
		si, _ := top[i]["score"].(int)
		sj, _ := top[j]["score"].(int)
		return si > sj
	}
	for i := 0; i < len(top); i++ {
		for j := i + 1; j < len(top); j++ {
			if scoreOf(j, i) {
				top[i], top[j] = top[j], top[i]
			}
		}
	}
}

func topN(top []map[string]any, n int) []map[string]any {
	if len(top) > n {
		return top[:n]
	}
	return top
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q == "" {
		fail(w, 400, "missing ?q=")
		return
	}
	match := func(fields ...string) bool {
		for _, f := range fields {
			if strings.Contains(strings.ToLower(f), q) {
				return true
			}
		}
		return false
	}
	const cap = 8
	res := map[string]any{}

	vhits := make([]map[string]any, 0)
	for _, v := range s.scoredVulns() {
		if match(v.CVEID, v.ID, v.Image, v.CurrentVersion) {
			vhits = append(vhits, hit("/vuln-triage/", v.CVEID, v.RiskBand+" risk "+itoa(v.RiskScore)))
			if len(vhits) >= cap {
				break
			}
		}
	}
	res["vulnerabilities"] = vhits

	fhits := make([]map[string]any, 0)
	for _, f := range s.store.Findings {
		if match(f.ID, f.Description, f.Source, f.AffectedService) {
			fhits = append(fhits, hit("/risk-dashboard/", f.ID, f.Description))
			if len(fhits) >= cap {
				break
			}
		}
	}
	res["findings"] = fhits

	shits := make([]map[string]any, 0)
	for _, svc := range s.store.Services {
		if match(svc.ID, svc.Name, svc.Repository, svc.Category) {
			shits = append(shits, hit("/enterprise-arch/", svc.ID, svc.Name+" ("+svc.Tier+")"))
			if len(shits) >= cap {
				break
			}
		}
	}
	res["services"] = shits

	whits := make([]map[string]any, 0)
	for _, w := range s.engine.Websites() {
		if match(w.Domain, w.Product) {
			label := w.Domain
			if w.Risk.Score >= 15 {
				label += " [CRITICAL exposure]"
			}
			whits = append(whits, hit("/attack-surface/", label, "tls "+w.TLSGrade+", headers "+itoa(w.HeaderScore)+"/100"))
			if len(whits) >= cap {
				break
			}
		}
	}
	res["websites"] = whits

	ehits := make([]map[string]any, 0)
	for _, ep := range s.engine.Endpoints() {
		if match(ep.Path, ep.ServiceID, ep.ID) {
			ehits = append(ehits, hit("/attack-surface/", ep.Method+" "+ep.Path, ep.ServiceName+" | "+ep.Risk.Band))
			if len(ehits) >= cap {
				break
			}
		}
	}
	res["endpoints"] = ehits

	ihits := make([]map[string]any, 0)
	for _, ip := range s.engine.IPs() {
		if match(ip.IP, ip.Name, ip.Type) {
			ihits = append(ihits, hit("/attack-surface/", ip.IP, ip.Name+" | "+ip.Risk.Band))
			if len(ihits) >= cap {
				break
			}
		}
	}
	res["ips"] = ihits

	writeJSON(w, 200, map[string]any{"query": q, "results": res})
}

func hit(href, title, sub string) map[string]any {
	return map[string]any{"href": href, "title": title, "sub": sub}
}

func itoa(n int) string { return strconv.Itoa(n) }

func (s *Server) handleReload(w http.ResponseWriter, _ *http.Request) {
	if err := s.Reload(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	_ = s.auditor.WriteAudit(&model.AuditRecord{
		Server: "core-api", Tool: "admin_reload_seeds", OperationType: "read", Success: true,
		RequestSummary: "seed data reloaded from disk",
	})
	writeJSON(w, 200, map[string]string{"status": "reloaded"})
}

// ---------- live HTTP security check (read-only GET, SSRF-guarded) ----------

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.To4() != nil {
		_, cgn, _ := net.ParseCIDR("100.64.0.0/10") // carrier-grade NAT
		if cgn.Contains(ip) {
			return true
		}
	}
	return false
}

// dialControl rejects connections to private/reserved addresses at dial time,
// covering redirects and DNS-resolved hosts alike (SSRF guard).
func dialControl(allowPrivate bool) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if !allowPrivate && isBlockedIP(ip) {
			return fmt.Errorf("SSRF guard: refusing to connect to private/reserved address %s", host)
		}
		return nil
	}
}

var errTooManyRedirects = fmt.Errorf("too many redirects")

func (s *Server) handleHTTPCheck(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("host"))
	if target == "" {
		fail(w, 400, "missing ?host=example.com")
		return
	}
	target = strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	target = strings.Split(target, "/")[0]

	u, err := url.Parse("https://" + target)
	if err != nil || u.Hostname() == "" {
		fail(w, 400, "invalid hostname")
		return
	}
	host := u.Hostname()
	// Direct IP-literal targets go through the same guard at dial time.
	ip := net.ParseIP(host)
	if !s.cfg.AllowPrivateTargets && ip != nil && isBlockedIP(ip) {
		fail(w, 403, "SSRF guard: private/reserved IP targets are not allowed")
		return
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: dialControl(s.cfg.AllowPrivateTargets)}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConns:        2,
		DisableKeepAlives:   true,
		Proxy:               nil,
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errTooManyRedirects
			}
			h := req.URL.Hostname()
			if rip := net.ParseIP(h); rip != nil && !s.cfg.AllowPrivateTargets && isBlockedIP(rip) {
				return fmt.Errorf("SSRF guard: redirect to private address blocked")
			}
			return nil
		},
	}

	result := map[string]any{
		"target":     host,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
		"mode":       "live-read-only-get",
	}

	resp, err := client.Get(u.String())
	if err != nil {
		result["reachable"] = false
		result["error"] = err.Error()
		_ = s.auditor.WriteAudit(&model.AuditRecord{
			Server: "core-api", Tool: "check_http_security_headers", OperationType: "read", Success: false,
			ErrorMessage: strPtr(err.Error()), RequestSummary: "http-check " + host,
		})
		writeJSON(w, 200, result)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	info := model.HeadersInfo{
		StrictTransportSecurity: resp.Header.Get("Strict-Transport-Security"),
		ContentSecurityPolicy:   resp.Header.Get("Content-Security-Policy"),
		XContentTypeOptions:     resp.Header.Get("X-Content-Type-Options"),
		XFrameOptions:           resp.Header.Get("X-Frame-Options"),
		ReferrerPolicy:          resp.Header.Get("Referrer-Policy"),
		PermissionsPolicy:       resp.Header.Get("Permissions-Policy"),
	}
	score, missing := asm.HeaderScore(info)

	result["reachable"] = true
	result["status_code"] = resp.StatusCode
	result["server_header"] = resp.Header.Get("Server")
	result["headers"] = info
	result["header_score"] = score
	result["missing_headers"] = missing

	if resp.TLS != nil {
		tlsOut := map[string]any{
			"handshake_complete": resp.TLS.HandshakeComplete,
			"version":            tlsVersionName(resp.TLS.Version),
			"cipher_suite":       tls.CipherSuiteName(resp.TLS.CipherSuite),
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			days := cert.NotAfter.Sub(time.Now()).Hours() / 24
			tlsOut["issuer"] = cert.Issuer.String()
			tlsOut["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
			tlsOut["days_remaining"] = int(days)
			grade, issues, _ := asm.GradeTLS(model.TLSInfo{
				Expires: cert.NotAfter.UTC().Format("2006-01-02"), MinVersion: tlsVersionName(resp.TLS.Version),
			}, time.Now())
			tlsOut["grade"] = grade
			tlsOut["issues"] = issues
		}
		result["tls"] = tlsOut
	}

	_ = s.auditor.WriteAudit(&model.AuditRecord{
		Server: "core-api", Tool: "check_http_security_headers", OperationType: "read", Success: true,
		RequestSummary: fmt.Sprintf("http-check %s -> %d, header score %d", host, resp.StatusCode, score),
	})
	writeJSON(w, 200, result)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func strPtr(s string) *string { return &s }
