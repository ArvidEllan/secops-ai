package asm

import (
	"strings"
	"testing"
	"time"

	"secops/core-api/internal/model"
	"secops/core-api/internal/store"
)

func newEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	s := store.New("../../../../data/seed", t.TempDir())
	if err := s.Load(); err != nil {
		t.Fatalf("seed load failed: %v", err)
	}
	return New(s.Services, s.Websites, s.Endpoints, s.IPs, s.Events, s), s
}

func TestTLSGrades(t *testing.T) {
	now := time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC)

	good := model.TLSInfo{Expires: "2027-01-15", MinVersion: "TLSv1.3", Protocols: []string{"TLSv1.3"}}
	if g, issues, _ := GradeTLS(good, now); g != "A" || len(issues) != 0 {
		t.Fatalf("healthy cert should grade A clean, got %s %v", g, issues)
	}

	expired := model.TLSInfo{Expires: "2026-07-30", MinVersion: "TLSv1", Protocols: []string{"TLSv1", "TLSv1.2"}}
	g, issues, days := GradeTLS(expired, now)
	if g != "F" {
		t.Fatalf("expired+tls10 should be F, got %s", g)
	}
	if days >= 0 {
		t.Fatal("expired cert must report negative days")
	}
	foundExpired, foundTLS10 := false, false
	for _, i := range issues {
		if i.Code == "cert_expired" {
			foundExpired = true
		}
		if i.Code == "tls10_allowed" {
			foundTLS10 = true
		}
	}
	if !foundExpired || !foundTLS10 {
		t.Fatalf("expected cert_expired + tls10_allowed issues, got %+v", issues)
	}

	soon := model.TLSInfo{Expires: "2026-09-08", MinVersion: "TLSv1.2"} // 16 days out
	g2, issues2, _ := GradeTLS(soon, now)
	if g2 != "C" && g2 != "D" {
		t.Fatalf("cert expiring in 16d should warn (C/D), got %s", g2)
	}
	foundExp := false
	for _, i := range issues2 {
		if strings.Contains(i.Code, "cert") {
			foundExp = true
		}
	}
	if !foundExp {
		t.Fatal("expiring-cert issue not raised")
	}
}

func TestHeaderScoring(t *testing.T) {
	full := model.HeadersInfo{
		StrictTransportSecurity: "max-age=31536000", ContentSecurityPolicy: "default-src 'self'",
		XContentTypeOptions: "nosniff", XFrameOptions: "DENY",
		ReferrerPolicy: "no-referrer", PermissionsPolicy: "camera=()",
	}
	score, missing := HeaderScore(full)
	if score != 100 || len(missing) != 0 {
		t.Fatalf("full baseline must score 100, got %d missing=%v", score, missing)
	}

	empty := model.HeadersInfo{}
	score2, missing2 := HeaderScore(empty)
	if score2 != 0 || len(missing2) != 6 {
		t.Fatalf("empty headers must score 0 with 6 missing, got %d/%d", score2, len(missing2))
	}
}

func TestWebsiteExposureLegacyBillingIsCritical(t *testing.T) {
	e, _ := newEngine(t)
	for _, w := range e.Websites() {
		if w.Domain == "legacy-billing.meridianfi.net" {
			if w.Risk.Score < 15 || w.Risk.Band != "Critical" {
				t.Fatalf("legacy-billing should be Critical exposure, got %d (%s)", w.Risk.Score, w.Risk.Band)
			}
			codes := map[string]bool{}
			for _, i := range w.Issues {
				codes[i.Code] = true
			}
			for _, want := range []string{"cert_expired", "tls10_allowed", "no_waf", "admin_panel_internet_exposed"} {
				if !codes[want] {
					t.Errorf("missing issue %s; have %v", want, codes)
				}
			}
			return
		}
	}
	t.Fatal("legacy-billing website not found")
}

func TestEndpointExposureUnauthAndPII(t *testing.T) {
	e, _ := newEngine(t)
	var download *EndpointExposure
	for i := range e.Endpoints() {
		ep := e.Endpoints()[i]
		if ep.Path == "/v1/reports/:id/download" {
			download = &ep
		}
	}
	if download == nil {
		t.Fatal("download endpoint not found")
	}
	if download.Risk.Band == "Low" || download.Risk.Band == "Medium" {
		t.Fatalf("unauth PII endpoint should score high, got %s", download.Risk.Band)
	}
	// PII impact floor: insights-reporter is low tier (impact 2) but handles PII -> impact >= 4
	if download.Risk.Impact < 4 {
		t.Fatalf("PII impact floor not applied: impact=%d", download.Risk.Impact)
	}
}

func TestIPExposureRedisCriticalAndGaps(t *testing.T) {
	e, _ := newEngine(t)
	for _, ip := range e.IPs() {
		if ip.IP == "203.0.113.77" {
			if ip.Risk.Score < 15 {
				t.Fatalf("internet-exposed Redis on unmapped EIP should be Critical, got %d (%s)", ip.Risk.Score, ip.Risk.Band)
			}
			return
		}
	}
	t.Fatal("redis asset not found")
}

func TestInternalBindingNotFlagged(t *testing.T) {
	e, _ := newEngine(t)
	for _, ip := range e.IPs() {
		if ip.IP == "10.0.9.31" { // ledger DB, binding 10.0.0.0/16
			if len(ip.Issues) != 0 {
				t.Fatalf("internal-bound port must not raise issues: %+v", ip.Issues)
			}
			return
		}
	}
	t.Fatal("internal db asset not found")
}

func TestPortfolioRollup(t *testing.T) {
	e, _ := newEngine(t)
	p := e.Portfolio()
	if p.TotalAssets != len(e.websites)+len(e.endpoints)+len(e.ips) {
		t.Fatalf("portfolio total %d != asset count", p.TotalAssets)
	}
	if p.Index <= 0 || p.Index > 100 {
		t.Fatalf("exposure index out of range: %v", p.Index)
	}
	if len(p.TopRisks) == 0 || len(p.TopRisks) > 5 {
		t.Fatalf("top risks length wrong: %d", len(p.TopRisks))
	}
	sumBands := 0
	for _, n := range p.ByBand {
		sumBands += n
	}
	if sumBands != p.TotalAssets {
		t.Fatal("band counts must sum to total assets")
	}
}

type memSink struct{ records []model.ScanRecord }

func (m *memSink) AppendScan(r model.ScanRecord) error {
	m.records = append(m.records, r)
	return nil
}

func TestRunScanAndDiff(t *testing.T) {
	sink := &memSink{}
	e, _ := newEngine(t)
	e.sink = sink

	rec, err := e.RunScan("test")
	if err != nil {
		t.Fatal(err)
	}
	if rec.AssetsScanned == 0 || rec.IssuesFound == 0 {
		t.Fatal("scan produced no output")
	}
	if len(sink.records) != 1 {
		t.Fatal("scan record not passed to sink")
	}

	// diff between two scans with a resolved issue shows drift
	scans := []model.ScanRecord{
		{Timestamp: "t1", Issues: []model.ScanIssue{
			{Asset: "a", AssetType: "ip", Code: "x", Detail: "d", Weight: 2},
			{Asset: "b", AssetType: "ip", Code: "y", Detail: "d", Weight: 1},
		}},
		{Timestamp: "t2", Issues: []model.ScanIssue{
			{Asset: "b", AssetType: "ip", Code: "y", Detail: "d", Weight: 1},
			{Asset: "c", AssetType: "ip", Code: "z", Detail: "d", Weight: 2},
		}},
	}
	d := ComputeDiff(scans)
	if !d.HasDrift || len(d.New) != 1 || len(d.Resolved) != 1 || len(d.NewCritical) != 1 {
		t.Fatalf("diff wrong: %+v", d)
	}
	if d.New[0].Asset != "c" || d.Resolved[0].Asset != "a" {
		t.Fatalf("diff contents wrong: new=%v resolved=%v", d.New, d.Resolved)
	}
}

func TestActivelyTargetedUsesEventsWindow(t *testing.T) {
	e, _ := newEngine(t)
	fixed := time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC)
	e.SetNow(func() time.Time { return fixed })

	if _, ok := e.activelyTargeted("203.0.113.77"); !ok {
		t.Fatal("redis IP had critical exploit attempts recently; must be flagged as targeted")
	}
	if _, ok := e.activelyTargeted("203.0.113.11"); ok {
		t.Fatal("quiet alb must not be flagged as targeted")
	}
}
