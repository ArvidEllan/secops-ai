package catalog

import (
	"strings"
	"testing"

	"secops/core-api/internal/model"
	"secops/core-api/internal/store"
)

func seed(t *testing.T) *store.Store {
	t.Helper()
	s := store.New("../../../../data/seed", t.TempDir())
	if err := s.Load(); err != nil {
		t.Fatalf("seed load failed: %v", err)
	}
	return s
}

func TestRTOAnomalies(t *testing.T) {
	anoms := Anomalies(seed(t).Services)
	if len(anoms) == 0 {
		t.Fatal("expected RTO anomalies in seed data")
	}
	foundRule1 := false
	for _, a := range anoms {
		if a.Rule == "upstream_rto_longer_than_downstream" && a.Dependency == "chain-indexer" {
			foundRule1 = true // ml-fraud-scorer (4h) -> indexer (6h)
		}
	}
	if !foundRule1 {
		t.Error("rule 1 anomaly on chain-indexer missing")
	}
}

func TestRTOAnomalyRule2OnSyntheticFixture(t *testing.T) {
	svcs := []model.Service{
		{ID: "critical-svc", Tier: "critical", RTOHours: 2, Dependencies: []string{"slow-dep"}},
		{ID: "slow-dep", Tier: "medium", RTOHours: 8},
	}
	anoms := Anomalies(svcs)
	found := false
	for _, a := range anoms {
		if a.Rule == "critical_depends_on_slower_noncritical" {
			found = true
		}
	}
	if !found {
		t.Fatalf("rule 2 must fire for critical -> slower non-critical, got %+v", anoms)
	}
}

func TestProtectionAuditCounts(t *testing.T) {
	svcs := seed(t).Services
	pa := ProtectionAudit(svcs, []string{"comms-dispatcher"})
	if pa.Total != 4 {
		t.Fatalf("seed has 4 serverless services, got %d", pa.Total)
	}
	if pa.Protected != 1 || pa.Unprotected != 3 {
		t.Fatalf("protected=%d unprotected=%d want 1/3", pa.Protected, pa.Unprotected)
	}
	if pa.CoveragePercent != 25.0 {
		t.Fatalf("coverage %v want 25.0", pa.CoveragePercent)
	}
}

func TestInventoryGapsFromSeed(t *testing.T) {
	s := seed(t)
	gaps := InventoryGaps(s.Services, s.Endpoints, s.Websites, s.IPs)
	foundUnmappedIP, foundOrphanSite := false, false
	for _, g := range gaps {
		switch g.Kind {
		case "unmapped_asset":
			foundUnmappedIP = true
		case "orphan_website":
			foundOrphanSite = true
		}
	}
	if !foundUnmappedIP {
		t.Error("unmapped IP assets should surface as gaps")
	}
	if !foundOrphanSite {
		t.Error("status page without backing service should surface as orphan_website")
	}
}

func TestInventoryGapsDetectsMissingMetadata(t *testing.T) {
	svcs := []model.Service{{ID: "svc-x", Name: "X", Tier: "", OwningPod: "", RTOHours: 0}}
	eps := []model.Endpoint{{ID: "ep-1", Method: "GET", Path: "/x", Auth: ""}}
	gaps := InventoryGaps(svcs, eps, nil, nil)
	kinds := map[string]bool{}
	for _, g := range gaps {
		kinds[g.Kind] = true
	}
	for _, want := range []string{"missing_tier", "missing_owner", "missing_rto", "incomplete_endpoint"} {
		if !kinds[want] {
			t.Errorf("gap kind %s missing; got %v (%s)", want, kinds, strings.Join([]string{""}, ","))
		}
	}
}
