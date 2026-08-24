package risk

import (
	"strings"
	"testing"
	"time"

	"secops/core-api/internal/model"
	"secops/core-api/internal/store"
)

func mustSeed(t *testing.T) *store.Store {
	t.Helper()
	s := store.New("../../../../data/seed", t.TempDir())
	if err := s.Load(); err != nil {
		t.Fatalf("seed load failed: %v", err)
	}
	return s
}

func TestTierImpact(t *testing.T) {
	cases := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}
	for tier, want := range cases {
		if got := TierImpact(tier); got != want {
			t.Errorf("tier %s: got %d want %d", tier, got, want)
		}
	}
}

func TestVulnLikelihood(t *testing.T) {
	cases := []struct {
		name    string
		exploit bool
		epss    float64
		cvss    float64
		exposed bool
		want    int
	}{
		{"exploit+high epss", true, 0.71, 10, false, 5},
		{"exploit+mid epss", true, 0.44, 7.5, false, 4},
		{"epss only", false, 0.35, 5.0, false, 3},
		{"cvss>=9", false, 0.1, 9.5, false, 3},
		{"cvss>=7", false, 0.1, 7.5, false, 2},
		{"low everything", false, 0.05, 3.0, false, 1},
		{"exposure bump caps at 5", true, 0.9, 10, true, 5},
		{"exposure bump from low", false, 0.02, 4.0, true, 2},
	}
	for _, c := range cases {
		if got := Likelihood(c.exploit, c.epss, c.cvss, c.exposed); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestBandsAndMatrix(t *testing.T) {
	if BandOf(25) != "Critical" || BandOf(15) != "Critical" ||
		BandOf(14) != "High" || BandOf(10) != "High" ||
		BandOf(9) != "Medium" || BandOf(5) != "Medium" ||
		BandOf(4) != "Low" || BandOf(1) != "Low" {
		t.Fatal("band boundaries wrong")
	}
	sc := New(5, 5)
	if sc.Score != 25 || sc.Band != "Critical" {
		t.Fatalf("5x5 should be 25 Critical, got %+v", sc)
	}
	if bad := New(6, 5); bad.Band != "Invalid" {
		t.Fatal("out-of-range inputs must yield Invalid")
	}
}

func TestApplyToVulnsAgainstSeed(t *testing.T) {
	seed := mustSeed(t)
	vulns := make([]model.Vulnerability, len(seed.Vulns))
	copy(vulns, seed.Vulns)
	ApplyToVulns(vulns, seed.Services)

	var xz *model.Vulnerability
	for i := range vulns {
		if vulns[i].CVEID == "CVE-2024-3094" {
			xz = &vulns[i]
		}
	}
	if xz == nil {
		t.Fatal("CVE-2024-3094 not found in seed")
	}
	if xz.RiskScore != 25 || xz.RiskBand != "Critical" {
		t.Fatalf("CVE-2024-3094 must score 25 Critical (parity with methodology), got %d %s", xz.RiskScore, xz.RiskBand)
	}

	// every vuln must be fully scored
	for _, v := range vulns {
		if v.RiskScore == 0 || v.RiskBand == "" {
			t.Errorf("%s unscored", v.CVEID)
		}
	}
}

func TestHeatmapGridShape(t *testing.T) {
	seed := mustSeed(t)
	vulns := make([]model.Vulnerability, len(seed.Vulns))
	copy(vulns, seed.Vulns)
	ApplyToVulns(vulns, seed.Services)
	g := GridFromVulns(vulns)
	for l := "1"; l <= "5"; l = nextKey(l) {
		row, ok := g[l]
		if !ok {
			t.Fatalf("grid missing likelihood row %s", l)
		}
		for i := 1; i <= 5; i++ {
			if _, ok := row[intToStrTest(i)]; !ok {
				t.Fatalf("row %s missing impact cell %d", l, i)
			}
		}
	}
	total := 0
	for _, row := range g {
		for _, n := range row {
			total += n
		}
	}
	if total != len(vulns) {
		t.Fatalf("grid total %d != vuln count %d", total, len(vulns))
	}
}

// helpers for iterating string keys "1".."5"
func nextKey(k string) string   { return string(rune(k[0] + 1)) }
func intToStrTest(n int) string { return string(rune('0' + n)) }

func TestSLAClock(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

	breached := SLA("vulnerability", "CVE-X", "x", "Critical", 25, "2026-08-01", now)
	if breached.State != SLABreached {
		t.Fatalf("critical discovered 22 days ago must be breached, got %s", breached.State)
	}

	dueSoon := SLA("vulnerability", "CVE-Y", "y", "Critical", 20, "2026-08-21T20:00:00Z", now)
	if dueSoon.State != SLADueSoon {
		t.Fatalf("critical with 8h left must be due_soon, got %s (%.1fh left)", dueSoon.State, dueSoon.HoursRemaining)
	}

	onTrack := SLA("vulnerability", "F-1", "f", "Medium", 8, "2026-08-15", now)
	if onTrack.State != SLAOnTrack {
		t.Fatalf("medium discovered 8 days ago (720h SLA) must be on_track, got %s", onTrack.State)
	}

	trackOnly := SLA("finding", "L-1", "l", "Low", 2, "2026-01-01", now)
	if trackOnly.State != SLATrackOnly || trackOnly.SLAHours != 0 {
		t.Fatal("low band items are track_only without a clock")
	}

	badDate := SLA("finding", "X-1", "x", "High", 12, "", now)
	if badDate.State != SLAUnknown {
		t.Fatal("unparsable date must be unknown_date")
	}
	if !strings.Contains(badDate.RemediateIn, "cycle") && badDate.RemediateIn != "" {
		_ = badDate.RemediateIn
	}
}
