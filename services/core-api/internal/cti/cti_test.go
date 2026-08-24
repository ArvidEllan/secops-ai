package cti

import (
	"strings"
	"testing"

	"secops/core-api/internal/model"
)

func sampleApps() []model.SaasApp {
	return []model.SaasApp{
		{
			ID: "SAAS-001", Vendor: "Atlassian", Product: "Confluence", Deployment: "self-hosted",
			Criticality: "high", OwningSquad: "platform-squad", Aliases: []string{"confluence", "wiki"},
			Instances: []model.SaasInstance{{Env: "prod", URL: "confluence.meridianfi.io", Version: "8.4.0"}},
		},
		{
			ID: "SAAS-002", Vendor: "Atlassian", Product: "Jira Data Center", Deployment: "self-hosted",
			Criticality: "high", Aliases: []string{"jira"},
			Instances: []model.SaasInstance{{Env: "prod", Version: "9.4.2"}},
		},
		{
			ID: "SAAS-004", Vendor: "Fireblocks", Product: "Fireblocks Platform", Deployment: "saas",
			Criticality: "critical",
			Instances:   []model.SaasInstance{{Env: "prod", Version: ""}},
		},
	}
}

func TestVersionSatisfies(t *testing.T) {
	cases := []struct {
		version, hint string
		want          bool
	}{
		{"8.4.0", "<=8.5.1", true},
		{"8.5.2", "<=8.5.1", false},
		{"9.4.2", "<9.4.3", true},
		{"10.2.5", ">=10 <11", true},
		{"11.0.0", ">=10 <11", false},
		{"8.4.0", "", false},   // no hint -> cannot confirm
		{"", "<=8.5.1", false}, // no version -> cannot confirm
		{"v2.1.0", ">=2.0.0", true},
	}
	for _, c := range cases {
		if got := VersionSatisfies(c.version, c.hint); got != c.want {
			t.Errorf("VersionSatisfies(%q,%q)=%v want %v", c.version, c.hint, got, c.want)
		}
	}
}

func TestKEVConfluenceMatchConfirmed(t *testing.T) {
	entry := Entry{
		CVEID: "CVE-2023-22518", Source: "cisa_kev",
		Title:         "Atlassian Confluence Data Center Improper Authorization",
		VendorProject: "Atlassian", Product: "Confluence Data Center and Server",
		KnownExploited: true, RansomwareUse: "Known",
		CVSS: 9.8, VersionHint: "<=8.5.1",
	}
	matches := MatchEntries([]Entry{entry}, sampleApps())
	if len(matches) != 1 {
		t.Fatalf("expected exactly one matched advisory, got %d", len(matches))
	}
	m := matches[0]
	if m.Status != "confirmed" || m.Confidence != "high" {
		t.Fatalf("self-hosted Confluence 8.4.0 within <=8.5.1 must be confirmed/high, got %s/%s (%s)", m.Status, m.Confidence, m.Reason)
	}
	if !strings.Contains(strings.ToLower(m.Apps[0].Product), "confluence") {
		t.Fatalf("matched wrong app: %+v", m.Apps[0])
	}
	// KEV = actively exploited -> likelihood 5; high tier -> impact 4 => 20 Critical
	if m.Impact != 4 || m.Likelihood != 5 || m.Score != 20 || m.Band != "Critical" {
		t.Fatalf("scoring wrong: I=%d L=%d score=%d band=%s", m.Impact, m.Likelihood, m.Score, m.Band)
	}
}

func TestUnmatchedAppliancesProduceNoMatch(t *testing.T) {
	entries := []Entry{
		{CVEID: "CVE-2024-3400", VendorProject: "Palo Alto Networks", Product: "PAN-OS", KnownExploited: true},
		{CVEID: "CVE-2023-4966", VendorProject: "Citrix", Product: "NetScaler ADC", KnownExploited: true},
	}
	if matches := MatchEntries(entries, sampleApps()); len(matches) != 0 {
		t.Fatalf("appliance CVEs must not match SaaS inventory, got %d", len(matches))
	}
}

func TestSaasDeploymentYieldsPossible(t *testing.T) {
	// A hypothetical Slack advisory must surface as possible (vendor-managed),
	// never confirmed.
	entry := Entry{
		CVEID: "CVE-0000-0001", Source: "nvd",
		VendorProject: "Slack", Product: "Slack", KnownExploited: false, CVSS: 7.5,
	}
	apps := []model.SaasApp{{
		ID: "SAAS-013", Vendor: "Slack", Product: "Slack", Deployment: "saas", Criticality: "medium",
		Instances: []model.SaasInstance{{Env: "prod"}},
	}}
	matches := MatchEntries([]Entry{entry}, apps)
	if len(matches) != 1 || matches[0].Status != "possible" {
		t.Fatalf("SaaS product match should be 'possible', got %+v", matches)
	}
}

func TestVersionClearedSelfHostedIsNotConfirmed(t *testing.T) {
	entry := Entry{
		CVEID: "CVE-2026-9999", VendorProject: "Atlassian", Product: "Jira",
		VersionHint: "<=5.12.0", CVSS: 8.1,
	}
	matches := MatchEntries([]Entry{entry}, sampleApps())
	for _, m := range matches {
		for _, app := range m.Apps {
			if strings.Contains(app.Product, "Jira") && (m.Status == "confirmed") {
				t.Fatal("Jira 9.4.2 is outside <=5.12.0; must not be confirmed")
			}
		}
	}
}

func TestBuildSnapshotStatsAndDedupe(t *testing.T) {
	b := Bulletin{WindowDays: 7}
	entries := []Entry{
		{CVEID: "CVE-X", Source: "nvd", Title: "dup"},
		{CVEID: "CVE-X", Source: "cisa_kev", Title: "dup enriched"},
		{CVEID: "CVE-Y", Source: "cisa_kev", VendorProject: "Atlassian", Product: "Confluence Data Center and Server", VersionHint: "<=8.5.1", KnownExploited: true},
	}
	sn := BuildSnapshot(b, entries, sampleApps(), false)
	if sn.Stats.Advisories != 2 {
		t.Fatalf("dedupe failed: %d advisories", sn.Stats.Advisories)
	}
	foundEnriched := false
	for _, e := range sn.Bulletin.Entries {
		if e.CVEID == "CVE-X" && e.Source == "cisa_kev" {
			foundEnriched = true
		}
	}
	if !foundEnriched {
		t.Fatal("KEV metadata must win the dedupe")
	}
	if sn.Stats.TotalMatches != 1 || sn.Stats.Confirmed != 1 {
		t.Fatalf("stats wrong: %+v", sn.Stats)
	}
}
