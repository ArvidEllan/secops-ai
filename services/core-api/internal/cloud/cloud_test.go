package cloud

import (
	"testing"

	"secops/core-api/internal/model"
)

func fixture() []model.CloudAccount {
	return []model.CloudAccount{
		{
			ID: "A1", Provider: "aws", Name: "prod", Env: "production", Criticality: "critical",
			Posture: map[string]string{
				model.PillarIAM: "partial", model.PillarMFA: "pass", model.PillarEncryption: "pass",
				model.PillarLogging: "pass", model.PillarBackup: "pass",
				model.PillarNetwork: "pass", model.PillarSecrets: "pass",
			},
		},
		{
			ID: "A2", Provider: "aws", Name: "nonprod", Env: "non-production", Criticality: "low",
			Posture: map[string]string{
				model.PillarIAM: "fail", model.PillarMFA: "fail", model.PillarEncryption: "fail",
				model.PillarLogging: "fail", model.PillarBackup: "fail",
				model.PillarNetwork: "fail", model.PillarSecrets: "fail",
			},
		},
		{
			ID: "A3", Provider: "onprem", Name: "dc-east", Env: "production", Criticality: "high",
			Posture: map[string]string{
				model.PillarIAM: "fail", model.PillarMFA: "partial", model.PillarEncryption: "partial",
				model.PillarLogging: "partial", model.PillarBackup: "pass",
				model.PillarNetwork: "partial", model.PillarSecrets: "fail",
			},
		},
	}
}

func TestAnalyzeCountsAndMatrix(t *testing.T) {
	res := Analyze(fixture())

	if res.Accounts != 3 {
		t.Fatalf("accounts %d want 3", res.Accounts)
	}
	if len(res.Matrix) != len(model.Pillars) {
		t.Fatalf("matrix pillars %d want %d", len(res.Matrix), len(model.Pillars))
	}
	for _, pillar := range model.Pillars {
		cell := res.Matrix[pillar]["aws"]
		if cell.Pass+cell.Partial+cell.Fail != 2 {
			t.Errorf("pillar %s aws cells must sum to 2 accounts, got %+v", pillar, cell)
		}
	}

	var awsRoll *ProviderRollup
	for i := range res.Providers {
		if res.Providers[i].Provider == "aws" {
			awsRoll = &res.Providers[i]
		}
	}
	if awsRoll == nil || awsRoll.Accounts != 2 {
		t.Fatalf("aws rollup wrong: %+v", awsRoll)
	}
	// A1: 6 pass + 1 partial; A2: 7 fail
	if awsRoll.Pass != 6 || awsRoll.Partial != 1 || awsRoll.Fail != 7 {
		t.Fatalf("aws pass/partial/fail = %d/%d/%d want 6/1/7", awsRoll.Pass, awsRoll.Partial, awsRoll.Fail)
	}
}

func TestGapScoringFollowsMethodology(t *testing.T) {
	res := Analyze(fixture())
	if res.TotalGaps == 0 {
		t.Fatal("fixture must produce gaps")
	}

	// worst gap should be the critical account's partial IAM (impact 5 x L2 = 10)
	// vs low nonprod fails (impact 2 x L4 = 8) vs high onprem fail (4 x 4 = 16)
	if res.Gaps[0].Score < res.Gaps[len(res.Gaps)-1].Score {
		t.Fatal("gaps must be sorted by score desc")
	}
	foundOnPremSecrets := false
	for _, g := range res.Gaps {
		if g.Provider == "onprem" && g.Pillar == model.PillarSecrets && g.Status == "fail" {
			foundOnPremSecrets = true
			if g.Impact != 4 || g.Likelihood != 4 || g.Score != 16 || g.Band != "Critical" {
				t.Fatalf("onprem secrets gap scoring wrong: %+v", g)
			}
		}
	}
	if !foundOnPremSecrets {
		t.Fatal("expected onprem secrets-management fail gap")
	}
	if res.WorstGap == nil || res.WorstGap.Score != 16 {
		t.Fatalf("worst gap should be onprem secrets (16), got %+v", res.WorstGap)
	}
}

func TestPosturePercentBounds(t *testing.T) {
	res := Analyze(fixture())
	for _, pr := range res.Providers {
		if pr.Posture < 0 || pr.Posture > 100 {
			t.Errorf("provider %s posture out of range: %d", pr.Provider, pr.Posture)
		}
	}
	// all-pass provider would be perfect; here aws has gaps so < 100
	var aws *ProviderRollup
	for i := range res.Providers {
		if res.Providers[i].Provider == "aws" {
			aws = &res.Providers[i]
		}
	}
	if aws.Posture >= 100 {
		t.Fatal("aws with failures must have posture < 100")
	}
}
