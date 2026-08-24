// Package cloud analyzes the multi-cloud + on-prem inventory
// (data/seed/cloud-inventory.json) and produces the security-gap rollup
// rendered on the IT Landscape dashboard.
//
// Scoring (context/risk-methodology.md section 10): each failed control is
// scored Impact x Likelihood where Impact comes from the account criticality
// tier and Likelihood is 4 for a full fail, 2 for partial coverage.
package cloud

import (
	"fmt"
	"sort"

	"secops/core-api/internal/model"
	"secops/core-api/internal/risk"
)

var pillarMeta = map[string]struct {
	Label       string
	Standard    string // benchmark mapping per provider
	Register    string // risk-register.csv reference
	ControlType string
}{
	model.PillarIAM:        {"IAM least privilege", "CIS Foundations Benchmark / IAM", "R-004", "likelihood_reduction"},
	model.PillarMFA:        {"MFA enforcement", "CIS Controls 6.3-6.5", "R-012", "likelihood_reduction"},
	model.PillarEncryption: {"Encryption at rest", "CIS Foundations Benchmark / Storage", "R-011", "impact_reduction"},
	model.PillarLogging:    {"Centralized logging", "CIS Controls 8.2-8.9", "-", "impact_reduction"},
	model.PillarBackup:     {"Backup & restore tested", "CIS Control 11", "R-011", "impact_reduction"},
	model.PillarNetwork:    {"Network segmentation", "Provider network foundations", "R-005", "impact_reduction"},
	model.PillarSecrets:    {"Secrets management", "CIS Control 3 / Secrets baseline", "R-003", "likelihood_reduction"},
}

type PillarInfo struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Standard    string `json:"standard"`
	RegisterRef string `json:"register_ref"`
	ControlType string `json:"control_type"`
}

func PillarCatalog() []PillarInfo {
	out := make([]PillarInfo, 0, len(model.Pillars))
	for _, p := range model.Pillars {
		meta := pillarMeta[p]
		out = append(out, PillarInfo{Key: p, Label: meta.Label, Standard: meta.Standard,
			RegisterRef: meta.Register, ControlType: meta.ControlType})
	}
	return out
}

type ProviderRollup struct {
	Provider string `json:"provider"`
	Accounts int    `json:"accounts"`
	Pass     int    `json:"pass"`
	Partial  int    `json:"partial"`
	Fail     int    `json:"fail"`
	GapScore int    `json:"gap_score"`   // sum of gap scores in this provider
	Posture  int    `json:"posture_pct"` // 0-100
}

type Cell struct {
	Pass    int `json:"pass"`
	Partial int `json:"partial"`
	Fail    int `json:"fail"`
}

type Gap struct {
	ID          string `json:"id"`
	AccountID   string `json:"account_id"`
	AccountName string `json:"account_name"`
	Env         string `json:"env"`
	Provider    string `json:"provider"`
	Criticality string `json:"criticality"`
	Pillar      string `json:"pillar"`
	PillarLabel string `json:"pillar_label"`
	Status      string `json:"status"` // fail | partial
	Impact      int    `json:"impact"`
	Likelihood  int    `json:"likelihood"`
	Score       int    `json:"score"`
	Band        string `json:"band"`
	Standard    string `json:"standard"`
	RegisterRef string `json:"register_ref"`
	ControlType string `json:"control_type"`
	Remediation string `json:"remediation"`
}

type Result struct {
	Pillars   []PillarInfo               `json:"pillars"`
	Providers []ProviderRollup           `json:"providers"`
	Matrix    map[string]map[string]Cell `json:"matrix"` // matrix[pillar][provider]
	Gaps      []Gap                      `json:"gaps"`
	Accounts  int                        `json:"accounts"`
	TotalGaps int                        `json:"total_gaps"`
	WorstGap  *Gap                       `json:"worst_gap,omitempty"`
}

var remediations = map[string]string{
	model.PillarIAM:        "Scope roles to required actions/resources; deploy access analyzer and remove wildcard policies.",
	model.PillarMFA:        "Enforce phishing-resistant MFA (hardware keys) on all human and break-glass accounts.",
	model.PillarEncryption: "Enable provider KMS encryption with customer-managed keys; verify snapshot/backup encryption.",
	model.PillarLogging:    "Centralize audit/config logs to immutable storage with >=90d retention; alert on control-plane changes.",
	model.PillarBackup:     "Schedule automated backups and run documented restore drills; test RPO/RTO against BIA targets.",
	model.PillarNetwork:    "Segment environments/VLANs; default-deny east-west; remove 0.0.0.0 bindings on management ports.",
	model.PillarSecrets:    "Eliminate static credentials: vault-managed secrets with rotation; scan repos/IaC for leaked keys.",
}

func standardFor(provider, pillar string) string {
	switch provider {
	case "aws":
		return pillarMeta[pillar].Standard + " (AWS)"
	case "gcp":
		return pillarMeta[pillar].Standard + " (GCP)"
	case "azure":
		return pillarMeta[pillar].Standard + " (Azure)"
	default:
		return pillarMeta[pillar].Standard + " (On-Prem)"
	}
}

// Analyze computes the landscape rollup across all accounts.
func Analyze(accounts []model.CloudAccount) Result {
	res := Result{
		Pillars: PillarCatalog(),
		Matrix:  map[string]map[string]Cell{},
	}

	providers := map[string]*ProviderRollup{}
	for _, p := range []string{"aws", "gcp", "azure", "onprem"} {
		providers[p] = &ProviderRollup{Provider: p}
	}

	for _, p := range model.Pillars {
		res.Matrix[p] = map[string]Cell{}
		for _, prov := range []string{"aws", "gcp", "azure", "onprem"} {
			res.Matrix[p][prov] = Cell{}
		}
	}

	gapSeq := 0
	gaps := make([]Gap, 0)

	for _, acc := range accounts {
		pr := providers[acc.Provider]
		if pr == nil {
			continue
		}
		pr.Accounts++
		impact := risk.TierImpact(acc.Criticality)

		for _, pillar := range model.Pillars {
			status, ok := acc.Posture[pillar]
			if !ok {
				continue
			}
			cell := res.Matrix[pillar][acc.Provider]
			switch status {
			case "pass":
				pr.Pass++
				cell.Pass++
			case "partial":
				pr.Partial++
				cell.Partial++
				gapSeq++
				gaps = append(gaps, newGap(gapSeq, acc, pillar, status, impact))
				pr.GapScore += impact * 2
			case "fail":
				pr.Fail++
				cell.Fail++
				gapSeq++
				gaps = append(gaps, newGap(gapSeq, acc, pillar, status, impact))
				pr.GapScore += impact * 4
			}
			res.Matrix[pillar][acc.Provider] = cell
		}
	}

	// posture percentage per provider: 100% minus the gap share of the
	// maximum possible weighted score (impact 5 x likelihood 4 = 20 per pillar)
	for _, pr := range providers {
		denom := pr.Accounts * len(model.Pillars) * 20
		if denom == 0 {
			pr.Posture = 100
			continue
		}
		pr.Posture = clamp(100 - (pr.GapScore*100)/denom)
	}

	res.Accounts = len(accounts)
	res.TotalGaps = len(gaps)
	sort.SliceStable(gaps, func(i, j int) bool { return gaps[i].Score > gaps[j].Score })
	res.Gaps = gaps
	if len(gaps) > 0 {
		w := gaps[0]
		res.WorstGap = &w
	}

	for _, key := range []string{"aws", "gcp", "azure", "onprem"} {
		res.Providers = append(res.Providers, *providers[key])
	}
	return res
}

func newGap(seq int, acc model.CloudAccount, pillar, status string, impact int) Gap {
	l := 4
	if status == "partial" {
		l = 2
	}
	sc := risk.New(impact, l)
	meta := pillarMeta[pillar]
	return Gap{
		ID:        fmt.Sprintf("GAP-%04d", seq),
		AccountID: acc.ID, AccountName: acc.Name, Env: acc.Env,
		Provider: acc.Provider, Criticality: acc.Criticality,
		Pillar: pillar, PillarLabel: meta.Label, Status: status,
		Impact: impact, Likelihood: l, Score: sc.Score, Band: sc.Band,
		Standard: standardFor(acc.Provider, pillar), RegisterRef: meta.Register,
		ControlType: meta.ControlType, Remediation: remediations[pillar],
	}
}

func clamp(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
