// Package catalog loads the service/BIA catalog and implements dependency
// analysis: RTO/RPO anomaly detection, the serverless protection-coverage
// audit and inventory completeness gaps.
package catalog

import (
	"fmt"

	"secops/core-api/internal/model"
)

// Anomalies applies the RTO/RPO anomaly rules from risk-methodology section 6.
func Anomalies(services []model.Service) []model.Anomaly {
	index := make(map[string]*model.Service, len(services))
	for i := range services {
		index[services[i].ID] = &services[i]
	}
	out := make([]model.Anomaly, 0)
	for i := range services {
		s := &services[i]
		for _, depID := range s.Dependencies {
			dep, ok := index[depID]
			if !ok {
				continue
			}
			// Rule 1: upstream dependency has a LONGER RTO than the downstream service relying on it.
			if dep.RTOHours > s.RTOHours {
				out = append(out, model.Anomaly{
					Rule: "upstream_rto_longer_than_downstream", Severity: "high",
					Service: s.ID, ServiceRTO: s.RTOHours,
					Dependency: dep.ID, DependencyRTO: dep.RTOHours,
					Message: fmt.Sprintf("%s (RTO %.5g h) depends on %s (RTO %.5g h) - dependency cannot recover in time.",
						s.ID, s.RTOHours, dep.ID, dep.RTOHours),
				})
			}
			// Rule 2: a Critical service depends on a non-critical service with a longer RTO.
			if s.Tier == "critical" && dep.Tier != "critical" && dep.RTOHours > s.RTOHours {
				out = append(out, model.Anomaly{
					Rule: "critical_depends_on_slower_noncritical", Severity: "critical",
					Service: s.ID, ServiceRTO: s.RTOHours,
					Dependency: dep.ID, DependencyRTO: dep.RTOHours,
					Message: fmt.Sprintf("Critical service %s depends on non-critical %s with a longer RTO.", s.ID, dep.ID),
				})
			}
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ProtectionAudit implements the serverless protection-coverage audit.
func ProtectionAudit(services []model.Service, protectedIDs []string) model.ProtectionAudit {
	rows := make([]model.ProtectionRow, 0)
	for _, s := range services {
		if s.Type != "serverless" {
			continue
		}
		rows = append(rows, model.ProtectionRow{
			Service: s.ID, OwningPod: s.OwningPod, Tier: s.Tier,
			Protected: contains(protectedIDs, s.ID),
		})
	}
	total := len(rows)
	protected := 0
	unprotected := make([]model.ProtectionRow, 0)
	for _, r := range rows {
		if r.Protected {
			protected++
		} else {
			unprotected = append(unprotected, r)
		}
	}
	coverage := 0.0
	if total > 0 {
		coverage = float64(int(1000.0*float64(protected)/float64(total))) / 10.0
	}
	return model.ProtectionAudit{
		Total: total, Protected: protected, Unprotected: total - protected,
		CoveragePercent: coverage, Services: rows, UnprotectedList: unprotected,
	}
}

// InventoryGaps reports completeness problems an attacker could hide in:
// services without owners/tiers/RTOs, endpoints without auth classification,
// assets not mapped to services and websites without backing services.
func InventoryGaps(services []model.Service, endpoints []model.Endpoint, websites []model.Website, ips []model.IPAsset) []model.Gap {
	gaps := make([]model.Gap, 0)
	for _, s := range services {
		if s.OwningPod == "" {
			gaps = append(gaps, model.Gap{Kind: "missing_owner", ID: s.ID, Detail: "service has no owning pod"})
		}
		if s.Tier == "" {
			gaps = append(gaps, model.Gap{Kind: "missing_tier", ID: s.ID, Detail: "service has no BIA tier; impact defaults to 1"})
		}
		if s.RTOHours <= 0 {
			gaps = append(gaps, model.Gap{Kind: "missing_rto", ID: s.ID, Detail: "service has no recovery objective"})
		}
	}
	for _, e := range endpoints {
		if e.Auth == "" || e.Auth == "unknown" {
			gaps = append(gaps, model.Gap{Kind: "incomplete_endpoint", ID: e.ID,
				Detail: fmt.Sprintf("%s %s has no auth classification", e.Method, e.Path)})
		}
	}
	for _, ip := range ips {
		if ip.ServiceID == "" {
			gaps = append(gaps, model.Gap{Kind: "unmapped_asset", ID: ip.IP,
				Detail: fmt.Sprintf("IP asset '%s' (%s) is not mapped to any service", ip.Name, ip.Type)})
		}
	}
	for _, w := range websites {
		if len(w.ServiceIDs) == 0 {
			gaps = append(gaps, model.Gap{Kind: "orphan_website", ID: w.Domain,
				Detail: "website is not mapped to a backing service"})
		}
	}
	return gaps
}
