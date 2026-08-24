// Package risk implements Company X's risk methodology
// (context/risk-methodology.md): Impact x Likelihood scoring, likelihood
// derivation from vulnerability signals, risk bands, 5x5 heat-map
// aggregation and the response-SLA clock.
package risk

import (
	"fmt"
	"sort"
	"time"

	"secops/core-api/internal/model"
)

// Score is the Impact x Likelihood result with its band.
type Score struct {
	Impact     int    `json:"impact"`
	Likelihood int    `json:"likelihood"`
	Score      int    `json:"score"`
	Band       string `json:"band"`
}

// TierImpact maps a BIA service tier to an Impact score (1-5).
func TierImpact(tier string) int {
	switch tier {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

// Likelihood derives Likelihood (1-5) from vulnerability signals per
// methodology section 4. Internet exposure adds +1 (capped at 5).
func Likelihood(exploitAvailable bool, epss, cvss float64, internetExposed bool) int {
	l := 1
	switch {
	case exploitAvailable && epss >= 0.5:
		l = 5
	case exploitAvailable && epss >= 0.3:
		l = 4
	case epss >= 0.3:
		l = 3
	case cvss >= 9.0:
		l = 3
	case cvss >= 7.0:
		l = 2
	}
	if internetExposed {
		if l++; l > 5 {
			l = 5
		}
	}
	return l
}

// BandOf maps a risk score (1-25) to a band.
func BandOf(score int) string {
	switch {
	case score >= 15:
		return "Critical"
	case score >= 10:
		return "High"
	case score >= 5:
		return "Medium"
	default:
		return "Low"
	}
}

// New scores Impact x Likelihood and assigns the band.
func New(impact, likelihood int) Score {
	if impact < 1 || impact > 5 || likelihood < 1 || likelihood > 5 {
		return Score{Impact: impact, Likelihood: likelihood, Score: 0, Band: "Invalid"}
	}
	s := impact * likelihood
	return Score{Impact: impact, Likelihood: likelihood, Score: s, Band: BandOf(s)}
}

// ApplyToVulns scores every vulnerability in place: Impact comes from the
// highest-tier affected service, Likelihood from vuln signals + exposure.
func ApplyToVulns(vulns []model.Vulnerability, services []model.Service) {
	idx := make(map[string]*model.Service, len(services))
	for i := range services {
		idx[services[i].ID] = &services[i]
	}
	for i := range vulns {
		v := &vulns[i]
		impact, exposed := 1, false
		for _, a := range v.AffectedServices {
			if t := TierImpact(a.Tier); t > impact {
				impact = t
			}
			if s, ok := idx[a.ServiceID]; ok && s.InternetExposed {
				exposed = true
			}
		}
		l := Likelihood(v.ExploitAvailable, v.EPSSScore, v.CVSSScore, exposed)
		sc := New(impact, l)
		v.RiskImpact, v.RiskLikelihood = sc.Impact, sc.Likelihood
		v.RiskScore, v.RiskBand = sc.Score, sc.Band
	}
}

func grid(pairs [][2]int) map[string]map[string]int {
	g := make(map[string]map[string]int, 5)
	for l := 1; l <= 5; l++ {
		row := make(map[string]int, 5)
		for i := 1; i <= 5; i++ {
			row[intToStr(i)] = 0
		}
		g[intToStr(l)] = row
	}
	for _, p := range pairs { // p[0]=impact, p[1]=likelihood
		if p[0] >= 1 && p[0] <= 5 && p[1] >= 1 && p[1] <= 5 {
			g[intToStr(p[1])][intToStr(p[0])]++
		}
	}
	return g
}

func intToStr(n int) string {
	return string(rune('0' + n))
}

// GridFromVulns builds the 5x5 heat map keyed grid["likelihood"]["impact"].
func GridFromVulns(vs []model.Vulnerability) map[string]map[string]int {
	pairs := make([][2]int, 0, len(vs))
	for _, v := range vs {
		pairs = append(pairs, [2]int{v.RiskImpact, v.RiskLikelihood})
	}
	return grid(pairs)
}

// GridFromFindings builds the heat map for static findings.
func GridFromFindings(fs []model.Finding) map[string]map[string]int {
	pairs := make([][2]int, 0, len(fs))
	for _, f := range fs {
		pairs = append(pairs, [2]int{f.Impact, f.Likelihood})
	}
	return grid(pairs)
}

// ---------- SLA clock ----------

// SLAHours per band, from methodology section 3. Low items are tracked on the
// normal cycle (no clock).
var SLAHours = map[string]int{"Critical": 48, "High": 168, "Medium": 720, "Low": 0}

type SLAState string

const (
	SLABreached  SLAState = "breached"
	SLADueSoon   SLAState = "due_soon"
	SLAOnTrack   SLAState = "on_track"
	SLATrackOnly SLAState = "track_only"
	SLAUnknown   SLAState = "unknown_date"
)

type SLAItem struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"` // vulnerability | finding | asset
	Title          string   `json:"title"`
	Band           string   `json:"band"`
	Score          int      `json:"score"`
	Discovered     string   `json:"discovered"`
	SLAHours       int      `json:"sla_hours"`
	DueAt          string   `json:"due_at,omitempty"`
	HoursRemaining float64  `json:"hours_remaining"`
	State          SLAState `json:"state"`
	RemediateIn    string   `json:"remediate_in"`
}

// parseDay parses RFC3339 or date-only timestamps used across seeds.
func parseDay(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// SLA computes the response-clock state of one item as of now.
func SLA(kind, id, title, band string, score int, discovered string, now time.Time) SLAItem {
	it := SLAItem{
		ID: id, Kind: kind, Title: title, Band: band, Score: score,
		Discovered: discovered, RemediateIn: "track on normal cycle",
	}
	hours, ok := SLAHours[band]
	if !ok || hours == 0 {
		it.State = SLATrackOnly
		it.HoursRemaining = -1
		return it
	}
	it.SLAHours = hours
	disc, valid := parseDay(discovered)
	if !valid {
		it.State = SLAUnknown
		it.HoursRemaining = -1
		return it
	}
	due := disc.Add(time.Duration(hours) * time.Hour)
	rem := due.Sub(now).Hours()
	it.DueAt = due.Format(time.RFC3339)
	it.HoursRemaining = rem
	switch {
	case rem <= 0:
		it.State = SLABreached
		it.RemediateIn = "OVERDUE"
	case rem <= 24:
		it.State = SLADueSoon
		it.RemediateIn = "less than 24h"
	default:
		it.State = SLAOnTrack
		it.RemediateIn = fmtRemaining(rem)
	}
	return it
}

func fmtRemaining(h float64) string {
	if h >= 48 {
		return fmt.Sprintf("%dd", int(h/24))
	}
	return fmt.Sprintf("%.0fh", h)
}

// VulnSLAs computes SLA states for all scored vulnerabilities, sorted by
// severity of state then score.
func VulnSLAs(vulns []model.Vulnerability, now time.Time) []SLAItem {
	items := make([]SLAItem, 0, len(vulns))
	for _, v := range vulns {
		items = append(items, SLA("vulnerability", v.CVEID, v.CVEID+" on "+joinServices(v), v.RiskBand, v.RiskScore, v.Discovered, now))
	}
	sortSLA(items)
	return items
}

// FindingSLAs computes SLA states for findings.
func FindingSLAs(fs []model.Finding, now time.Time) []SLAItem {
	items := make([]SLAItem, 0, len(fs))
	for _, f := range fs {
		band := BandOf(f.Impact * f.Likelihood)
		items = append(items, SLA("finding", f.ID, f.Description, band, f.Impact*f.Likelihood, f.Discovered, now))
	}
	sortSLA(items)
	return items
}

func joinServices(v model.Vulnerability) string {
	names := ""
	for i, a := range v.AffectedServices {
		if i > 0 {
			names += ", "
		}
		names += a.ServiceName
	}
	return names
}

var stateRank = map[SLAState]int{SLABreached: 0, SLADueSoon: 1, SLAUnknown: 2, SLAOnTrack: 3, SLATrackOnly: 4}

func sortSLA(items []SLAItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if stateRank[items[i].State] != stateRank[items[j].State] {
			return stateRank[items[i].State] < stateRank[items[j].State]
		}
		return items[i].Score > items[j].Score
	})
}
