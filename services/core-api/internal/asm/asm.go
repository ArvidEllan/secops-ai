// Package asm implements the Attack Surface Management engine:
// exposure scoring for websites, API endpoints and IP assets using the org
// risk matrix (Impact x Likelihood, context/risk-methodology.md section 7),
// security-header and TLS grading, port-policy checks, portfolio rollups,
// surface scans and drift diffs.
package asm

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"secops/core-api/internal/model"
	"secops/core-api/internal/risk"
)

// Issue is one scored exposure signal.
type Issue struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Weight int    `json:"weight"` // likelihood contribution
}

// ScanSink persists scan records.
type ScanSink interface {
	AppendScan(rec model.ScanRecord) error
}

type Engine struct {
	services  []model.Service
	websites  []model.Website
	endpoints []model.Endpoint
	ips       []model.IPAsset
	events    []model.AttackEvent
	sink      ScanSink
	now       func() time.Time
}

func New(services []model.Service, websites []model.Website, endpoints []model.Endpoint,
	ips []model.IPAsset, events []model.AttackEvent, sink ScanSink) *Engine {
	return &Engine{
		services: services, websites: websites, endpoints: endpoints,
		ips: ips, events: events, sink: sink,
		now: func() time.Time { return time.Now().UTC() },
	}
}

// SetNow overrides the clock (tests only).
func (e *Engine) SetNow(f func() time.Time) { e.now = f }

func (e *Engine) service(id string) *model.Service {
	for i := range e.services {
		if e.services[i].ID == id {
			return &e.services[i]
		}
	}
	return nil
}

// tierImpactOf returns the max tier impact across the given services.
func (e *Engine) tierImpactOf(ids []string) (int, bool) {
	impact, any := 1, false
	for _, id := range ids {
		if s := e.service(id); s != nil {
			any = true
			if t := risk.TierImpact(s.Tier); t > impact {
				impact = t
			}
		}
	}
	return impact, any
}

// activelyTargeted reports whether a critical/high attack event targeted the
// asset within the last 30 days (methodology: actively exploited -> higher
// likelihood). Exploit attempts that were ALLOWED through weigh heaviest.
func (e *Engine) activelyTargeted(asset string) (*model.AttackEvent, bool) {
	cutoff := e.now().Add(-30 * 24 * time.Hour)
	var worst *model.AttackEvent
	for i := range e.events {
		ev := &e.events[i]
		if ev.Asset != asset || (ev.Severity != "critical" && ev.Severity != "high") {
			continue
		}
		ts, ok := parseDay(ev.Timestamp)
		if !ok || ts.Before(cutoff) {
			continue
		}
		if worst == nil || targetWeight(ev) > targetWeight(worst) {
			worst = ev
		}
	}
	return worst, worst != nil
}

// targetWeight converts live attack telemetry into a likelihood contribution:
// critical + allowed = 3 (active exploitation), critical blocked = 2,
// high severity = 1.
func targetWeight(ev *model.AttackEvent) int {
	switch {
	case ev.Severity == "critical" && ev.Action == "allowed":
		return 3
	case ev.Severity == "critical":
		return 2
	default:
		return 1
	}
}

func parseDay(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func capLikelihood(l int) int {
	if l < 1 {
		l = 1
	}
	if l > 5 {
		l = 5
	}
	return l
}

func sumWeights(issues []Issue) int {
	sum := 0
	for _, i := range issues {
		sum += i.Weight
	}
	return sum
}

// ---------- graders ----------

var tlsMinVersionRank = map[string]int{
	"TLSv1":   0,
	"TLSv1.0": 0,
	"TLSv1.1": 1,
	"TLSv1.2": 2,
	"TLSv1.3": 3,
}

// GradeTLS scores certificate validity and protocol hygiene.
// Returns grade A-F, issues, and days remaining (negative when expired).
func GradeTLS(t model.TLSInfo, now time.Time) (string, []Issue, float64) {
	issues := make([]Issue, 0)
	days := -1000000.0
	if exp, ok := parseDay(t.Expires); ok {
		days = exp.Sub(now).Hours() / 24
	}
	score := 90
	switch {
	case days < 0:
		score -= 100
		issues = append(issues, Issue{"cert_expired", fmt.Sprintf("certificate expired %.0f days ago (%s)", -days, t.Expires), 2})
	case days <= 14:
		score -= 35
		issues = append(issues, Issue{"cert_expiring", fmt.Sprintf("certificate expires in %.0f days (%s)", days, t.Expires), 2})
	case days <= 30:
		score -= 15
		issues = append(issues, Issue{"cert_renewal_due", fmt.Sprintf("certificate expires in %.0f days", days), 1})
	}
	rank, known := tlsMinVersionRank[t.MinVersion]
	switch {
	case !known:
		score = 60
	case rank <= 0:
		score -= 40
		issues = append(issues, Issue{"tls10_allowed", "TLSv1.0/1.0-era minimum protocol accepted", 2})
	case rank == 1:
		score -= 25
		issues = append(issues, Issue{"tls11_allowed", "TLSv1.1 still accepted as minimum", 1})
	case rank == 2:
		score -= 5
	default: // TLSv1.3
		score += 5
	}
	for _, p := range t.Protocols {
		lp := strings.ToLower(p)
		if strings.HasPrefix(lp, "tlsv1") && !strings.Contains(lp, ".") { // "TLSv1" legacy label
			issues = append(issues, Issue{"legacy_protocol_offered", "protocol " + p + " offered", 1})
			score -= 15
			break
		}
	}
	if score < 0 {
		score = 0
	}
	grade := gradeFromScore(score)
	return grade, issues, days
}

func gradeFromScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

type headerRule struct {
	key    string
	label  string
	weight int
}

var headerRules = []headerRule{
	{"strict_transport_security", "Strict-Transport-Security", 20},
	{"content_security_policy", "Content-Security-Policy", 25},
	{"x_content_type_options", "X-Content-Type-Options", 15},
	{"x_frame_options", "X-Frame-Options", 10},
	{"referrer_policy", "Referrer-Policy", 15},
	{"permissions_policy", "Permissions-Policy", 10},
}

// HeaderScore grades recorded HTTP response headers against an OWASP-style
// secure-header baseline. Returns score 0-100 and missing header names.
func HeaderScore(h model.HeadersInfo) (int, []string) {
	values := map[string]string{
		"strict_transport_security": h.StrictTransportSecurity,
		"content_security_policy":   h.ContentSecurityPolicy,
		"x_content_type_options":    h.XContentTypeOptions,
		"x_frame_options":           h.XFrameOptions,
		"referrer_policy":           h.ReferrerPolicy,
		"permissions_policy":        h.PermissionsPolicy,
	}
	score, missing := 0, make([]string, 0)
	for _, r := range headerRules {
		if strings.TrimSpace(values[r.key]) != "" {
			score += r.weight
		} else {
			missing = append(missing, r.label)
		}
	}
	if len(missing) == 0 {
		score += 5 // full baseline bonus
	}
	if score > 100 {
		score = 100
	}
	return score, missing
}

// riskyPortClass classifies internet-reachable ports that should never be
// exposed. Returns ("management"|"data"|"legacy", weight) or empty.
func riskyPortClass(port int) (string, int, bool) {
	mgmt := map[int]bool{22: true, 23: true, 3389: true, 5900: true, 9090: true, 3000: true}
	data := map[int]bool{1433: true, 3306: true, 5432: true, 6379: true, 9092: true, 9200: true, 27017: true, 11211: true}
	legacy := map[int]bool{21: true, 445: true, 139: true}
	switch {
	case mgmt[port]:
		return "management", 2, true
	case data[port]:
		return "data-store", 2, true
	case legacy[port]:
		return "legacy-service", 1, true
	}
	return "", 0, false
}

// ---------- exposure scoring ----------

// WebsiteExposure is a website plus its computed posture.
type WebsiteExposure struct {
	model.Website
	TLSGrade       string     `json:"tls_grade"`
	CertDaysLeft   float64    `json:"cert_days_left"`
	HeaderScore    int        `json:"header_score"`
	MissingHeaders []string   `json:"missing_headers"`
	Issues         []Issue    `json:"issues"`
	Risk           risk.Score `json:"risk"`
	EventPressure  string     `json:"event_pressure,omitempty"` // recent attack telemetry summary
}

// WebsiteExposure scores one website per methodology section 7.
func (e *Engine) WebsiteExposure(w model.Website) WebsiteExposure {
	issues := make([]Issue, 0)

	grade, tlsIssues, days := GradeTLS(w.TLS, e.now())
	issues = append(issues, tlsIssues...)

	hscore, missing := HeaderScore(w.Headers)
	if hscore < 50 {
		issues = append(issues, Issue{"weak_header_baseline", fmt.Sprintf("header score %d/100; missing %s", hscore, strings.Join(missing, ", ")), 2})
	} else if hscore < 80 {
		issues = append(issues, Issue{"partial_header_baseline", fmt.Sprintf("header score %d/100; missing %s", hscore, strings.Join(missing, ", ")), 1})
	}
	if w.WAF == "none" {
		issues = append(issues, Issue{"no_waf", "site has no web application firewall in front of it", 1})
	}
	if w.AdminPanel {
		issues = append(issues, Issue{"admin_panel_internet_exposed", "admin/login panel reachable from the internet", 1})
	}
	if w.AuthType == "none" {
		issues = append(issues, Issue{"unauthenticated_site", "site content served without any authentication layer", 1})
	}
	if ev, targeted := e.activelyTargeted(w.Domain); targeted {
		issues = append(issues, Issue{"actively_targeted",
			fmt.Sprintf("%d %s-severity %s events (%s) in the last 30 days", ev.Count, ev.Severity, ev.Type, ev.Action),
			targetWeight(ev)})
	}

	impact, _ := e.tierImpactOf(w.ServiceIDs)
	l := capLikelihood(1 + sumWeights(issues))
	sc := risk.New(impact, l)

	wx := WebsiteExposure{
		Website: w, TLSGrade: grade, CertDaysLeft: round1(days),
		HeaderScore: hscore, MissingHeaders: missing, Issues: issues, Risk: sc,
	}
	if ev, targeted := e.activelyTargeted(w.Domain); targeted {
		wx.EventPressure = fmt.Sprintf("%s: %d events/30d (%s)", ev.Type, ev.Count, ev.Severity)
	}
	return wx
}

// EndpointExposure is an endpoint plus its computed posture.
type EndpointExposure struct {
	model.Endpoint
	ServiceName string     `json:"service_name"`
	Tier        string     `json:"tier"`
	Issues      []Issue    `json:"issues"`
	Risk        risk.Score `json:"risk"`
}

// EndpointExposure scores one API endpoint.
func (e *Engine) EndpointExposure(ep model.Endpoint) EndpointExposure {
	issues := make([]Issue, 0)
	if ep.InternetExposed && ep.Auth == "none" {
		issues = append(issues, Issue{"unauthenticated_endpoint", "internet-reachable endpoint with no authentication", 2})
	}
	if !ep.RateLimited {
		issues = append(issues, Issue{"no_rate_limit", "endpoint has no rate limiting (brute-force / DoS amplification)", 1})
	}
	if ep.InputValidation == "none" {
		issues = append(issues, Issue{"no_input_validation", "endpoint accepts unvalidated input (injection / mass-assignment risk)", 1})
	} else if ep.InputValidation == "basic" {
		issues = append(issues, Issue{"basic_input_validation", "only basic input validation in place", 0})
	}
	if ep.HandlesPII && ep.Auth == "none" {
		issues = append(issues, Issue{"pii_without_auth", "PII returned without authentication", 2})
	}

	impact := 1
	name, tier := "", ""
	if s := e.service(ep.ServiceID); s != nil {
		impact = risk.TierImpact(s.Tier)
		name, tier = s.Name, s.Tier
	}
	// PII raises impact regardless of tier (methodology: mass PII breach = critical).
	if ep.HandlesPII && impact < 4 {
		impact = 4
		issues = append(issues, Issue{"impact_raised_pii", "impact floor raised to 4 because the endpoint handles PII", 0})
	}
	l := capLikelihood(1 + sumWeights(issues))
	return EndpointExposure{
		Endpoint: ep, ServiceName: name, Tier: tier,
		Issues: issues, Risk: risk.New(impact, l),
	}
}

// IPExposure is an IP asset plus its computed posture.
type IPExposure struct {
	model.IPAsset
	ServiceName   string     `json:"service_name,omitempty"`
	Tier          string     `json:"tier,omitempty"`
	Issues        []Issue    `json:"issues"`
	Risk          risk.Score `json:"risk"`
	EventPressure string     `json:"event_pressure,omitempty"`
}

// IPExposure scores one IP asset against the port policy.
func (e *Engine) IPExposure(ip model.IPAsset) IPExposure {
	issues := make([]Issue, 0)
	if ip.InternetExposed {
		for _, p := range ip.OpenPorts {
			if p.Binding != "0.0.0.0" && p.Binding != "::" {
				continue // not externally bound
			}
			if class, w, risky := riskyPortClass(p.Port); risky {
				issues = append(issues, Issue{"risky_port_" + class,
					fmt.Sprintf("port %d/%s (%s) open to 0.0.0.0", p.Port, p.Proto, p.Purpose), w})
			}
			if strings.Contains(p.Banner, "OpenSSH_7.") || strings.Contains(p.Banner, "OpenSSH_6.") ||
				strings.Contains(p.Banner, "vsftpd 2.") || strings.Contains(p.Banner, "nginx/1.1") {
				issues = append(issues, Issue{"outdated_banner",
					fmt.Sprintf("outdated software banner on port %d: '%s'", p.Port, p.Banner), 1})
			}
		}
	}
	if ev, targeted := e.activelyTargeted(ip.IP); targeted {
		issues = append(issues, Issue{"actively_targeted",
			fmt.Sprintf("%d %s-severity %s events (%s) in the last 30 days", ev.Count, ev.Severity, ev.Type, ev.Action),
			targetWeight(ev)})
	}

	// Unmapped internet-facing assets are scored conservatively: unknown
	// ownership means unknown blast radius, so impact defaults to Medium (3).
	impact := 3
	name, tier := "", ""
	if s := e.service(ip.ServiceID); s != nil {
		impact = risk.TierImpact(s.Tier)
		name, tier = s.Name, s.Tier
	}
	l := capLikelihood(1 + sumWeights(issues))
	ix := IPExposure{IPAsset: ip, ServiceName: name, Tier: tier, Issues: issues, Risk: risk.New(impact, l)}
	if ev, targeted := e.activelyTargeted(ip.IP); targeted {
		ix.EventPressure = fmt.Sprintf("%s: %d events/30d (%s)", ev.Type, ev.Count, ev.Severity)
	}
	return ix
}

// ---------- collections & portfolio ----------

func sortExposures[T any](items []T, get func(T) risk.Score) {
	sort.SliceStable(items, func(i, j int) bool { return get(items[i]).Score > get(items[j]).Score })
}

// Websites returns all website exposures sorted by risk desc.
func (e *Engine) Websites() []WebsiteExposure {
	out := make([]WebsiteExposure, 0, len(e.websites))
	for _, w := range e.websites {
		out = append(out, e.WebsiteExposure(w))
	}
	sortExposures(out, func(x WebsiteExposure) risk.Score { return x.Risk })
	return out
}

// Endpoints returns all endpoint exposures sorted by risk desc.
func (e *Engine) Endpoints() []EndpointExposure {
	out := make([]EndpointExposure, 0, len(e.endpoints))
	for _, ep := range e.endpoints {
		out = append(out, e.EndpointExposure(ep))
	}
	sortExposures(out, func(x EndpointExposure) risk.Score { return x.Risk })
	return out
}

// IPs returns all IP exposures sorted by risk desc.
func (e *Engine) IPs() []IPExposure {
	out := make([]IPExposure, 0, len(e.ips))
	for _, ip := range e.ips {
		out = append(out, e.IPExposure(ip))
	}
	sortExposures(out, func(x IPExposure) risk.Score { return x.Risk })
	return out
}

// TopRisk is a cross-asset entry used in portfolio rollups and exec summaries.
type TopRisk struct {
	Asset      string `json:"asset"`
	AssetType  string `json:"asset_type"`
	Score      int    `json:"score"`
	Band       string `json:"band"`
	Impact     int    `json:"impact"`
	Likelihood int    `json:"likelihood"`
	TopIssue   string `json:"top_issue"`
}

// Portfolio aggregates exposure across all asset classes.
type Portfolio struct {
	Index          float64        `json:"exposure_index"` // 0-100
	TotalAssets    int            `json:"total_assets"`
	ByBand         map[string]int `json:"by_band"`
	WebsitesCount  int            `json:"websites"`
	EndpointsCount int            `json:"endpoints"`
	IPsCount       int            `json:"ips"`
	TopRisks       []TopRisk      `json:"top_risks"`
	CriticalIssues map[string]int `json:"issue_frequency"`
}

// Portfolio rolls up every exposure into a single index plus rankings.
func (e *Engine) Portfolio() Portfolio {
	ws := e.Websites()
	eps := e.Endpoints()
	ipx := e.IPs()

	type scored struct {
		asset, typ, topIssue string
		sc                   risk.Score
	}
	all := make([]scored, 0, len(ws)+len(eps)+len(ipx))
	addIssues := func(asset, typ string, issues []Issue, sc risk.Score) {
		top := ""
		best := -1
		for _, i := range issues {
			if i.Weight > best {
				best, top = i.Weight, i.Code+": "+i.Detail
			}
		}
		all = append(all, scored{asset, typ, top, sc})
	}

	bands := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
	freq := map[string]int{}
	totalScore, n := 0, 0

	for _, w := range ws {
		addIssues(w.Domain, "website", w.Issues, w.Risk)
		bands[w.Risk.Band]++
		totalScore += w.Risk.Score
		n++
		for _, i := range w.Issues {
			freq[i.Code]++
		}
	}
	for _, ep := range eps {
		addIssues(ep.Method+" "+ep.Path, "endpoint", ep.Issues, ep.Risk)
		bands[ep.Risk.Band]++
		totalScore += ep.Risk.Score
		n++
		for _, i := range ep.Issues {
			freq[i.Code]++
		}
	}
	for _, ip := range ipx {
		addIssues(ip.IP, "ip", ip.Issues, ip.Risk)
		bands[ip.Risk.Band]++
		totalScore += ip.Risk.Score
		n++
		for _, i := range ip.Issues {
			freq[i.Code]++
		}
	}

	index := 0.0
	if n > 0 {
		index = float64(int(1000*(float64(totalScore)/float64(n))/25.0)) / 10.0
	}

	sort.SliceStable(all, func(i, j int) bool { return all[i].sc.Score > all[j].sc.Score })
	topN := all
	if len(topN) > 5 {
		topN = topN[:5]
	}
	tops := make([]TopRisk, 0, len(topN))
	for _, t := range topN {
		tops = append(tops, TopRisk{Asset: t.asset, AssetType: t.typ, Score: t.sc.Score,
			Band: t.sc.Band, Impact: t.sc.Impact, Likelihood: t.sc.Likelihood, TopIssue: t.topIssue})
	}

	return Portfolio{
		Index: index, TotalAssets: n, ByBand: bands,
		WebsitesCount: len(ws), EndpointsCount: len(eps), IPsCount: len(ipx),
		TopRisks: tops, CriticalIssues: freq,
	}
}

// ---------- scans & drift ----------

// RunScan executes a full passive surface assessment over all known assets,
// persists it via the sink and returns the record.
func (e *Engine) RunScan(trigger string) (model.ScanRecord, error) {
	start := time.Now()
	rec := model.ScanRecord{
		ID:        fmt.Sprintf("SCAN-%s", start.UTC().Format("20060102T150405")),
		Timestamp: start.UTC().Format(time.RFC3339),
		Trigger:   trigger,
		Type:      "surface-scan",
		Issues:    make([]model.ScanIssue, 0),
	}

	push := func(asset, typ, code, detail string, weight int) {
		if weight > 0 {
			rec.Issues = append(rec.Issues, model.ScanIssue{Asset: asset, AssetType: typ, Code: code, Detail: detail, Weight: weight})
		}
	}
	for _, w := range e.websites {
		exp := e.WebsiteExposure(w)
		rec.AssetsScanned++
		for _, i := range exp.Issues {
			push(w.Domain, "website", i.Code, i.Detail, i.Weight)
		}
	}
	for _, ep := range e.endpoints {
		exp := e.EndpointExposure(ep)
		rec.AssetsScanned++
		for _, i := range exp.Issues {
			push(ep.Method+" "+ep.Path, "endpoint", i.Code, i.Detail, i.Weight)
		}
	}
	for _, ip := range e.ips {
		exp := e.IPExposure(ip)
		rec.AssetsScanned++
		for _, i := range exp.Issues {
			push(ip.IP, "ip", i.Code, i.Detail, i.Weight)
		}
	}
	rec.IssuesFound = len(rec.Issues)
	rec.DurationMS = time.Since(start).Milliseconds()

	if e.sink != nil {
		if err := e.sink.AppendScan(rec); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// Diff compares the two most recent scans and reports new/resolved issues.
type Diff struct {
	LatestTimestamp   string            `json:"latest_timestamp"`
	PreviousTimestamp string            `json:"previous_timestamp,omitempty"`
	New               []model.ScanIssue `json:"new_issues"`
	Resolved          []model.ScanIssue `json:"resolved_issues"`
	NewCritical       []model.ScanIssue `json:"new_critical"` // weight >= 2
	Summary           string            `json:"summary"`
	HasDrift          bool              `json:"has_drift"`
}

func issueKey(i model.ScanIssue) string {
	return i.AssetType + "|" + i.Asset + "|" + i.Code + "|" + i.Detail
}

// Diff computes drift between the latest two scans from the store reader.
func ComputeDiff(scans []model.ScanRecord) Diff {
	if len(scans) < 2 {
		return Diff{Summary: "need at least two scans to diff"}
	}
	latest := scans[len(scans)-1]
	prev := scans[len(scans)-2]
	newSet := map[string]model.ScanIssue{}
	prevSet := map[string]bool{}
	for _, i := range prev.Issues {
		prevSet[issueKey(i)] = true
	}
	newIssues, crit := make([]model.ScanIssue, 0), make([]model.ScanIssue, 0)
	for _, i := range latest.Issues {
		k := issueKey(i)
		newSet[k] = i
		if !prevSet[k] {
			newIssues = append(newIssues, i)
			if i.Weight >= 2 {
				crit = append(crit, i)
			}
		}
	}
	resolved := make([]model.ScanIssue, 0)
	for _, i := range prev.Issues {
		if _, stillOpen := newSet[issueKey(i)]; !stillOpen {
			resolved = append(resolved, i)
		}
	}
	d := Diff{
		LatestTimestamp: latest.Timestamp, PreviousTimestamp: prev.Timestamp,
		New: newIssues, Resolved: resolved, NewCritical: crit,
		HasDrift: len(newIssues) > 0 || len(resolved) > 0,
	}
	d.Summary = fmt.Sprintf("%d new / %d resolved issues since %s", len(newIssues), len(resolved), prev.Timestamp)
	return d
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
