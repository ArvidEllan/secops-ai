// Package cti implements the cyber threat-intelligence weekly check:
// it fetches CISA KEV additions and NVD publications for a time window,
// then matches every advisory against the internal SaaS application
// inventory (data/seed/saas-apps.json) to confirm which apps are affected.
//
// Scoring follows context/risk-methodology.md section 9: Impact from the
// matched app's criticality tier; Likelihood 5 when listed as actively
// exploited (KEV), else derived from CVSS.
package cti

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"secops/core-api/internal/model"
	"secops/core-api/internal/risk"
)

const (
	CISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	NVD2URL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

type SourceStatus struct {
	Name              string `json:"name"`
	OK                bool   `json:"ok"`
	EntriesConsidered int    `json:"entries_considered"`
	Note              string `json:"note"`
}

type Entry struct {
	CVEID          string  `json:"cve_id"`
	Source         string  `json:"source"` // cisa_kev | nvd
	Title          string  `json:"title"`
	Description    string  `json:"description"`
	VendorProject  string  `json:"vendor_project"`
	Product        string  `json:"product"`
	KnownExploited bool    `json:"known_exploited"`
	RansomwareUse  string  `json:"ransomware_use,omitempty"` // Known | Unknown
	DateAdded      string  `json:"date_added"`
	DueDate        string  `json:"due_date,omitempty"`
	CVSS           float64 `json:"cvss"`
	VersionHint    string  `json:"version_hint,omitempty"`
	RequiredAction string  `json:"required_action,omitempty"`
}

type Bulletin struct {
	GeneratedAt string         `json:"generated_at"`
	Trigger     string         `json:"trigger"` // scheduled | manual | demo
	WindowDays  int            `json:"window_days"`
	Sources     []SourceStatus `json:"sources"`
	Entries     []Entry        `json:"entries"`
}

type AppRef struct {
	AppID         string `json:"app_id"`
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	Env           string `json:"env"`
	Version       string `json:"version,omitempty"`
	Tier          string `json:"tier"`
	Squad         string `json:"owning_squad"`
	BusinessOwner string `json:"business_owner"`
}

type Match struct {
	Entry      Entry    `json:"advisory"`
	Status     string   `json:"status"`     // confirmed | possible
	Confidence string   `json:"confidence"` // high | medium | low
	Reason     string   `json:"reason"`
	Apps       []AppRef `json:"affected_apps"`
	Impact     int      `json:"impact"`
	Likelihood int      `json:"likelihood"`
	Score      int      `json:"score"`
	Band       string   `json:"band"`
}

type Snapshot struct {
	Bulletin Bulletin `json:"bulletin"`
	Matches  []Match  `json:"matches"`
	Stats    struct {
		AppsChecked     int `json:"apps_checked"`
		Advisories      int `json:"advisories"`
		TotalMatches    int `json:"total_matches"`
		Confirmed       int `json:"confirmed_matches"`
		Possible        int `json:"possible_matches"`
		CriticalMatches int `json:"critical_matches"`
	} `json:"stats"`
	FallbackUsed bool `json:"fallback_used"` // true when live fetch failed and the bundled sample was used
}

// ---------- fetchers ----------

func httpClient() *http.Client { return &http.Client{Timeout: 15 * time.Second} }

// FetchCISA pulls the KEV catalog and returns entries added within the window.
func FetchCISA(ctx context.Context, windowDays int) ([]Entry, SourceStatus) {
	st := SourceStatus{Name: "cisa_kev"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, CISAKEVURL, nil)
	if err != nil {
		st.Note = err.Error()
		return nil, st
	}
	res, err := httpClient().Do(req)
	if err != nil {
		st.Note = "fetch failed: " + err.Error()
		return nil, st
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		st.Note = fmt.Sprintf("HTTP %d from KEV feed", res.StatusCode)
		return nil, st
	}
	var feed struct {
		CatalogVersion  string `json:"catalogVersion"`
		Count           int    `json:"count"`
		Vulnerabilities []struct {
			CVEID            string `json:"cveID"`
			VendorProject    string `json:"vendorProject"`
			Product          string `json:"product"`
			Name             string `json:"vulnerabilityName"`
			DateAdded        string `json:"dateAdded"`
			ShortDescription string `json:"shortDescription"`
			RequiredAction   string `json:"requiredAction"`
			DueDate          string `json:"dueDate"`
			RansomwareUse    string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 20<<20))
	if err := json.Unmarshal(body, &feed); err != nil {
		st.Note = "parse failed: " + err.Error()
		return nil, st
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -windowDays)
	out := make([]Entry, 0)
	for _, v := range feed.Vulnerabilities {
		added, parseErr := time.Parse("2006-01-02", v.DateAdded)
		if windowDays > 0 && parseErr == nil && added.Before(cutoff) {
			continue // older addition: counted in the full catalog only
		}
		rw := "Unknown"
		if v.RansomwareUse == "Known" {
			rw = "Known"
		}
		out = append(out, Entry{
			CVEID: v.CVEID, Source: "cisa_kev", Title: v.Name,
			Description:   v.ShortDescription,
			VendorProject: v.VendorProject, Product: v.Product,
			KnownExploited: true,
			RansomwareUse:  rw,
			DateAdded:      v.DateAdded,
			DueDate:        v.DueDate, RequiredAction: v.RequiredAction,
		})
	}
	st.OK = true
	st.EntriesConsidered = len(out)
	st.Note = fmt.Sprintf("KEV catalog %s: %d total, %d added in last %dd", feed.CatalogVersion, feed.Count, len(out), windowDays)
	return out, st
}

// FetchNVD pulls CVEs published within the window via the 2.0 REST API.
func FetchNVD(ctx context.Context, apiKey string, windowDays int) ([]Entry, SourceStatus) {
	st := SourceStatus{Name: "nvd"}
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -windowDays)
	url := fmt.Sprintf("%s?pubStartDate=%s&pubEndDate=%s&resultsPerPage=200",
		NVD2URL, start.Format("2006-01-02T15:04:05.000"), end.Format("2006-01-02T15:04:05.000"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		st.Note = err.Error()
		return nil, st
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}
	res, err := httpClient().Do(req)
	if err != nil {
		st.Note = "fetch failed: " + err.Error()
		return nil, st
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		st.Note = fmt.Sprintf("HTTP %d from NVD API (rate limits apply without an apiKey)", res.StatusCode)
		return nil, st
	}
	var feed struct {
		TotalResults    int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Published string `json:"published"`
				Metrics   struct {
					CVSSMetricV31 []struct {
						CVSSData struct{ BaseScore float64 } `json:"cvssData"`
					} `json:"cvssMetricV31"`
					CVSSMetricV30 []struct {
						CVSSData struct{ BaseScore float64 } `json:"cvssData"`
					} `json:"cvssMetricV30"`
				} `json:"metrics"`
				Configurations []struct {
					Nodes []struct {
						CpeMatch []struct {
							Criteria            string `json:"criteria"`
							VersionEndExcluding string `json:"versionEndExcluding,omitempty"`
							VersionEndIncluding string `json:"versionEndIncluding,omitempty"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 40<<20))
	if err := json.Unmarshal(body, &feed); err != nil {
		st.Note = "parse failed: " + err.Error()
		return nil, st
	}
	out := make([]Entry, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		e := Entry{
			CVEID: v.CVE.ID, Source: "nvd",
			Description: firstEnglish(v.CVE.Descriptions),
			DateAdded:   v.CVE.Published,
		}
		for _, m := range append(v.CVE.Metrics.CVSSMetricV31, v.CVE.Metrics.CVSSMetricV30...) {
			if e.CVSS == 0 {
				e.CVSS = m.CVSSData.BaseScore
			}
		}
		// derive vendor/product + version range hint from the first application CPE
	loop:
		for _, cfg := range v.CVE.Configurations {
			for _, node := range cfg.Nodes {
				for _, cm := range node.CpeMatch {
					parts := strings.Split(cm.Criteria, ":")
					if len(parts) > 4 && parts[1] == "2.3" && parts[2] == "a" {
						e.VendorProject = parts[3]
						e.Product = parts[4]
						switch {
						case cm.VersionEndExcluding != "":
							e.VersionHint = "<" + cm.VersionEndExcluding
						case cm.VersionEndIncluding != "":
							e.VersionHint = "<=" + cm.VersionEndIncluding
						}
						break loop
					}
				}
			}
		}
		out = append(out, e)
	}
	st.OK = true
	st.EntriesConsidered = len(out)
	st.Note = fmt.Sprintf("%d advisories published in last %dd", len(out), windowDays)
	return out, st
}

func firstEnglish(descs []struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}) string {
	fallback := ""
	for _, d := range descs {
		if d.Lang == "en" {
			return d.Value
		}
		fallback = d.Value
	}
	return fallback
}

// LoadSample reads the bundled offline snapshot (seed/cti-bulletin-sample.json).
func LoadSample(path string) (Bulletin, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Bulletin{}, err
	}
	var raw struct {
		WindowDays int `json:"window_days"`
		Sources    map[string]struct {
			OK                bool   `json:"ok"`
			CatalogVersion    string `json:"catalog_version"`
			EntriesConsidered int    `json:"entries_considered"`
			Note              string `json:"note"`
		} `json:"sources"`
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Bulletin{}, err
	}

	// stable source order: cisa_kev first
	names := make([]string, 0, len(raw.Sources))
	for name := range raw.Sources {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "cisa_kev") != (names[j] == "cisa_kev") {
			return names[i] == "cisa_kev"
		}
		return names[i] < names[j]
	})
	srcs := make([]SourceStatus, 0, len(names))
	for _, name := range names {
		s := raw.Sources[name]
		srcs = append(srcs, SourceStatus{
			Name: name, OK: s.OK, EntriesConsidered: s.EntriesConsidered,
			Note: "[sample] " + s.Note,
		})
	}
	return Bulletin{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Trigger:     "demo",
		WindowDays:  raw.WindowDays,
		Sources:     srcs,
		Entries:     raw.Entries,
	}, nil
}

// ---------- matching ----------

func tokens(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	return fields
}

// stopwords are generic product-line words that must never drive a match
// ("Data Center", "Cloud", "365"-style noise).
var stopwords = map[string]bool{
	"data": true, "center": true, "centre": true, "cloud": true, "online": true,
	"service": true, "services": true, "server": true, "software": true,
	"platform": true, "management": true, "edition": true, "dc": true,
	"and": true, "the": true, "of": true, "for": true,
}

func distinct(in []string) []string {
	out := make([]string, 0, len(in))
	for _, t := range in {
		if !stopwords[t] {
			out = append(out, t)
		}
	}
	return out
}

func containsToken(haystackTokens []string, needle string) bool {
	n := strings.ToLower(strings.TrimSpace(needle))
	if n == "" {
		return false
	}
	for _, t := range haystackTokens {
		if t == n {
			return true
		}
	}
	return false
}

func appDistinctTokens(app model.SaasApp) []string {
	tk := distinct(tokens(app.Vendor + " " + app.Product))
	for _, al := range app.Aliases {
		tk = append(tk, distinct(tokens(al))...)
	}
	return tk
}

// productMatch requires overlap of DISTINCTIVE product tokens between the
// advisory product name and the app's product/aliases. Generic words are
// filtered so "Confluence Data Center" cannot hit "Jira Data Center".
func productMatch(app model.SaasApp, product string) bool {
	pt := distinct(tokens(product))
	if len(pt) == 0 {
		return false
	}
	at := appDistinctTokens(app)
	for _, p := range pt {
		for _, t := range at {
			if p == t {
				return true
			}
			// conservative substring: both tokens long enough to be distinctive
			if len(p) >= 6 && len(t) >= 6 && (strings.Contains(p, t) || strings.Contains(t, p)) {
				return true
			}
		}
	}
	return false
}

// vendorMatch boosts confidence but never qualifies a match on its own.
func vendorMatch(app model.SaasApp, vendor string) bool {
	tk := distinct(tokens(app.Vendor))
	tk = append(tk, app.Aliases...)
	vt := distinct(tokens(vendor))
	for _, v := range vt {
		if containsToken(tk, v) {
			return true
		}
	}
	return false
}

// VersionSatisfies evaluates hints like "<8.5.2", "<=9.12.0", ">=10 <11"
// against a dotted instance version. Returns ok=false when unparseable.
func VersionSatisfies(version, hint string) bool {
	hint = strings.TrimSpace(hint)
	if hint == "" || strings.TrimSpace(version) == "" {
		return false
	}
	clauses := strings.Split(hint, "||")
	for _, clauseSet := range clauses {
		all := true
		for _, cmp := range strings.Split(clauseSet, " ") {
			cmp = strings.TrimSpace(cmp)
			if cmp == "" {
				continue
			}
			op, ref := "", ""
			for _, candidate := range []string{"<=", ">=", "==", "<", ">"} {
				if strings.HasPrefix(cmp, candidate) {
					op, ref = candidate, strings.TrimPrefix(cmp, candidate)
					break
				}
			}
			if op == "" {
				op, ref = "==", cmp
			}
			if !compareVersion(version, op, ref) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func compareVersion(v, op, ref string) bool {
	vp, ok1 := parseSemver(v)
	rp, ok2 := parseSemver(ref)
	if !ok1 || !ok2 {
		return false
	}
	c := 0
	for i := 0; i < 3; i++ {
		if vp[i] != rp[i] {
			if vp[i] > rp[i] {
				c = 1
			} else {
				c = -1
			}
			break
		}
	}
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	default: // ==
		return c == 0
	}
}

func parseSemver(s string) ([3]int, bool) {
	var out [3]int
	s = strings.TrimPrefix(s, "v")
	parts := strings.SplitN(s, ".", 3)
	if len(parts) == 0 {
		return out, false
	}
	for i := 0; i < len(parts); i++ {
		digits := make([]rune, 0)
		for _, r := range parts[i] {
			if r >= '0' && r <= '9' {
				digits = append(digits, r)
			} else {
				break // stop at pre-release suffixes like M1 or rc2 after digits
			}
		}
		if len(digits) == 0 {
			if i == 0 {
				return out, false
			}
			break
		}
		n, err := strconv.Atoi(string(digits))
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// MatchEntries scores every advisory against the SaaS inventory.
func MatchEntries(entries []Entry, apps []model.SaasApp) []Match {
	matches := make([]Match, 0)
	for _, e := range entries {
		m := evaluate(e, apps)
		if len(m.Apps) > 0 {
			matches = append(matches, m)
		}
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].Score > matches[j].Score })
	return matches
}

func evaluate(e Entry, apps []model.SaasApp) Match {
	bestStatus, bestConf := "", ""
	var matchedApps []AppRef
	reasons := make([]string, 0)

	for _, app := range apps {
		// candidacy requires a distinctive product/alias overlap; vendor alone
		// never qualifies (an Atlassian advisory must not hit every Atlassian app)
		pOK := productMatch(app, e.Product)
		if !pOK {
			continue
		}
		vOK := vendorMatch(app, e.VendorProject)
		confidence := "medium"
		if vOK {
			confidence = "high"
		}
		status := "possible"
		reason := ""

		if app.Deployment == "self-hosted" {
			satisfiedAny := false
			versionChecked := false
			for _, inst := range app.Instances {
				if inst.Version == "" {
					continue
				}
				versionChecked = true
				if e.VersionHint == "" || VersionSatisfies(inst.Version, e.VersionHint) {
					satisfiedAny = true
					matchedApps = append(matchedApps, newRef(app, inst))
				}
			}
			if satisfiedAny {
				status = "confirmed"
				if e.VersionHint != "" {
					reason = fmt.Sprintf("self-hosted %s matches affected range %s", app.Product, e.VersionHint)
				} else {
					reason = fmt.Sprintf("self-hosted %s is a product match; verify version against vendor advisory", app.Product)
				}
			} else if versionChecked && e.VersionHint != "" {
				status = ""
				reason = fmt.Sprintf("%s instance versions are outside the reported affected range (%s)", app.Product, e.VersionHint)
				matchedApps = append(matchedApps, bestInstanceRef(app)) // keep for visibility, flagged below
			} else {
				reason = fmt.Sprintf("self-hosted %s without pinned version - manual verification required", app.Product)
				matchedApps = append(matchedApps, bestInstanceRef(app))
			}
		} else {
			reason = fmt.Sprintf("%s-managed service '%s' shares the named product; confirm via vendor advisory/trust page", app.Vendor, app.Product)
			matchedApps = append(matchedApps, bestInstanceRef(app))
		}

		if status != "" {
			reasons = append(reasons, reason)
			if rank(status, confidence) > rank(bestStatus, bestConf) {
				bestStatus, bestConf = status, confidence
			}
		} else if len(matchedApps) > 0 {
			// version-cleared match kept visible with explicit not-affected note
			reasons = append(reasons, reason+" (assessed NOT affected)")
			if bestStatus == "" {
				bestStatus, bestConf = "possible", "low"
				_ = bestConf
			}
		}
	}

	m := Match{Entry: e, Status: bestStatus, Confidence: bestConf, Apps: dedupeRefs(matchedApps)}
	if len(reasons) > 0 {
		m.Reason = strings.Join(unique(reasons), "; ")
	}
	m.Impact, m.Likelihood = scoreInputs(e, apps, matchedApps)
	sc := risk.New(m.Impact, m.Likelihood)
	m.Score, m.Band = sc.Score, sc.Band
	return m
}

func rank(status, conf string) int {
	s := map[string]int{"": 0, "possible": 1, "confirmed": 2}[status]
	c := map[string]int{"": 0, "low": 1, "medium": 2, "high": 3}[conf]
	return s*10 + c
}

func newRef(app model.SaasApp, inst model.SaasInstance) AppRef {
	return AppRef{AppID: app.ID, Vendor: app.Vendor, Product: app.Product,
		Env: inst.Env, Version: inst.Version, Tier: app.Criticality,
		Squad: app.OwningSquad, BusinessOwner: app.BusinessOwner}
}

func bestInstanceRef(app model.SaasApp) AppRef {
	if len(app.Instances) > 0 {
		return newRef(app, app.Instances[0])
	}
	return AppRef{AppID: app.ID, Vendor: app.Vendor, Product: app.Product, Tier: app.Criticality,
		Squad: app.OwningSquad, BusinessOwner: app.BusinessOwner}
}

func dedupeRefs(in []AppRef) []AppRef {
	seen := map[string]bool{}
	out := make([]AppRef, 0, len(in))
	for _, r := range in {
		k := r.AppID + "|" + r.Env + "|" + r.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

func unique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// scoreInputs maps an advisory to the org matrix:
// Impact from the most critical matched app; Likelihood 5 for actively-
// exploited (KEV) items per methodology ("actively exploited in the wild"),
// otherwise CVSS-derived.
func scoreInputs(e Entry, apps []model.SaasApp, refs []AppRef) (int, int) {
	impact := 2
	if len(refs) > 0 {
		idx := map[string]model.SaasApp{}
		for _, a := range apps {
			idx[a.ID] = a
		}
		for _, r := range refs {
			if a, ok := idx[r.AppID]; ok {
				if t := risk.TierImpact(a.Criticality); t > impact {
					impact = t
				}
			}
		}
	}
	l := 1
	switch {
	case e.KnownExploited:
		l = 5
	case e.CVSS >= 9.0:
		l = 3
	case e.CVSS >= 7.0:
		l = 2
	}
	return impact, l
}

// BuildSnapshot merges fetched/sample entries, removes duplicate CVE ids
// (KEV metadata wins) and produces the persisted snapshot shape.
func BuildSnapshot(b Bulletin, entries []Entry, apps []model.SaasApp, fallback bool) Snapshot {
	byCVE := map[string]Entry{}
	order := make([]string, 0)
	for _, e := range entries {
		if prev, ok := byCVE[e.CVEID]; ok {
			// prefer KEV enrichment
			if e.Source == "cisa_kev" && prev.Source != "cisa_kev" {
				byCVE[e.CVEID] = e
			}
			continue
		}
		byCVE[e.CVEID] = e
		order = append(order, e.CVEID)
	}
	merged := make([]Entry, 0, len(order))
	for _, id := range order {
		merged = append(merged, byCVE[id])
	}
	b.Entries = merged

	sn := Snapshot{Bulletin: b, Matches: MatchEntries(merged, apps), FallbackUsed: fallback}
	sn.Stats.AppsChecked = len(apps)
	sn.Stats.Advisories = len(merged)
	sn.Stats.TotalMatches = len(sn.Matches)
	for _, m := range sn.Matches {
		switch m.Status {
		case "confirmed":
			sn.Stats.Confirmed++
		case "possible":
			sn.Stats.Possible++
		}
		if m.Band == "Critical" {
			sn.Stats.CriticalMatches++
		}
	}
	return sn
}
