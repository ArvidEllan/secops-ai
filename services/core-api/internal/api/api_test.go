package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{
		SeedDir:    "../../../../data/seed",
		RuntimeDir: t.TempDir(),
		AuditDir:   t.TempDir(),
		AppsDir:    "../../../../apps",
		Bind:       "127.0.0.1", Port: 0,
	})
	if err != nil {
		t.Fatalf("server init failed: %v", err)
	}
	return s
}

func getJSON(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") && rec.Code == 200 {
		t.Errorf("%s: content-type %s", path, ct)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		// endpoints returning bare arrays won't decode into a map; that's fine if status ok
		return rec.Code, nil
	}
	return rec.Code, out
}

func TestLegacyRoutesStillServed(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	for _, path := range []string{
		"/api/services", "/api/vulnerabilities", "/api/findings", "/api/controls", "/api/images",
		"/api/mcp/servers", "/api/mcp/audit", "/api/mcp/alerts", "/api/mcp/summary",
		"/api/anomalies", "/api/heatmap?source=findings", "/api/protection-audit", "/api/health",
	} {
		code, body := getJSON(t, h, path)
		if code != 200 {
			t.Errorf("GET %s -> %d (body %v)", path, code, body)
		}
	}
}

func TestNewASMAndOpsRoutes(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	for _, path := range []string{
		"/api/asm/websites", "/api/asm/endpoints", "/api/asm/ips", "/api/asm/exposure",
		"/api/asm/events", "/api/asm/scans", "/api/asm/diff",
		"/api/sla", "/api/mitre", "/api/exec-summary", "/api/topology",
		"/api/search?q=log4j", "/api/inventory/gaps", "/api/version",
	} {
		code, _ := getJSON(t, h, path)
		if code != 200 {
			t.Errorf("GET %s -> %d", path, code)
		}
	}
}

func TestGuardInvokeEndpointBlocksPolicyViolation(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	req := httptest.NewRequest(http.MethodPost, "/api/mcp/invoke",
		strings.NewReader(`{"server":"github","tool":"create_file","operation_type":"write","payload":"content:x"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("write to read-only server must be blocked with 403, got %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Blocked bool `json:"blocked"`
		Audit   struct {
			ID string `json:"id"`
		} `json:"audit"`
		Alerts []struct {
			Type string `json:"type"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Blocked || out.Audit.ID == "" || len(out.Alerts) == 0 {
		t.Fatalf("expected blocked+audited+alerted: %+v", out)
	}

	// allowed call returns 200
	req2 := httptest.NewRequest(http.MethodPost, "/api/mcp/invoke",
		strings.NewReader(`{"server":"slack","tool":"post_message","operation_type":"write","payload":"hi"}`))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("controlled write should pass policy, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestRunScanEndpointPersistsAndDiffs(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	req := httptest.NewRequest(http.MethodPost, "/api/asm/scans", strings.NewReader(`{"trigger":"test"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("scan failed: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out["diff_vs_previous"]; !ok {
		t.Fatal("scan response must include diff_vs_previous")
	}

	// persisted scan is visible afterwards
	code, list := getJSON(t, h, "/api/asm/scans")
	_ = list
	arr, _ := json.Marshal(list)
	if code != 200 || len(arr) < 10 {
		// list may be an array; verify via direct store instead
		scans, err := s.store.AllScans()
		if err != nil || len(scans) < 3 { // 2 seed + 1 runtime
			t.Fatalf("runtime scan not persisted: %v len=%d", err, len(scans))
		}
	}
}

func TestHTTPCheckRejectsPrivateTargets(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/asm/http-check?host=127.0.0.1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("SSRF guard must reject private targets with 403, got %d", rec.Code)
	}
}

func TestStaticDashboardServed(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "SecOps") {
		t.Fatalf("index page not served correctly (%d)", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/../../etc/passwd", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code == 200 {
		t.Fatal("path traversal must not be served")
	}
}

func TestSearchFindsCVEAndAsset(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()

	code, body := getJSON(t, h, "/api/search?q=3094")
	if code != 200 {
		t.Fatal("search failed")
	}
	raw, _ := json.Marshal(body)
	if !strings.Contains(string(raw), "CVE-2024-3094") {
		t.Fatal("search did not find the CVE")
	}

	code2, body2 := getJSON(t, h, "/api/search?q=203.0.113.77")
	raw2, _ := json.Marshal(body2)
	if code2 != 200 || !strings.Contains(string(raw2), "203.0.113.77") {
		t.Fatal("search did not find the IP asset")
	}
}

func TestMethodEnforcement(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/mcp/invoke", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on POST-only route must 405, got %d", rec.Code)
	}
}
