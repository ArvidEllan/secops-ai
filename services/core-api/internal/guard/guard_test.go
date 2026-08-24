package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"secops/core-api/internal/model"
)

func testServers() []model.MCPServer {
	return []model.MCPServer{
		{Server: "github", Purpose: "code", Permissions: []string{"read"}, Policy: "read-only"},
		{Server: "datadog", Purpose: "obs", Permissions: []string{"read"}, Policy: "read-only"},
		{Server: "clickup", Purpose: "tickets", Permissions: []string{"read", "write"}, Policy: "controlled-write", WriteAllowedOperations: []string{"create_task"}},
		{Server: "slack", Purpose: "alerts", Permissions: []string{"write"}, Policy: "controlled-write", WriteAllowedOperations: []string{"post_message"}},
	}
}

func TestProtectSensitiveData(t *testing.T) {
	m := ProtectSensitiveData("email a@b.com aws AKIAIOSFODNN7EXAMPLE gh ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 pw password=hunter2xyz")
	if !m.SensitiveDataDetected {
		t.Fatal("secret not flagged")
	}
	if !m.PiiDetected {
		t.Fatal("PII not flagged")
	}
	if strings.Contains(m.Text, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("raw AWS key survived masking")
	}
	if strings.Contains(m.Text, "a@b.com") {
		t.Fatal("raw email survived masking")
	}
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	if !has(m.MaskedFields, "aws_access_key") || !has(m.MaskedFields, "email") {
		t.Fatalf("labels missing: %v", m.MaskedFields)
	}

	clean := ProtectSensitiveData("service:payments-engine status:error")
	if clean.SensitiveDataDetected || clean.PiiDetected {
		t.Fatal("clean text flagged as sensitive")
	}
}

func TestReadOnlyPolicyEnforcement(t *testing.T) {
	servers := testServers()
	cases := []struct {
		server, tool, op string
		want             bool
	}{
		{"github", "get_file_contents", "read", true},
		{"datadog", "get_findings", "read", true},
		{"github", "create_file", "write", false},
		{"datadog", "create_monitor", "write", false},
	}
	for _, c := range cases {
		got := TestOperationAllowed(servers, c.server, c.tool, c.op).Allowed
		if got != c.want {
			t.Errorf("%s/%s (%s): allowed=%v want %v", c.server, c.tool, c.op, got, c.want)
		}
	}
}

func TestControlledWriteAllowList(t *testing.T) {
	servers := testServers()
	cases := []struct {
		server, tool, op string
		want             bool
	}{
		{"clickup", "create_task", "write", true},
		{"clickup", "delete_task", "write", false},
		{"slack", "post_message", "write", true},
		{"slack", "delete_message", "write", false},
	}
	for _, c := range cases {
		got := TestOperationAllowed(servers, c.server, c.tool, c.op).Allowed
		if got != c.want {
			t.Errorf("%s/%s: allowed=%v want %v", c.server, c.tool, got, c.want)
		}
	}
}

func TestResolveOperationType(t *testing.T) {
	if ResolveOperationType("create_monitor") != "write" {
		t.Fatal("create_* should infer write")
	}
	if ResolveOperationType("get_findings") != "read" {
		t.Fatal("get_* should infer read")
	}
	if ResolveOperationType("mystery_verb") != "read" {
		t.Fatal("unknown verb must default to read (default deny-write)")
	}
}

func TestGuardedCallSideEffects(t *testing.T) {
	dir := t.TempDir()
	aud := NewAuditor(dir)
	g := &Guard{Servers: testServers(), Auditor: aud}

	before := countLines(t, dir, "audit-")
	res := g.Invoke(InvokeRequest{Server: "datadog", Tool: "create_monitor", Payload: "name:x"})
	if !res.Blocked {
		t.Fatal("policy violation must be blocked")
	}
	if len(res.Alerts) == 0 {
		t.Fatal("violation must raise an alert")
	}
	if countLines(t, dir, "audit-") != before+1 {
		t.Fatal("blocked call must still be audited")
	}
	alerts, _ := aud.ReadAlerts()
	if len(alerts) == 0 {
		t.Fatal("alert not persisted to alerts.jsonl")
	}

	before2 := countLines(t, dir, "audit-")
	res2 := g.Invoke(InvokeRequest{Server: "github", Tool: "get_file_contents", Payload: "path:README.md"})
	if res2.Blocked || res2.Audit.ID == "" {
		t.Fatalf("allowed read should succeed: %+v", res2)
	}
	if countLines(t, dir, "audit-") != before2+1 {
		t.Fatal("allowed read not audited")
	}
}

func TestGuardMasksPayloadBeforeEgress(t *testing.T) {
	dir := t.TempDir()
	aud := NewAuditor(dir)
	g := &Guard{Servers: testServers(), Auditor: aud}

	res := g.Invoke(InvokeRequest{
		Server: "datadog", Tool: "search_logs",
		Payload: "leaked AKIAIOSFODNN7EXAMPLE for admin@meridianfi.io",
	})
	if !res.Audit.SensitiveDataDetected || !res.Audit.PIIDetected {
		t.Fatal("guard did not record sensitive data detection")
	}
	if strings.Contains(res.MaskedPayload, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("raw key present in masked payload")
	}
	if len(res.Alerts) < 2 {
		t.Fatalf("expected sensitive_egress + pii_egress alerts, got %d", len(res.Alerts))
	}
}

func TestUnknownServerBlockedNotPanicking(t *testing.T) {
	servers := testServers()
	d := TestOperationAllowed(servers, "bogus", "anything", "read")
	if d.Allowed {
		t.Fatal("unknown server must be denied")
	}
	if !strings.Contains(d.Reason, "unknown MCP server") {
		t.Fatalf("unexpected reason: %s", d.Reason)
	}
}

func TestAuditFilesCreatedInDir(t *testing.T) {
	dir := t.TempDir()
	aud := NewAuditor(dir)
	_ = aud.WriteAudit(&model.AuditRecord{Server: "github", Tool: "get_file_contents", OperationType: "read", Success: true})
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("audit file missing: %v %v", err, entries)
	}
	found := false
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "audit-") && strings.HasSuffix(name, ".jsonl") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit-*.jsonl file created")
	}
	_ = filepath.Join(dir, "x")
}

// helper: count JSONL lines across audit files matching prefix
func countLines(t *testing.T, dir, prefix string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".jsonl") {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				if strings.TrimSpace(line) != "" {
					n++
				}
			}
		}
	}
	return n
}
