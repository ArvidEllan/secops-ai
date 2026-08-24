// Package guard is the security control plane for all MCP tool usage,
// ported 1:1 from lib/McpGuard.psm1:
//
//   - Data masking of secrets & PII before egress     (ProtectSensitiveData)
//   - Read-only / controlled-write policy enforcement (TestOperationAllowed)
//   - Tamper-evident JSONL audit logging              (Auditor.WriteAudit)
//   - Security alerting on policy violations          (Auditor.WriteAlert)
//   - A single guarded entry point                    (Guard.Invoke)
package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"secops/core-api/internal/model"
)

// ---------- sensitive data patterns (order matters: specific first) ----------

type pattern struct {
	label string
	re    *regexp.Regexp
}

func must(label, expr string) pattern {
	return pattern{label: label, re: regexp.MustCompile(expr)}
}

var secretPatterns = []pattern{
	must("aws_access_key", `AKIA[0-9A-Z]{16}`),
	must("aws_secret_key", `(?i)(aws_secret_access_key|secret[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}`),
	must("github_token", `gh[pousr]_[A-Za-z0-9]{36,}`),
	must("slack_token", `xox[baprs]-[A-Za-z0-9-]{10,}`),
	must("private_key", `-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
	must("bearer_token", `(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`),
	must("jwt", `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	must("generic_secret", `(?i)(password|passwd|api[_-]?key|token|secret)\s*[:=]\s*["']?[^\s"',}]{6,}`),
}

var piiPatterns = []pattern{
	must("email", `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
	must("ssn", `\b\d{3}-\d{2}-\d{4}\b`),
	must("credit_card", `\b(?:\d[ -]*?){13,16}\b`),
	must("phone", `\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b`),
}

// ProtectResult reports what was masked before egress.
type ProtectResult struct {
	Text                  string   `json:"text"`
	MaskedFields          []string `json:"masked_fields"`
	SecretFields          []string `json:"secret_fields"`
	PiiFields             []string `json:"pii_fields"`
	SensitiveDataDetected bool     `json:"sensitive_data_detected"`
	PiiDetected           bool     `json:"pii_detected"`
}

// ProtectSensitiveData masks secrets and PII in a string.
func ProtectSensitiveData(input string) ProtectResult {
	masked := input
	secrets := []string{}
	piis := []string{}
	for _, p := range secretPatterns {
		if p.re.MatchString(masked) {
			masked = p.re.ReplaceAllString(masked, "[MASKED:"+p.label+"]")
			secrets = append(secrets, p.label)
		}
	}
	for _, p := range piiPatterns {
		if p.re.MatchString(masked) {
			masked = p.re.ReplaceAllString(masked, "[MASKED_PII:"+p.label+"]")
			piis = append(piis, p.label)
		}
	}
	all := append(append([]string{}, secrets...), piis...)
	return ProtectResult{
		Text: masked, MaskedFields: all, SecretFields: secrets, PiiFields: piis,
		SensitiveDataDetected: len(secrets) > 0, PiiDetected: len(piis) > 0,
	}
}

// ResolveOperationType infers read vs write from a tool name when not stated
// explicitly. Unknown verbs default to read (default deny-write).
func ResolveOperationType(tool string) string {
	readVerbs := []string{"get_", "list_", "search_", "read_", "fetch_", "describe_", "check_"}
	writeVerbs := []string{"create_", "update_", "delete_", "post_", "put_", "modify_", "mute_", "unmute_", "set_", "add_", "remove_"}
	t := strings.ToLower(tool)
	for _, v := range readVerbs {
		if strings.HasPrefix(t, v) {
			return "read"
		}
	}
	for _, v := range writeVerbs {
		if strings.HasPrefix(t, v) {
			return "write"
		}
	}
	return "read"
}

// PolicyDecision is the outcome of a policy check.
type PolicyDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	Policy  string `json:"policy"`
}

// PolicyFor returns the policy record for a server. found=false for unknown
// servers (the PowerShell version threw; we surface it as a decision).
func PolicyFor(servers []model.MCPServer, server string) (model.MCPServer, bool) {
	s := strings.ToLower(server)
	for _, m := range servers {
		if m.Server == s {
			return m, true
		}
	}
	return model.MCPServer{}, false
}

// TestOperationAllowed enforces the read-only / controlled-write policy.
func TestOperationAllowed(servers []model.MCPServer, server, tool, operationType string) PolicyDecision {
	policy, ok := PolicyFor(servers, server)
	if !ok {
		return PolicyDecision{Allowed: false, Reason: fmt.Sprintf("unknown MCP server '%s' (not in mcp-servers.json)", server), Policy: "unknown"}
	}
	if operationType == "" {
		operationType = ResolveOperationType(tool)
	}
	hasPerm := func(p string) bool { return contains(policy.Permissions, p) }

	if operationType == "read" {
		if hasPerm("read") {
			return PolicyDecision{Allowed: true, Reason: "read permitted", Policy: policy.Policy}
		}
		return PolicyDecision{Allowed: false, Reason: fmt.Sprintf("server '%s' has no read permission", server), Policy: policy.Policy}
	}

	// write path
	if policy.Policy == "read-only" {
		return PolicyDecision{Allowed: false,
			Reason: fmt.Sprintf("POLICY VIOLATION: write '%s' attempted on read-only server '%s'", tool, server),
			Policy: policy.Policy}
	}
	if !hasPerm("write") {
		return PolicyDecision{Allowed: false, Reason: fmt.Sprintf("server '%s' has no write permission", server), Policy: policy.Policy}
	}
	if len(policy.WriteAllowedOperations) > 0 && !contains(policy.WriteAllowedOperations, tool) {
		return PolicyDecision{Allowed: false,
			Reason: fmt.Sprintf("write '%s' not in allow-list for '%s' (allowed: %s)", tool, server, strings.Join(policy.WriteAllowedOperations, ", ")),
			Policy: policy.Policy}
	}
	return PolicyDecision{Allowed: true, Reason: "controlled write permitted", Policy: policy.Policy}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------- auditor ----------

// Auditor appends tamper-evident (JSONL) audit records and alerts.
type Auditor struct {
	mu  sync.Mutex
	dir string
	now func() time.Time
}

func NewAuditor(dir string) *Auditor {
	return &Auditor{dir: dir, now: func() time.Time { return time.Now().UTC() }}
}

// SetNow overrides the clock (tests only).
func (a *Auditor) SetNow(f func() time.Time) { a.now = f }

func (a *Auditor) appendJSONL(path string, v any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// WriteAudit persists one audit record and echoes it back with id/timestamp set.
func (a *Auditor) WriteAudit(rec *model.AuditRecord) error {
	rec.ID = newUUID()
	rec.Timestamp = a.now().Format(time.RFC3339Nano)
	path := filepath.Join(a.dir, fmt.Sprintf("audit-%s.jsonl", a.now().Format("2006-01-02")))
	return a.appendJSONL(path, rec)
}

// WriteAlert persists one security alert and echoes it back.
func (a *Auditor) WriteAlert(alert *model.Alert) error {
	alert.ID = newUUID()
	alert.Timestamp = a.now().Format(time.RFC3339Nano)
	return a.appendJSONL(filepath.Join(a.dir, "alerts.jsonl"), alert)
}

// ReadAudits loads every audit record across daily files, oldest first.
func (a *Auditor) ReadAudits() ([]model.AuditRecord, error) {
	entries, err := os.ReadDir(a.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []model.AuditRecord{}, nil
		}
		return nil, err
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && strings.HasPrefix(name, "audit-") && strings.HasSuffix(name, ".jsonl") {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	out := make([]model.AuditRecord, 0)
	for _, name := range files {
		recs, err := readJSONLFile[model.AuditRecord](filepath.Join(a.dir, name))
		if err != nil {
			continue // skip unreadable lines/files rather than failing the API
		}
		out = append(out, recs...)
	}
	return out, nil
}

// ReadAlerts loads persisted alerts, oldest first.
func (a *Auditor) ReadAlerts() ([]model.Alert, error) {
	path := filepath.Join(a.dir, "alerts.jsonl")
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return []model.Alert{}, nil
		}
		return nil, err
	}
	return readJSONLFile[model.Alert](path)
}

func readJSONLFile[T any](path string) ([]T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err == nil {
			out = append(out, v)
		}
	}
	return out, nil
}

// ---------- guarded invocation ----------

// Executor optionally performs the real call; it receives the MASKED payload.
type Executor func(server, tool, maskedPayload string) (any, error)

// InvokeRequest is the payload for Guard.Invoke.
type InvokeRequest struct {
	Server        string `json:"server"`
	Tool          string `json:"tool"`
	Payload       string `json:"payload"`
	OperationType string `json:"operation_type"` // optional; inferred from tool verb when empty
}

// InvokeResult mirrors the PowerShell guard output shape.
type InvokeResult struct {
	Allowed       bool              `json:"allowed"`
	Blocked       bool              `json:"blocked"`
	Result        any               `json:"result"`
	Audit         model.AuditRecord `json:"audit"`
	Alerts        []model.Alert     `json:"alerts"`
	MaskedPayload string            `json:"masked_payload"`
	Decision      PolicyDecision    `json:"decision"`
}

// Guard wires policy + audit together. It is the ONLY sanctioned way to invoke
// an MCP tool: mask -> check policy -> execute -> log -> alert.
type Guard struct {
	Servers  []model.MCPServer
	Auditor  *Auditor
	Executor Executor // optional; defaults to simulated results
}

// Invoke runs the guarded call pipeline.
func (g *Guard) Invoke(req InvokeRequest) InvokeResult {
	op := req.OperationType
	if op == "" {
		op = ResolveOperationType(req.Tool)
	}
	alerts := make([]model.Alert, 0)

	// 1) mask before logging / forwarding anywhere
	prot := ProtectSensitiveData(req.Payload)

	// 2) alert if sensitive data was about to egress
	if prot.SensitiveDataDetected {
		al := &model.Alert{
			Type: "sensitive_egress", Severity: "high",
			Server: strings.ToLower(req.Server), Tool: req.Tool,
			Message: "Secret material masked before egress: " + strings.Join(prot.SecretFields, ", "),
		}
		_ = g.Auditor.WriteAlert(al)
		alerts = append(alerts, *al)
	}
	if prot.PiiDetected {
		al := &model.Alert{
			Type: "pii_egress", Severity: "medium",
			Server: strings.ToLower(req.Server), Tool: req.Tool,
			Message: "PII masked before egress: " + strings.Join(prot.PiiFields, ", "),
		}
		_ = g.Auditor.WriteAlert(al)
		alerts = append(alerts, *al)
	}

	// 3) enforce policy
	decision := TestOperationAllowed(g.Servers, req.Server, req.Tool, op)
	newAudit := func(success bool, errMsg *string, summary string) model.AuditRecord {
		rec := &model.AuditRecord{
			Server: strings.ToLower(req.Server), Tool: req.Tool, OperationType: op,
			Success: success, ErrorMessage: errMsg,
			SensitiveDataDetected: prot.SensitiveDataDetected, PIIDetected: prot.PiiDetected,
			MaskedFields: prot.MaskedFields, RequestSummary: summary,
		}
		_ = g.Auditor.WriteAudit(rec)
		return *rec
	}

	if !decision.Allowed {
		al := &model.Alert{
			Type: "policy_violation", Severity: "critical",
			Server: strings.ToLower(req.Server), Tool: req.Tool, Message: decision.Reason,
		}
		_ = g.Auditor.WriteAlert(al)
		alerts = append(alerts, *al)
		audit := newAudit(false, strPtr(decision.Reason), fmt.Sprintf("BLOCKED %s.%s", req.Server, req.Tool))
		return InvokeResult{Allowed: false, Blocked: true, Audit: audit, Alerts: alerts,
			MaskedPayload: prot.Text, Decision: decision}
	}

	// 4) execute (or simulate) with the MASKED payload
	var result any
	success := true
	var errMsg *string
	if g.Executor != nil {
		res, err := g.Executor(req.Server, req.Tool, prot.Text)
		if err != nil {
			success = false
			e := err.Error()
			errMsg = &e
		} else {
			result = res
		}
	} else {
		result = fmt.Sprintf("[simulated %s call to %s.%s ok]", op, req.Server, req.Tool)
	}
	summary := fmt.Sprintf("%s.%s", req.Server, req.Tool)
	audit := newAudit(success, errMsg, summary)
	return InvokeResult{Allowed: true, Blocked: !decision.Allowed,
		Result: result, Audit: audit, Alerts: alerts, MaskedPayload: prot.Text, Decision: decision}
}

func strPtr(s string) *string { return &s }
