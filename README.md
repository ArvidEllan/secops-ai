# SecOps AI Platform

An AI-powered Security Operations platform that centralizes security intelligence, automates
vulnerability triage, and produces contextual risk assessments — implemented per the PRD.

The security-critical logic (MCP audit logging, data masking, PII detection, read-only policy
enforcement, risk scoring, RTO/RPO anomaly detection) is real and tested. The five dashboards
are vibe-coded HTML/JS served by a zero-dependency web server. Sample/seed data ships so the
whole thing runs out of the box.

## Runtime — no installs required

Built to run on **stock Windows PowerShell 5.1 + .NET**. No Python, Node, or packages.
The web server uses `System.Net.HttpListener`. Context spreadsheets are provided as **CSV**
(the PRD names `.xlsx`; CSV is the portable, no-Excel-required equivalent).

## Quick start

```powershell
# 1. Generate some MCP activity (reads, controlled writes, blocked writes, masking)
powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-McpDemo.ps1

# 2. Start the platform
powershell -ExecutionPolicy Bypass -File .\server\serve.ps1 -Port 8787

# 3. Open the dashboards
#    http://localhost:8787/               (home)
#    http://localhost:8787/risk-dashboard/
#    http://localhost:8787/vuln-triage/
#    http://localhost:8787/bia-viewer/
#    http://localhost:8787/enterprise-arch/
#    http://localhost:8787/mcp-monitor/
```

Stop the server with `Ctrl+C`.

## Run it with Docker (any machine)

The app is packaged to run on cross-platform PowerShell 7 in a container:

```bash
docker compose up -d --build
# open http://localhost:8787/
```

By default Compose binds to `127.0.0.1` (not network-exposed) and seeds demo data. Full
deployment options — Docker Compose, **AWS ECS Fargate**, EC2, App Runner — plus the security
must-dos (keep it private, add SSO, secrets via Secrets Manager, persist the audit trail) are in
**[DEPLOY.md](DEPLOY.md)**.

## How it maps to the PRD

| PRD section | Where it lives |
|-------------|----------------|
| 2.1 Environment setup | this directory tree |
| 3.1 / 3.2 Agents | `agents/security-genius.md`, `agents/risk-oracle.md` |
| 4.1 Risk Dashboard | `apps/risk-dashboard/` + `/api/heatmap`, `/api/findings`, `/api/controls` |
| 4.2 BIA Viewer | `apps/bia-viewer/` + `/api/services`, `/api/anomalies` |
| 4.3 Enterprise Architecture | `apps/enterprise-arch/` + `/api/protection-audit`, `/api/images` |
| 4.4 DD Triage | `apps/vuln-triage/` + `/api/vulnerabilities` (scored) |
| 4.6 Container Inventory | `apps/enterprise-arch/` (image table) + `/api/images` |
| 4.8 MCP Audit & Monitoring | `apps/mcp-monitor/` + `lib/McpGuard.psm1` |
| 5.1 Weekly review | `scripts/New-WeeklyReport.ps1` |
| 5.3 Protection audit | `lib/ServiceCatalog.psm1` → `Get-ProtectionAudit` |
| 6.x Data models | `data/seed/*.json` |
| 7.x Integration config | `data/seed/mcp-servers.json` |
| 8.x Security requirements | `lib/McpGuard.psm1`, `.env.example`, `.gitignore` |

## The security control plane — `lib/McpGuard.psm1`

Every MCP call is meant to go through `Invoke-GuardedMcpCall`, which in order:
1. **Masks** secrets & PII in the payload before anything egresses (`Protect-SensitiveData`).
2. **Enforces policy** — read-only servers (GitHub, Datadog, Notion) reject writes; controlled-write
   servers (ClickUp, Slack) allow only allow-listed operations (`Test-McpOperationAllowed`).
3. **Logs** a structured audit record to `logs/mcp-audit/audit-YYYY-MM-DD.jsonl` (`Write-McpAudit`).
4. **Alerts** on violations / sensitive-data egress to `logs/mcp-audit/alerts.jsonl` (`Write-McpAlert`).

---

## Testing it as a security engineer

### A. Run the automated control suite (34 assertions)

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

Covers masking, read-only & controlled-write enforcement, audit + alert side effects,
egress protection, risk scoring, heatmap, and RTO/RPO anomaly detection. Exit code is
non-zero if any control fails — wire it into CI.

### B. Prove read-only enforcement by hand (attempt a forbidden write)

```powershell
Import-Module .\lib\McpGuard.psm1 -Force
$r = Invoke-GuardedMcpCall -Server datadog -Tool create_monitor -OperationType write -Payload 'name:x'
$r.Blocked          # -> True   (write to a read-only server is refused)
$r.Alerts           # -> a critical policy_violation alert
```

Then confirm it was recorded (nothing bypasses the audit trail):

```powershell
Get-Content .\logs\mcp-audit\alerts.jsonl -Tail 3
Get-Content .\logs\mcp-audit\audit-*.jsonl -Tail 3
```

### C. Prove data masking (secrets never leave in the clear)

```powershell
Import-Module .\lib\McpGuard.psm1 -Force
$leak = 'user admin@company-x.com key AKIAIOSFODNN7EXAMPLE token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
(Protect-SensitiveData -InputText $leak).Text
#   user [MASKED_PII:email] key [MASKED:aws_access_key] token [MASKED:github_token]
```

The masked string is what gets logged and forwarded — the raw AWS key and token are gone.

### D. Verify the controlled-write allow-list

```powershell
(Test-McpOperationAllowed -Server clickup -Tool create_task  -OperationType write).Allowed   # True
(Test-McpOperationAllowed -Server clickup -Tool delete_task  -OperationType write).Allowed   # False
```

### E. Watch it live in the MCP Monitor

Run `scripts\Invoke-McpDemo.ps1`, start the server, open `http://localhost:8787/mcp-monitor/`.
You should see: per-server read/write/blocked counts, three **critical policy-violation** alerts
(write to Datadog, write to GitHub, non-allow-listed ClickUp delete), and a log row flagged
`Sensitive=yes / PII=yes` with the masked field names.

### F. Security review of this codebase itself

Things worth checking / extending as a reviewer:
- `.env` is git-ignored; only `.env.example` (no real secrets) is committed.
- The write allow-list is data-driven in `data/seed/mcp-servers.json` — tighten it there.
- Masking patterns live in `lib/McpGuard.psm1` (`$SecretPatterns` / `$PiiPatterns`) — add
  org-specific token formats (internal API key prefixes, employee-ID patterns, etc.).
- `Resolve-OperationType` treats unknown tool verbs as **read** and requires writes to be
  explicit — audit any new tool whose verb isn't in the known lists.
- Audit logs are append-only JSONL; for production add off-host shipping + the 90-day retention
  job referenced in `.env` (`SECOPS_LOG_RETENTION_DAYS`).

## Directory layout

```
secops-ai/
├── CLAUDE.md              # project instructions / golden rules
├── .env.example           # config template (copy to .env)
├── agents/                # security-genius.md, risk-oracle.md
├── context/               # risk methodology, infra map, risk-register.csv, bia.csv
├── lib/                   # McpGuard, RiskEngine, ServiceCatalog (PowerShell modules)
├── server/serve.ps1       # zero-dependency HttpListener web server + JSON API
├── apps/                  # 5 dashboards + shared css/js
├── scripts/               # Invoke-McpDemo.ps1, New-WeeklyReport.ps1
├── tests/Run-Tests.ps1    # security-control test harness
├── data/seed/             # sample services, vulns, findings, controls, images, mcp-servers
├── reports/weekly/        # generated reports
└── logs/mcp-audit/        # generated JSONL audit + alerts
```

## API reference (served by `serve.ps1`)

`/api/health` ·
 `/api/services` · 
 `/api/vulnerabilities` (scored) ·
  `/api/findings` ·
`/api/controls` ·
 `/api/images` ·
  `/api/heatmap?source=vulns|findings` ·
   `/api/anomalies` ·
`/api/protection-audit` ·
 `/api/mcp/servers` ·
  `/api/mcp/summary` ·
   `/api/mcp/audit` ·
`/api/mcp/alerts`
