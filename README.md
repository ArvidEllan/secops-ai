# SecOps AI Platform

AI-powered Security Operations platform that centralizes security intelligence,
automates vulnerability triage, produces contextual risk assessments **and now
manages your external attack surface** — websites, API endpoints and IP assets —
using one consistent org risk methodology.

**Stack:** Go core API + Node.js flows worker. Zero runtime dependencies in both.
Fully dockerized (`docker compose up -d --build`).

```
┌────────────────────┐         ┌──────────────────────────┐
│  apps/ dashboards  │◀─static─│  secops-core-api (Go)    │
│  vanilla JS/CSS    │   JSON  │  :8080                   │
└────────────────────┘         │  • risk engine           │
                               │  • attack-surface engine │
        ┌── SSE live ─────────│  • MCP guard control plane│
        ▼                     └───────────┬──────────────┘
┌────────────────────┐                    │ reads/writes
│ secops-flows       │────────────────────┤
│ (Node worker) :9090│   scheduled jobs   ├── data/seed      (read-only ground truth)
│ scan · sla · report│                    ├── data/runtime   (scan journal)
│ prune · SSE stream │                    ├── logs/mcp-audit (tamper-evident JSONL)
└────────────────────┘                    └── reports/weekly (generated markdown)
```

## Quick start

```bash
docker compose up -d --build
open http://localhost:8787/          # dashboards (Go)
open http://localhost:9090/healthz   # flows health (Node)
```

Both ports are bound to `127.0.0.1` on the host — expose them only behind a
VPN or authenticating reverse proxy.

## Feature map

### Carried over from v1 (PowerShell → Go)
- **Risk engine** — Impact × Likelihood per `context/risk-methodology.md`,
  likelihood derived from exploit availability + EPSS + internet exposure,
  5×5 heat map, risk bands with response SLAs.
- **Vulnerability triage** — CVEs enriched with org tier, attack scenario,
  MITRE techniques, existing controls (what an attacker must bypass), and
  categorized recommendations (likelihood vs impact reduction).
- **BIA viewer** — service catalog, dependency graph, RTO/RPO anomaly detection.
- **Enterprise architecture** — product → service → provider mapping.
- **MCP guard control plane** — every tool call is masked → policy-checked →
  audited → alerted (see Golden Rules below). Read-only servers reject writes;
  ClickUp/Slack allow-list `create_task` / `post_message` only.
- **Protection audit** — serverless app-protection coverage tracking.

### New: AppSec / attack-surface management (ASM)
- **Websites** — TLS certificate expiry + protocol hygiene grading (A–F),
  OWASP secure-header baseline scoring (0–100), WAF presence, exposed admin
  panels, unauthenticated sites — each signal weighted into likelihood.
- **API endpoints** — unauthenticated internet-reachable endpoints, missing rate
  limits, input-validation gaps, PII handling (raises impact floor to 4),
  IDOR-pattern flags from inventory metadata.
- **IPs & ports** — port-policy checks for management/datastore/legacy ports
  bound to `0.0.0.0`, outdated banners (e.g. `OpenSSH_7.x`), unmapped assets
  scored conservatively (impact floor 3).
- **Live attack telemetry correlation** — recent critical/high events against an
  asset bump its likelihood; attempts that were *allowed through* weigh most
  (+3) per the "actively exploited" rule.
- **Surface scans & drift** — POST `/api/asm/scans` runs a full passive
  assessment, persists it to a JSONL journal and diffs against the previous
  run (new/resolved/critical-new issues).
- **Exposure index** — every asset score rolled up into a single 0–100 number
  plus band distribution, issue frequency and top-risk ranking.
- **Live header check** — `GET /api/asm/http-check?host=…` performs a real
  read-only GET, grades response headers and TLS state. SSRF-guarded:
  private/reserved ranges are refused at dial time (disable-with-care flag:
  `SECOPS_ALLOW_PRIVATE_TARGETS=true`).

### New: senior-security-engineer tooling
- **SLA clocks** — Critical 48h / High 7d / Medium 30d computed from discovery
  dates; breached/due-soon/on-track states across vulns and findings.
- **Executive summary** — one-page posture snapshot (print-ready): KPIs, band
  distribution, top risks, exposure index, SLA breaches, control momentum.
- **MITRE ATT&CK coverage** — technique aggregation from vuln mappings with
  max observed risk per technique.
- **Inventory gaps** — services without owners/tiers/RTOs, endpoints without
  auth classification, unmapped IPs, orphan websites: the places attackers hide.
- **Global search** — one query across CVEs, findings, services, domains,
  endpoints and IPs with deep links into dashboards.
- **Topology API** — nodes/edges JSON for graph visualizations.
- **Guarded MCP invocation endpoint** — `POST /api/mcp/invoke` lets agents use
  tools *only* through the guard; blocked calls return HTTP 403 with the full
  audit record and alerts attached.

### New: cyber threat intelligence weekly checks
- Fetches the **CISA KEV catalog** (weekly additions) and **NVD 2.0 API**
  publications for a 7-day window (`SECOPS_NVD_API_KEY` supported).
- Matches every advisory against the internal **SaaS application inventory**
  (`data/seed/saas-apps.json`) using vendor/product/alias tokens plus CPE-derived
  version ranges:
  - `confirmed` — self-hosted instance inside the affected version range
    (e.g. Confluence DC `8.4.0` vs KEV `<=8.5.1`),
  - `possible` — vendor-managed SaaS sharing the product name (confirm via vendor),
  - version-cleared instances stay visible but marked *not affected*.
- Matched advisories are scored with the org matrix (impact from app criticality,
  likelihood 5 for actively-exploited/KEV items) and rendered on the
  **Threat Intel** dashboard with affected apps, owners, due dates and CSV export.
- Offline-safe: when live feeds are unreachable, a bundled sample snapshot powers
  demos; every check is audited through the guard as a read operation.
- The flows worker runs this weekly (`CTI_INTERVAL_SEC`) and alerts on NEW
  confirmed Critical/High matches via the guarded Slack path.

### New: IT inventory landscape (multi-cloud security gaps)
- Seed inventory of AWS accounts, GCP projects, Azure subscriptions and on-prem
  sites (`data/seed/cloud-inventory.json`) assessed across seven control pillars
  (IAM least privilege, MFA, encryption at rest, centralized logging, backup &
  restore tested, network segmentation, secrets management).
- `/api/cloud/gaps` computes per-provider posture percentages, a pillar × provider
  matrix and a scored gap list (account criticality × control status) with CIS-style
  standard references and risk-register control mapping.
- **IT Landscape** dashboard renders provider cards, the matrix heat grid, filterable
  gaps table and account posture meters with CSV export.

### Flows worker jobs
  | Job | Cadence (env) | What it does |
  |---|---|---|
  | `scan` | `SCAN_INTERVAL_SEC` (30 min) | Surface scan; new critical exposures → guarded Slack alert |
  | `slawatch` | `SLA_INTERVAL_SEC` (15 min) | Alerts once per newly-breached item; dedupes via runtime state |
  | `cti` | `CTI_INTERVAL_SEC` (weekly) | CISA KEV + NVD check vs SaaS inventory → alerts on new confirmed Critical/High |
  | `report` | `REPORT_INTERVAL_SEC` (weekly) | Markdown executive report → `reports/weekly/` |
  | `prune` | `PRUNE_INTERVAL_SEC` (daily) | Enforces `AUDIT_RETENTION_DAYS` (90-day target) |

## Dashboards

| Path | Purpose |
|---|---|
| `/attack-surface/` | Websites / endpoints / IPs tabs, attack events, scan drift, CSV export, live probe |
| `/threat-intel/` | Weekly CISA KEV + NVD advisories vs SaaS inventory (confirmed/possible matches) |
| `/cloud-landscape/` | Multi-cloud + on-prem security-gap matrix and scored gaps |
| `/risk-dashboard/` | Heat map, findings, controls tracker |
| `/vuln-triage/` | Prioritized CVE triage cards |
| `/exec-summary/` | Leadership snapshot (print/PDF friendly) |
| `/live-ops/` | SSE-streamed audit trail & alerts with filters/pause |
| `/bia-viewer/` | BIA + RTO/RPO anomalies |
| `/enterprise-arch/` | Product/service/provider mapping |
| `/mcp-monitor/` | Guard audit, alerts, masking status |

All dashboards are dependency-free vanilla HTML/JS/CSS served by the Go binary.

## API

Backward-compatible with the v1 routes (`/api/services`, `/api/vulnerabilities`,
`/api/findings`, `/api/controls`, `/api/images`, `/api/mcp/*`,
`/api/anomalies`, `/api/heatmap?source=`, `/api/protection-audit`, `/api/health`).

New:

```
GET  /api/asm/websites|endpoints|ips     scored exposures (sorted by risk desc)
GET  /api/asm/exposure                   portfolio rollup + exposure index
GET  /api/asm/events?asset=              attack telemetry
GET  /api/asm/scans                      seed + runtime scan history
POST /api/asm/scans {"trigger":"manual"} run scan, returns record + drift diff
GET  /api/asm/diff                       latest-vs-previous drift
GET  /api/asm/http-check?host=example.com live read-only security-header/TLS probe (SSRF-guarded)
GET  /api/saas/apps                      SaaS application inventory (CTI matching target)
GET  /api/cti/status                     last check meta + source health
GET  /api/cti/matches?status=&min_score=&source=  advisory↔inventory matches
POST /api/cti/check {"source":"auto|demo"} weekly CTI cycle (live w/ sample fallback)
GET  /api/cloud/accounts                 multi-cloud/on-prem account inventory
GET  /api/cloud/gaps                     provider posture, pillar matrix, scored gaps
GET  /api/sla                            SLA clock states for vulns + findings
GET  /api/mitre                          technique coverage aggregation
GET  /api/exec-summary                   leadership rollup
GET  /api/topology                       service graph (nodes/edges)
GET  /api/search?q=                      cross-entity search
GET  /api/inventory/gaps                 completeness audit
GET  /api/version                        version/build info
POST /api/mcp/invoke                     GUARDED MCP invocation (mask→policy→execute→audit→alert)
POST /api/admin/reload                   re-read seed data from disk
```

## Development

Go core API (no third-party modules):

```bash
cd services/core-api
go test ./...          # unit tests: masking, policy, risk parity, ASM scoring, API integration
go vet ./...
go run ./cmd/server    # serves on :8080 using repo-relative defaults
```

Node flows worker (stdlib only, built-in test runner):

```bash
cd services/flows
npm test               # node --test
npm start              # needs the core API reachable at SECOPS_API_URL
```

End-to-end smoke after `docker compose up`:

```bash
bash tests/smoke.sh          # PowerShell: ./tests/smoke.ps1
```

## Security model (Golden Rules)

1. **Read-only by default.** GitHub/Datadog integrations never write; policy is
   enforced in code (`internal/guard`) and audited on every attempt.
2. **Controlled write only.** ClickUp `create_task` and Slack `post_message`
   are the only allow-listed write ops — enforced by `TestOperationAllowed`.
3. **Everything is audited.** Every guarded call appends tamper-evident JSONL to
   `logs/mcp-audit/audit-YYYY-MM-DD.jsonl`; violations raise `alerts.jsonl`
   records surfaced live on the Live Ops dashboard.
4. **Mask before egress.** Secrets/PII patterns (AWS keys, GitHub/Slack tokens,
   JWTs, private keys, emails, SSNs, cards, phones…) are replaced before any
   payload is logged or forwarded — same regex set as the original platform.
5. **Human-in-the-loop.** Agents propose; humans dispose. No automated
   remediation exists anywhere in the platform.

The SSRF guard on `/api/asm/http-check` blocks loopback/RFC1918/link-local/
CGNAT/multicast targets at dial time — including across redirects.

## Layout

```
services/core-api/   Go module: cmd/server + internal/{model,risk,catalog,guard,asm,cti,cloud,api,store}
services/flows/      Node ESM: src/{scheduler,events,server,jobs/*} + test/
apps/                static dashboards served by the Go binary
data/seed/           ground-truth sample data (services, vulns, websites, endpoints, ips,
                     events, scans, saas-apps, cloud-inventory, cti-bulletin-sample)
data/runtime/        scan journal + CTI snapshot + flow-worker state (volume-mounted)
context/             org risk methodology, BIA, infrastructure map, risk register
agents/              agent definitions (security-genius, risk-oracle)
tests/               cross-platform smoke scripts
logs/mcp-audit/      generated audit/alert JSONL (90-day retention)
reports/weekly/      generated markdown reports
```

See [DEPLOY.md](DEPLOY.md) for production deployment guidance (Compose, ECS).
