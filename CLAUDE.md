# SecOps AI Platform — Claude Code Project Instructions

This repository is an AI-powered Security Operations platform. It centralizes security
intelligence, automates vulnerability triage, produces contextual risk assessments,
and manages the external attack surface (websites, endpoints, IPs) by combining
codebase analysis, an organization risk methodology, and observability data.

## Golden Rules (non-negotiable)

1. **Read-Only by default.** The GitHub and Datadog integrations are *read-only*. NEVER
   perform, suggest, or generate code that performs write operations against them.
2. **Controlled write only.** ClickUp (create ticket) and Slack (post message) are the ONLY
   write-capable integrations, and only via their allow-listed operations.
3. **Everything is audited.** Every MCP tool invocation MUST pass through
   `services/core-api/internal/guard` (`Guard.Invoke`, exposed as `POST /api/mcp/invoke`)
   so it is masked, policy-checked, logged, and alertable.
4. **Mask before egress.** Sensitive data (API keys, credentials, PII) MUST be masked before
   any content is forwarded to an external service. See `ProtectSensitiveData`.
5. **Human-in-the-loop.** All remediation actions require explicit human approval. Agents
   propose; humans dispose.

## Layout

- `services/core-api/` — Go module: risk engine, attack-surface engine (ASM),
  MCP guard control plane (`internal/guard`), JSON API + static dashboard hosting
  (`cmd/server`). Zero third-party dependencies.
- `services/flows/` — Node.js worker (zero deps): scheduled jobs (surface scan,
  SLA watch, weekly report, audit prune) + SSE live activity stream (`/events`).
- `apps/`   — Vibe-coded dashboards (static HTML/JS served by the Go API).
- `context/`— Org risk methodology, BIA, risk register, infrastructure map (the ground truth).
- `data/seed/` — Sample data: services, vulnerabilities, findings, controls, images,
  mcp-servers, websites, endpoints, ips, events, scans, saas-apps,
  cloud-inventory, cti-bulletin-sample.
- `data/runtime/` — Scan journal + flow-worker state (shared volume).
- `tests/`  — Cross-platform smoke scripts; unit tests live next to the code
  (`*_test.go`, `test/*.test.mjs`).
- `logs/mcp-audit/` — Generated JSONL audit logs (90-day retention target).
- `reports/weekly/` — Generated reports.

## Runtime

Go core API + Node.js flows worker. Both fully dockerized:
`docker compose up -d --build`. No PowerShell, no Python, no npm packages.

## When acting as an agent here

- Correlate every finding to a concrete service in `context/infrastructure-map.md` / `data/seed`.
- Score risk with the exact org matrix in `context/risk-methodology.md` (Impact × Likelihood);
  exposure scoring rules are section 7 of that document.
- Reference existing controls from `context/risk-register.csv` before recommending new ones.
- Categorize recommendations as **likelihood reduction** vs **impact reduction**.
- Do NOT invent CVEs, services, or controls that are not grounded in the context or seed data.
- Invoke MCP tools ONLY through `POST /api/mcp/invoke` (the guard endpoint).
