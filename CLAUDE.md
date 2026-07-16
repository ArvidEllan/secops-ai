# SecOps AI Platform — Claude Code Project Instructions

This repository is an AI-powered Security Operations platform. It centralizes security
intelligence, automates vulnerability triage, and produces contextual risk assessments by
combining codebase analysis, an organization risk methodology, and observability data.

## Golden Rules (non-negotiable)

1. **Read-Only by default.** The GitHub and Datadog integrations are *read-only*. NEVER
   perform, suggest, or generate code that performs write operations against them.
2. **Controlled write only.** ClickUp (create ticket) and Slack (post message) are the ONLY
   write-capable integrations, and only via their allow-listed operations.
3. **Everything is audited.** Every MCP tool invocation MUST pass through `lib/McpGuard.psm1`
   (`Invoke-GuardedMcpCall`) so it is masked, policy-checked, logged, and alertable.
4. **Mask before egress.** Sensitive data (API keys, credentials, PII) MUST be masked before
   any content is forwarded to an external service. See `Protect-SensitiveData`.
5. **Human-in-the-loop.** All remediation actions require explicit human approval. Agents
   propose; humans dispose.

## Layout

- `agents/`   — Agent definitions (`security-genius.md`, `risk-oracle.md`).
- `context/`  — Org risk methodology, BIA, risk register, infrastructure map (the ground truth).
- `lib/`      — PowerShell security modules (audit guard, risk engine, service catalog).
- `server/`   — Zero-dependency HttpListener web server (`serve.ps1`).
- `apps/`     — Vibe-coded dashboards (static HTML/JS served by `serve.ps1`).
- `scripts/`  — Operational workflows (MCP demo, weekly report).
- `tests/`    — Security-control test harness (`Run-Tests.ps1`).
- `data/seed/`— Sample data so the platform runs and is testable out of the box.
- `logs/mcp-audit/` — Generated JSONL audit logs (90-day retention target).
- `reports/weekly/` — Generated reports.

## Runtime

The platform is written to run on **stock Windows PowerShell 5.1 + .NET** — no Python, Node,
or package installs required. `server/serve.ps1` uses `System.Net.HttpListener`.

## When acting as an agent here

- Correlate every finding to a concrete service in `context/infrastructure-map.md` / `data/seed`.
- Score risk with the exact org matrix in `context/risk-methodology.md` (Impact × Likelihood).
- Reference existing controls from `context/risk-register.csv` before recommending new ones.
- Categorize recommendations as **likelihood reduction** vs **impact reduction**.
- Do NOT invent CVEs, services, or controls that are not grounded in the context or seed data.
