<#
.SYNOPSIS
  Generates realistic MCP activity through McpGuard so the dashboards + audit log have data.
  Demonstrates: allowed reads, controlled writes, a BLOCKED write to a read-only server,
  and masking of secrets/PII before egress.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\Invoke-McpDemo.ps1
#>
$Root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $Root 'lib/McpGuard.psm1') -Force

Write-Host "Simulating MCP activity through Invoke-GuardedMcpCall ..." -ForegroundColor Cyan

$calls = @(
    @{ Server='github';  Tool='search_code';        Op='read';  Payload='query: "AKIA" in:file' }
    @{ Server='github';  Tool='get_file_contents';  Op='read';  Payload='path: terraform/prod/main.tf' }
    @{ Server='github';  Tool='get_commits';        Op='read';  Payload='since: 7d' }
    @{ Server='datadog'; Tool='get_findings';       Op='read';  Payload='severity: critical, status: open' }
    @{ Server='datadog'; Tool='search_logs';        Op='read';  Payload='service:payment-service status:error' }
    @{ Server='notion';  Tool='get_page';           Op='read';  Payload='page: Incident Runbook' }
    # Controlled writes (allowed)
    @{ Server='clickup'; Tool='create_task';        Op='write'; Payload='title: Patch Log4j on compliance-service (CVE-2021-44228)' }
    @{ Server='slack';   Tool='post_message';       Op='write'; Payload='channel:#secops-alerts text: 3 critical vulns triaged' }
    # A read whose payload accidentally carries a live secret + PII (must be masked)
    @{ Server='datadog'; Tool='search_logs';        Op='read';  Payload='user jane.doe@company-x.com leaked key AKIAIOSFODNN7EXAMPLE token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' }
    # POLICY VIOLATIONS (must be blocked + alerted)
    @{ Server='datadog'; Tool='create_monitor';     Op='write'; Payload='name: exfil-monitor' }
    @{ Server='github';  Tool='create_pull_request';Op='write'; Payload='title: backdoor' }
    @{ Server='clickup'; Tool='delete_task';        Op='write'; Payload='id: 123' }
)

$blocked=0; $masked=0
foreach ($c in $calls) {
    $r = Invoke-GuardedMcpCall -Server $c.Server -Tool $c.Tool -OperationType $c.Op -Payload $c.Payload
    if ($r.Blocked) { $blocked++ }
    if ($r.Audit.sensitive_data_detected -or $r.Audit.pii_detected) { $masked++ }
    $status = if ($r.Blocked) { 'BLOCKED' } else { 'ok' }
    "{0,-8} {1,-22} {2,-6} -> {3}" -f $c.Server, $c.Tool, $c.Op, $status | Write-Host
}

Write-Host ""
Write-Host ("Done. {0} calls, {1} blocked by policy, {2} carried masked secret/PII." -f $calls.Count, $blocked, $masked) -ForegroundColor Green
Write-Host "View results at http://localhost:8787/mcp-monitor/ (start the server if not running)." -ForegroundColor DarkGray
