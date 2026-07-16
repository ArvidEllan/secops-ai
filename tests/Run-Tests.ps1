<#
.SYNOPSIS
  Security-control test harness for the SecOps AI Platform.
  Verifies masking, read-only / controlled-write enforcement, audit logging, alerting,
  risk scoring, and RTO/RPO anomaly detection. Exits non-zero on any failure.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
#>
$Root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $Root 'lib/McpGuard.psm1') -Force
Import-Module (Join-Path $Root 'lib/RiskEngine.psm1') -Force
Import-Module (Join-Path $Root 'lib/ServiceCatalog.psm1') -Force

$script:pass = 0; $script:fail = 0
function Assert($name, [bool]$cond, $detail='') {
    if ($cond) { $script:pass++; Write-Host ("  PASS  " + $name) -ForegroundColor Green }
    else       { $script:fail++; Write-Host ("  FAIL  " + $name + $(if($detail){" -> $detail"})) -ForegroundColor Red }
}
$AuditDir = Join-Path $Root 'logs/mcp-audit'
function AuditCount { (Get-ChildItem $AuditDir -Filter 'audit-*.jsonl' -EA SilentlyContinue | Get-Content -EA SilentlyContinue | Where-Object {$_.Trim()}).Count }
function AlertCount { $f = Join-Path $AuditDir 'alerts.jsonl'; if (Test-Path $f) { (Get-Content $f | Where-Object {$_.Trim()}).Count } else { 0 } }

Write-Host "`n== 1. Data masking (secrets + PII) ==" -ForegroundColor Cyan
$secret = 'AKIAIOSFODNN7EXAMPLE'
$m = Protect-SensitiveData -InputText "email a@b.com aws $secret gh ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 pw password=hunter2xyz"
Assert 'secret flagged'        ($m.SensitiveDataDetected -eq $true)
Assert 'PII flagged'           ($m.PiiDetected -eq $true)
Assert 'raw AWS key removed'   (-not $m.Text.Contains($secret)) $m.Text
Assert 'raw email removed'     (-not $m.Text.Contains('a@b.com'))
Assert 'aws label recorded'    ($m.MaskedFields -contains 'aws_access_key')
Assert 'email label recorded'  ($m.MaskedFields -contains 'email')
$clean = Protect-SensitiveData -InputText 'service:payment-service status:error'
Assert 'clean text not flagged' (-not $clean.SensitiveDataDetected -and -not $clean.PiiDetected)

Write-Host "`n== 2. Read-only policy enforcement ==" -ForegroundColor Cyan
Assert 'github read allowed'      ((Test-McpOperationAllowed -Server github  -Tool get_file_contents -OperationType read).Allowed)
Assert 'datadog read allowed'     ((Test-McpOperationAllowed -Server datadog -Tool get_findings     -OperationType read).Allowed)
Assert 'github write BLOCKED'     (-not (Test-McpOperationAllowed -Server github  -Tool create_file    -OperationType write).Allowed)
Assert 'datadog write BLOCKED'    (-not (Test-McpOperationAllowed -Server datadog -Tool create_monitor -OperationType write).Allowed)

Write-Host "`n== 3. Controlled-write allow-list ==" -ForegroundColor Cyan
Assert 'clickup create_task allowed'   ((Test-McpOperationAllowed -Server clickup -Tool create_task  -OperationType write).Allowed)
Assert 'clickup delete_task BLOCKED'   (-not (Test-McpOperationAllowed -Server clickup -Tool delete_task -OperationType write).Allowed)
Assert 'slack post_message allowed'    ((Test-McpOperationAllowed -Server slack   -Tool post_message -OperationType write).Allowed)
Assert 'slack delete_message BLOCKED'  (-not (Test-McpOperationAllowed -Server slack -Tool delete_message -OperationType write).Allowed)

Write-Host "`n== 4. Operation-type inference (unknown verb not auto-write) ==" -ForegroundColor Cyan
Assert 'create_* inferred as write' ((Resolve-OperationType -Tool create_monitor) -eq 'write')
Assert 'get_* inferred as read'     ((Resolve-OperationType -Tool get_findings) -eq 'read')

Write-Host "`n== 5. Guarded call: audit + alert side effects ==" -ForegroundColor Cyan
$a0 = AuditCount; $al0 = AlertCount
$rBlock = Invoke-GuardedMcpCall -Server datadog -Tool create_monitor -OperationType write -Payload 'name:x'
Assert 'violation is blocked'          ($rBlock.Blocked -eq $true)
Assert 'violation raised an alert'     (@($rBlock.Alerts).Count -ge 1)
Assert 'blocked call still audited'    ((AuditCount) -gt $a0)
Assert 'alert persisted to alerts.jsonl' ((AlertCount) -gt $al0)

$a1 = AuditCount
$rOk = Invoke-GuardedMcpCall -Server github -Tool get_file_contents -OperationType read -Payload 'path:README.md'
Assert 'allowed read not blocked'      ($rOk.Blocked -eq $false)
Assert 'allowed read audited'          ((AuditCount) -gt $a1)

Write-Host "`n== 6. Masking happens inside the guard (egress protection) ==" -ForegroundColor Cyan
$rMask = Invoke-GuardedMcpCall -Server datadog -Tool search_logs -OperationType read -Payload "leaked AKIAIOSFODNN7EXAMPLE for admin@company-x.com"
Assert 'guard detected sensitive'      ($rMask.Audit.sensitive_data_detected -eq $true)
Assert 'guard detected PII'            ($rMask.Audit.pii_detected -eq $true)
Assert 'masked payload has no raw key' (-not $rMask.MaskedPayload.Contains('AKIAIOSFODNN7EXAMPLE'))

Write-Host "`n== 7. Risk scoring methodology ==" -ForegroundColor Cyan
Assert 'tier critical -> impact 5'   ((Get-TierImpact -Tier 'critical') -eq 5)
Assert 'exploit+high EPSS -> L5'     ((Get-VulnLikelihood -ExploitAvailable $true -EpssScore 0.71 -CvssScore 10) -eq 5)
Assert 'score 5x5 = 25 Critical'     ((Get-RiskScore -Impact 5 -Likelihood 5).band -eq 'Critical')
$svc = Get-Services
$scored = Invoke-VulnerabilityScoring -Vulnerabilities (Get-Content (Join-Path $Root 'data/seed/vulnerabilities.json') -Raw | ConvertFrom-Json) -Services $svc
$xz = $scored | Where-Object { $_.cve_id -eq 'CVE-2024-3094' }
Assert 'CVE-2024-3094 scored 25'     ($xz.risk_score -eq 25) "got $($xz.risk_score)"

Write-Host "`n== 8. Heatmap + RTO/RPO anomalies ==" -ForegroundColor Cyan
$hm = Get-RiskHeatmap -Items $scored
Assert 'heatmap has L5/I5 bucket'    ($hm['5']['5'] -ge 1)
$anom = Find-RtoAnomalies -Services $svc
Assert 'RTO anomaly detected'        (@($anom).Count -ge 1)
Assert 'anomaly names blockchain-indexer' (@($anom | Where-Object { $_.dependency -eq 'blockchain-indexer' }).Count -ge 1)

Write-Host "`n== 9. Unknown server is rejected ==" -ForegroundColor Cyan
$threw = $false
try { Get-McpPolicy -Server 'bogus' } catch { $threw = $true }
Assert 'unknown server throws'       $threw

Write-Host ("`n================ {0} passed / {1} failed ================" -f $script:pass, $script:fail) -ForegroundColor $(if($script:fail){'Red'}else{'Green'})
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
