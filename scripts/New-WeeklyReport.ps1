<#
.SYNOPSIS
  Weekly Codebase Security Review report (PRD 5.1). Aggregates findings, scored vulns,
  new controls, and RTO/RPO anomalies into a Markdown report under reports/weekly/.
#>
$Root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $Root 'lib/RiskEngine.psm1') -Force
Import-Module (Join-Path $Root 'lib/ServiceCatalog.psm1') -Force
function Seed($n){ Get-Content (Join-Path $Root "data/seed/$n") -Raw | ConvertFrom-Json }

$svc       = Seed 'services.json'
$vulns     = Invoke-VulnerabilityScoring -Vulnerabilities (Seed 'vulnerabilities.json') -Services $svc
$findings  = Seed 'findings.json'
$controls  = Seed 'controls.json'
$anomalies = Find-RtoAnomalies -Services $svc

$date = Get-Date -Format 'yyyy-MM-dd'
$crit = @($vulns | Where-Object { $_.risk_band -eq 'Critical' })

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("# Weekly Security Review - $date`n")
[void]$sb.AppendLine("## Summary")
[void]$sb.AppendLine("- Services cataloged: **$($svc.Count)**")
[void]$sb.AppendLine("- Open vulnerabilities: **$($vulns.Count)** (Critical risk: **$($crit.Count)**)")
[void]$sb.AppendLine("- Codebase findings: **$($findings.Count)**")
[void]$sb.AppendLine("- New controls this period: **$($controls.Count)**")
[void]$sb.AppendLine("- RTO/RPO anomalies: **$($anomalies.Count)**`n")

[void]$sb.AppendLine("## Top vulnerabilities by risk score")
[void]$sb.AppendLine("| CVE | Sev | Risk | Band | Service | Pod |")
[void]$sb.AppendLine("|-----|-----|------|------|---------|-----|")
foreach ($v in ($vulns | Sort-Object risk_score -Descending | Select-Object -First 10)) {
    $a = $v.affected_services[0]
    [void]$sb.AppendLine("| $($v.cve_id) | $($v.severity) | $($v.risk_score) | $($v.risk_band) | $($a.service_name) | $($a.owning_pod) |")
}

[void]$sb.AppendLine("`n## Codebase findings")
[void]$sb.AppendLine("| ID | Sev | Service | Description |")
[void]$sb.AppendLine("|----|-----|---------|-------------|")
foreach ($f in ($findings | Sort-Object { $_.impact * $_.likelihood } -Descending)) {
    [void]$sb.AppendLine("| $($f.id) | $($f.severity) | $($f.affected_service) | $($f.description) |")
}

[void]$sb.AppendLine("`n## New controls applied")
foreach ($c in $controls) { [void]$sb.AppendLine("- **$($c.date_applied)** $($c.description) _($($c.control_type))_") }

[void]$sb.AppendLine("`n## RTO/RPO anomalies")
if ($anomalies.Count) { foreach ($a in $anomalies) { [void]$sb.AppendLine("- [$($a.severity)] $($a.message)") } }
else { [void]$sb.AppendLine("- None detected.") }

$out = Join-Path $Root ("reports/weekly/security-review-$date.md")
[System.IO.File]::WriteAllText($out, $sb.ToString(), [System.Text.Encoding]::UTF8)
Write-Host "Report written: $out" -ForegroundColor Green
