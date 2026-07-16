<#
.SYNOPSIS
  ServiceCatalog - loads the service/BIA catalog and implements dependency analysis:
  RTO/RPO anomaly detection and the serverless protection-coverage audit.
#>

$script:SecOpsRoot = Split-Path $PSScriptRoot -Parent

function Get-Services {
    <# .SYNOPSIS Loads the service catalog from data/seed/services.json. #>
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $script:SecOpsRoot 'data/seed/services.json' }
    return Get-Content $Path -Raw | ConvertFrom-Json
}

function Find-RtoAnomalies {
    <#
    .SYNOPSIS Applies the RTO/RPO anomaly rules from context/risk-methodology.md section 6.
    .OUTPUTS Array of anomaly records.
    #>
    param([Parameter(Mandatory)][object[]]$Services)

    $index = @{}
    foreach ($s in $Services) { $index[$s.id] = $s }
    $anomalies = New-Object System.Collections.Generic.List[object]
    $tierRank = @{ 'critical'=4; 'high'=3; 'medium'=2; 'low'=1 }

    foreach ($s in $Services) {
        foreach ($depId in $s.dependencies) {
            if (-not $index.ContainsKey($depId)) { continue }
            $dep = $index[$depId]

            # Rule 1: upstream dependency has a LONGER RTO than the downstream service relying on it.
            if ([double]$dep.rto_hours -gt [double]$s.rto_hours) {
                $anomalies.Add([PSCustomObject]@{
                    rule        = 'upstream_rto_longer_than_downstream'
                    severity    = 'high'
                    service     = $s.id
                    service_rto = $s.rto_hours
                    dependency  = $dep.id
                    dependency_rto = $dep.rto_hours
                    message     = "$($s.id) (RTO $($s.rto_hours)h) depends on $($dep.id) (RTO $($dep.rto_hours)h) - dependency cannot recover in time."
                })
            }

            # Rule 2: a Critical service depends on a non-critical service with a longer RTO.
            if ($s.tier -eq 'critical' -and $dep.tier -ne 'critical' -and [double]$dep.rto_hours -gt [double]$s.rto_hours) {
                $anomalies.Add([PSCustomObject]@{
                    rule        = 'critical_depends_on_slower_noncritical'
                    severity    = 'critical'
                    service     = $s.id
                    service_rto = $s.rto_hours
                    dependency  = $dep.id
                    dependency_rto = $dep.rto_hours
                    message     = "Critical service $($s.id) depends on non-critical $($dep.id) with a longer RTO."
                })
            }
        }
    }
    return $anomalies.ToArray()
}

function Get-ProtectionAudit {
    <#
    .SYNOPSIS Serverless protection-coverage audit (PRD 5.3).
              Determines coverage of API/App protection across serverless services.
    .PARAMETER ProtectedServiceIds  Ids known to have protection enabled (e.g. from Datadog ASM).
    #>
    param(
        [Parameter(Mandatory)][object[]]$Services,
        [string[]]$ProtectedServiceIds = @()
    )
    $serverless = @($Services | Where-Object { $_.type -eq 'serverless' })
    $rows = foreach ($s in $serverless) {
        [PSCustomObject]@{
            service    = $s.id
            owning_pod = $s.owning_pod
            tier       = $s.tier
            protected  = ($ProtectedServiceIds -contains $s.id)
        }
    }
    $total = $serverless.Count
    $protected = @($rows | Where-Object { $_.protected }).Count
    [PSCustomObject]@{
        total              = $total
        protected          = $protected
        unprotected        = $total - $protected
        coverage_percent   = if ($total -gt 0) { [Math]::Round(100.0 * $protected / $total, 1) } else { 0 }
        services           = $rows
        unprotected_list   = @($rows | Where-Object { -not $_.protected })
    }
}

Export-ModuleMember -Function Get-Services, Find-RtoAnomalies, Get-ProtectionAudit
