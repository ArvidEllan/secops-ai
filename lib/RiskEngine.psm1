<#
.SYNOPSIS
  RiskEngine - implements company X's risk methodology (context/risk-methodology.md):
  Impact x Likelihood scoring, likelihood derivation from vuln signals, risk bands,
  and 5x5 heat-map aggregation.
#>

function Get-TierImpact {
    <# .SYNOPSIS Maps a BIA service tier to an Impact score (1-5). #>
    param([string]$Tier)
    switch (($Tier).ToLower()) {
        'critical' { 5 } 'high' { 4 } 'medium' { 3 } 'low' { 2 } default { 1 }
    }
}

function Get-VulnLikelihood {
    <#
    .SYNOPSIS Derives Likelihood (1-5) from vulnerability signals per methodology section 4.
    #>
    param(
        [bool]$ExploitAvailable,
        [double]$EpssScore,
        [double]$CvssScore,
        [bool]$InternetExposed = $false
    )
    $l = 1
    if ($ExploitAvailable -and $EpssScore -ge 0.5)      { $l = 5 }
    elseif ($ExploitAvailable -and $EpssScore -ge 0.3)  { $l = 4 }
    elseif ($EpssScore -ge 0.3)                         { $l = 3 }
    elseif ($CvssScore -ge 9.0)                         { $l = 3 }
    elseif ($CvssScore -ge 7.0)                         { $l = 2 }
    else                                                { $l = 1 }

    if ($InternetExposed) { $l = [Math]::Min(5, $l + 1) }
    return [int]$l
}

function Get-RiskBand {
    <# .SYNOPSIS Maps a risk score (1-25) to a band. #>
    param([int]$Score)
    if     ($Score -ge 15) { 'Critical' }
    elseif ($Score -ge 10) { 'High' }
    elseif ($Score -ge 5)  { 'Medium' }
    else                   { 'Low' }
}

function Get-RiskScore {
    <# .SYNOPSIS Impact x Likelihood with band. #>
    param([Parameter(Mandatory)][int]$Impact, [Parameter(Mandatory)][int]$Likelihood)
    $score = $Impact * $Likelihood
    [PSCustomObject]@{
        impact     = $Impact
        likelihood = $Likelihood
        score      = $score
        band       = Get-RiskBand -Score $score
    }
}

function Invoke-VulnerabilityScoring {
    <#
    .SYNOPSIS Scores an array of vulnerability objects (as loaded from vulnerabilities.json).
              Uses the highest-tier affected service for Impact, and vuln signals for Likelihood.
    .PARAMETER Services  Optional service array to resolve internet_exposed per affected service.
    #>
    param(
        [Parameter(Mandatory)][object[]]$Vulnerabilities,
        [object[]]$Services = @()
    )
    $svcIndex = @{}
    foreach ($s in $Services) { $svcIndex[$s.id] = $s }

    foreach ($v in $Vulnerabilities) {
        $impact = 1; $exposed = $false
        foreach ($a in $v.affected_services) {
            $impact = [Math]::Max($impact, (Get-TierImpact -Tier $a.tier))
            if ($svcIndex.ContainsKey($a.service_id) -and $svcIndex[$a.service_id].internet_exposed) { $exposed = $true }
        }
        $likelihood = Get-VulnLikelihood -ExploitAvailable ([bool]$v.exploit_available) `
            -EpssScore ([double]$v.epss_score) -CvssScore ([double]$v.cvss_score) -InternetExposed $exposed
        $rs = Get-RiskScore -Impact $impact -Likelihood $likelihood

        $v | Add-Member -NotePropertyName risk_impact     -NotePropertyValue $rs.impact     -Force
        $v | Add-Member -NotePropertyName risk_likelihood -NotePropertyValue $rs.likelihood -Force
        $v | Add-Member -NotePropertyName risk_score      -NotePropertyValue $rs.score      -Force
        $v | Add-Member -NotePropertyName risk_band       -NotePropertyValue $rs.band       -Force
    }
    return $Vulnerabilities
}

function Get-RiskHeatmap {
    <#
    .SYNOPSIS Builds a 5x5 (likelihood x impact) heat-map count grid from scored items.
    .PARAMETER Items Objects exposing .risk_impact and .risk_likelihood (or .impact/.likelihood).
    #>
    param([Parameter(Mandatory)][object[]]$Items)

    # grid[likelihood][impact] ; both 1..5
    $grid = @{}
    for ($l=1; $l -le 5; $l++) { $grid["$l"] = @{'1'=0;'2'=0;'3'=0;'4'=0;'5'=0} }

    foreach ($it in $Items) {
        $imp = if ($it.PSObject.Properties.Name -contains 'risk_impact') { [int]$it.risk_impact } else { [int]$it.impact }
        $lik = if ($it.PSObject.Properties.Name -contains 'risk_likelihood') { [int]$it.risk_likelihood } else { [int]$it.likelihood }
        if ($imp -ge 1 -and $imp -le 5 -and $lik -ge 1 -and $lik -le 5) {
            $grid["$lik"]["$imp"]++
        }
    }
    return $grid
}

Export-ModuleMember -Function Get-TierImpact, Get-VulnLikelihood, Get-RiskBand, Get-RiskScore,
    Invoke-VulnerabilityScoring, Get-RiskHeatmap
