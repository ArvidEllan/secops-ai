# Cross-platform smoke test for the SecOps AI Platform (Windows).
# Usage: powershell -ExecutionPolicy Bypass -File .\tests\smoke.ps1 [-ApiBase http://127.0.0.1:8787] [-FlowsBase http://127.0.0.1:9090]
[CmdletBinding()]
param(
    [string]$ApiBase = 'http://127.0.0.1:8787',
    [string]$FlowsBase = 'http://127.0.0.1:9090'
)
$script:pass = 0; $script:fail = 0

function Check($name, $url, $expect) {
    try {
        $body = Invoke-RestMethod -Uri $url -TimeoutSec 5
        if ("$body" -match $expect) { Write-Host "  PASS  $name" -ForegroundColor Green; $script:pass++ }
        else { Write-Host "  FAIL  $name (no '$expect' in response)" -ForegroundColor Red; $script:fail++ }
    } catch {
        Write-Host "  FAIL  $name ($($_.Exception.Message))" -ForegroundColor Red; $script:fail++
    }
}

function CheckStatus($name, $method, $url, $bodyJson, $want) {
    try {
        if ($null -ne $bodyJson) {
            $r = Invoke-WebRequest -UseBasicParsing -Uri $url -Method $method -ContentType 'application/json' -Body $bodyJson -TimeoutSec 5
        } else {
            $r = Invoke-WebRequest -UseBasicParsing -Uri $url -Method $method -TimeoutSec 5
        }
        $code = [int]$r.StatusCode
    } catch {
        $code = try { [int]$_.Exception.Response.StatusCode } catch { 0 }
    }
    if ($code -eq $want) { Write-Host "  PASS  $name" -ForegroundColor Green; $script:pass++ }
    else { Write-Host "  FAIL  $name (got $code want $want)" -ForegroundColor Red; $script:fail++ }
}

Write-Host "== Core API ==" -ForegroundColor Cyan
Check 'health'            "$ApiBase/api/health"            '"status":"ok"'
Check 'services seeded'   "$ApiBase/api/services"          'payments-engine'
Check 'vulns scored'      "$ApiBase/api/vulnerabilities"   'risk_band'
Check 'asm websites'      "$ApiBase/api/asm/websites"      'tls_grade'
Check 'asm endpoints'     "$ApiBase/api/asm/endpoints"     'unauthenticated_endpoint'
Check 'asm ips'           "$ApiBase/api/asm/ips"           'risky_port'
Check 'exposure index'    "$ApiBase/api/asm/exposure"      'exposure_index'
Check 'sla clock'         "$ApiBase/api/sla"               'breached'
Check 'mitre coverage'    "$ApiBase/api/mitre"             'T11'
Check 'exec summary'      "$ApiBase/api/exec-summary"      'top_risks'
Check 'search finds CVE'  "$ApiBase/api/search?q=3094"     'CVE-2024-3094'
Check 'inventory gaps'    "$ApiBase/api/inventory/gaps"    'unmapped_asset'
Check 'saas inventory'    "$ApiBase/saas/apps"             'confluence'
Check 'cloud landscape'   "$ApiBase/cloud/gaps"            'matrix'

Write-Host "`n== Guard control plane ==" -ForegroundColor Cyan
CheckStatus 'github write blocked' POST "$ApiBase/api/mcp/invoke" `
    '{"server":"github","tool":"create_file","operation_type":"write","payload":"x"}' 403
CheckStatus 'slack post_message allowed' POST "$ApiBase/api/mcp/invoke" `
    '{"server":"slack","tool":"post_message","operation_type":"write","payload":{"text":"smoke"}}' 200

Write-Host "`n== SSRF guard ==" -ForegroundColor Cyan
CheckStatus 'private target refused' GET "$ApiBase/api/asm/http-check?host=127.0.0.1" $null 403

Write-Host "`n== CTI ==" -ForegroundColor Cyan
CheckStatus 'cti demo check runs' POST "$ApiBase/api/cti/check" '{"source":"demo"}' 200

Write-Host "`n== Flows worker ==" -ForegroundColor Cyan
Check 'healthz'     "$FlowsBase/healthz"      '"status":"ok"'
Check 'jobs status' "$FlowsBase/jobs/status"  '"scan"'

Write-Host ("`n================ {0} passed / {1} failed ================" -f $script:pass, $script:fail) -ForegroundColor $(if($script:fail){'Red'}else{'Green'})
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
