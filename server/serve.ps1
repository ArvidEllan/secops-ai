<#
.SYNOPSIS
  SecOps AI Platform web server. Zero external dependencies - uses System.Net.HttpListener.
  Serves the vibe-coded dashboards in ../apps and a JSON API backed by the lib/ modules.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\server\serve.ps1 -Port 8787
#>
[CmdletBinding()]
param(
    [int]$Port = 0,
    # Host to bind. 'localhost' for local dev; '+' (strong wildcard) inside a container so
    # port-mapped/external traffic can reach the listener. Overridable via SECOPS_BIND env var.
    [string]$Bind = ''
)

$ErrorActionPreference = 'Stop'
$Root    = Split-Path $PSScriptRoot -Parent
$AppRoot = Join-Path $Root 'apps'
$SeedDir = Join-Path $Root 'data/seed'
$AuditDir= Join-Path $Root 'logs/mcp-audit'

Import-Module (Join-Path $Root 'lib/McpGuard.psm1') -Force
Import-Module (Join-Path $Root 'lib/RiskEngine.psm1') -Force
Import-Module (Join-Path $Root 'lib/ServiceCatalog.psm1') -Force

if (-not (Test-Path $AuditDir)) { New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null }
if (-not $Bind) { $Bind = if ($env:SECOPS_BIND) { $env:SECOPS_BIND } else { 'localhost' } }

if ($Port -le 0) {
    if ($env:SECOPS_HTTP_PORT) {
        $Port = [int]$env:SECOPS_HTTP_PORT
    } else {
        $Port = 8787
        $envFile = Join-Path $Root '.env'
        if (Test-Path $envFile) {
            $m = Select-String -Path $envFile -Pattern '^\s*SECOPS_HTTP_PORT\s*=\s*(\d+)' | Select-Object -First 1
            if ($m) { $Port = [int]$m.Matches[0].Groups[1].Value }
        }
    }
}

# ---------- data helpers ----------
function Read-Seed([string]$Name) { Get-Content (Join-Path $SeedDir $Name) -Raw | ConvertFrom-Json }

function Get-ScoredVulns {
    $svc = Read-Seed 'services.json'
    $v   = Read-Seed 'vulnerabilities.json'
    Invoke-VulnerabilityScoring -Vulnerabilities $v -Services $svc
}

function Get-AuditRecords {
    $recs = New-Object System.Collections.Generic.List[object]
    Get-ChildItem -Path $AuditDir -Filter 'audit-*.jsonl' -ErrorAction SilentlyContinue |
        Sort-Object Name | ForEach-Object {
            Get-Content $_.FullName -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | ForEach-Object {
                try { $recs.Add(($_ | ConvertFrom-Json)) } catch {}
            }
        }
    $recs.ToArray()
}

function Get-AlertRecords {
    $file = Join-Path $AuditDir 'alerts.jsonl'
    if (-not (Test-Path $file)) { return @() }
    $out = New-Object System.Collections.Generic.List[object]
    Get-Content $file | Where-Object { $_.Trim() } | ForEach-Object { try { $out.Add(($_ | ConvertFrom-Json)) } catch {} }
    $out.ToArray()
}

function Get-McpSummary {
    $recs = Get-AuditRecords
    $servers = (Read-Seed 'mcp-servers.json')
    foreach ($s in $servers) {
        $r = @($recs | Where-Object { $_.server -eq $s.server })
        $s | Add-Member -NotePropertyName request_count -NotePropertyValue $r.Count -Force
        $s | Add-Member -NotePropertyName read_count    -NotePropertyValue (@($r | Where-Object { $_.operation_type -eq 'read' }).Count) -Force
        $s | Add-Member -NotePropertyName write_count   -NotePropertyValue (@($r | Where-Object { $_.operation_type -eq 'write' }).Count) -Force
        $s | Add-Member -NotePropertyName blocked_count -NotePropertyValue (@($r | Where-Object { -not $_.success }).Count) -Force
        $last = $r | Sort-Object timestamp | Select-Object -Last 1
        $s | Add-Member -NotePropertyName last_activity -NotePropertyValue ($(if ($last) { $last.timestamp } else { $null })) -Force
    }
    $servers
}

# ---------- routing ----------
function Get-ApiResponse([string]$Path, [System.Collections.Specialized.NameValueCollection]$Query) {
    switch -regex ($Path) {
        '^/api/services$'          { return (Read-Seed 'services.json') }
        '^/api/vulnerabilities$'   { return (Get-ScoredVulns) }
        '^/api/findings$'          { return (Read-Seed 'findings.json') }
        '^/api/controls$'          { return (Read-Seed 'controls.json') }
        '^/api/images$'            { return (Read-Seed 'images.json') }
        '^/api/mcp/servers$'       { return (Read-Seed 'mcp-servers.json') }
        '^/api/mcp/audit$'         { return (Get-AuditRecords) }
        '^/api/mcp/alerts$'        { return (Get-AlertRecords) }
        '^/api/mcp/summary$'       { return (Get-McpSummary) }
        '^/api/anomalies$'         { return (Find-RtoAnomalies -Services (Read-Seed 'services.json')) }
        '^/api/heatmap$' {
            $src = $Query['source']
            if ($src -eq 'findings') { return (Get-RiskHeatmap -Items (Read-Seed 'findings.json')) }
            return (Get-RiskHeatmap -Items (Get-ScoredVulns))
        }
        '^/api/protection-audit$' {
            # Protected ids derived from applied controls mentioning ASM / App protection.
            $protected = @( (Read-Seed 'controls.json') |
                Where-Object { $_.description -match 'ASM|protection' } |
                ForEach-Object { $_.services_protected } | Where-Object { $_ -ne 'all' } )
            return (Get-ProtectionAudit -Services (Read-Seed 'services.json') -ProtectedServiceIds $protected)
        }
        '^/api/health$' { return @{ status='ok'; time=(Get-Date).ToUniversalTime().ToString('o') } }
        default { return $null }
    }
}

$ContentTypes = @{
    '.html'='text/html; charset=utf-8'; '.js'='application/javascript; charset=utf-8'
    '.css'='text/css; charset=utf-8'; '.json'='application/json; charset=utf-8'
    '.svg'='image/svg+xml'; '.ico'='image/x-icon'; '.png'='image/png'
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://${Bind}:$Port/")
try {
    $listener.Start()
} catch {
    Write-Error "Could not start listener on ${Bind}:$Port. Try another port (-Port 9000) or bind (-Bind +). ($($_.Exception.Message))"
    exit 1
}

$displayHost = if ($Bind -in @('+','*','0.0.0.0')) { 'localhost' } else { $Bind }
Write-Host ""
Write-Host "  SecOps AI Platform  ->  http://${displayHost}:$Port/  (bind: $Bind)" -ForegroundColor Green
Write-Host "  Dashboards: risk-dashboard | vuln-triage | bia-viewer | enterprise-arch | mcp-monitor" -ForegroundColor DarkGray
Write-Host "  Press Ctrl+C to stop." -ForegroundColor DarkGray
Write-Host ""

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $res = $ctx.Response
        $path = $req.Url.AbsolutePath
        try {
            if ($path -eq '/') { $path = '/index.html' }
            elseif ($path.EndsWith('/')) { $path += 'index.html' }   # directory -> its index.html

            if ($path -like '/api/*') {
                $data = Get-ApiResponse -Path $path -Query $req.QueryString
                if ($null -eq $data) {
                    $res.StatusCode = 404
                    $bytes = [Text.Encoding]::UTF8.GetBytes('{"error":"not found"}')
                } else {
                    $json = $data | ConvertTo-Json -Depth 12
                    if ($data -is [array] -and $data.Count -eq 1) { $json = "[$json]" } # keep single-item arrays as arrays
                    $res.ContentType = 'application/json; charset=utf-8'
                    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
                }
                $res.OutputStream.Write($bytes, 0, $bytes.Length)
            }
            else {
                # static file from apps/
                $rel = $path.TrimStart('/')
                $full = Join-Path $AppRoot $rel
                if ((Test-Path $full) -and -not (Get-Item $full).PSIsContainer) {
                    $ext = [IO.Path]::GetExtension($full).ToLower()
                    $res.ContentType = $(if ($ContentTypes.ContainsKey($ext)) { $ContentTypes[$ext] } else { 'application/octet-stream' })
                    $bytes = [IO.File]::ReadAllBytes($full)
                    $res.OutputStream.Write($bytes, 0, $bytes.Length)
                } else {
                    $res.StatusCode = 404
                    $bytes = [Text.Encoding]::UTF8.GetBytes("404 Not Found: $path")
                    $res.OutputStream.Write($bytes, 0, $bytes.Length)
                }
            }
        } catch {
            $res.StatusCode = 500
            $msg = [Text.Encoding]::UTF8.GetBytes("500 Server Error: $($_.Exception.Message)")
            try { $res.OutputStream.Write($msg, 0, $msg.Length) } catch {}
        } finally {
            $res.OutputStream.Close()
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
    Write-Host "Server stopped." -ForegroundColor Yellow
}
