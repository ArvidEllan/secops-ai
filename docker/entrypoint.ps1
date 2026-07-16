#!/usr/bin/env pwsh
# Container entrypoint. Optionally seeds demo MCP activity, then starts the web server.
$ErrorActionPreference = 'Stop'

if ($env:SECOPS_SEED_DEMO -eq 'true') {
    Write-Host "SECOPS_SEED_DEMO=true -> generating sample MCP activity..." -ForegroundColor Cyan
    try { & /app/scripts/Invoke-McpDemo.ps1 } catch { Write-Warning "demo seed failed: $($_.Exception.Message)" }
}

# serve.ps1 reads SECOPS_BIND and SECOPS_HTTP_PORT from the environment.
& /app/server/serve.ps1
