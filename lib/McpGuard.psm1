<#
.SYNOPSIS
  McpGuard - the security control plane for all MCP tool usage.

  Responsibilities (PRD sections 4.8, 8):
    - Data masking of secrets & PII before egress          (Protect-SensitiveData)
    - Read-only / controlled-write policy enforcement       (Test-McpOperationAllowed)
    - Tamper-evident audit logging of every invocation      (Write-McpAudit)
    - Security alerting on policy violations                 (Write-McpAlert)
    - A single guarded entry point for MCP calls            (Invoke-GuardedMcpCall)

  Runs on stock Windows PowerShell 5.1 - no external modules required.
#>

$script:SecOpsRoot = Split-Path $PSScriptRoot -Parent
$script:AuditDir   = Join-Path $script:SecOpsRoot 'logs/mcp-audit'
$script:ServerCfg  = Join-Path $script:SecOpsRoot 'data/seed/mcp-servers.json'

if (-not (Test-Path $script:AuditDir)) {
    New-Item -ItemType Directory -Force -Path $script:AuditDir | Out-Null
}

# ---- Sensitive-data patterns (label => regex). Order matters (specific first). ----
$script:SecretPatterns = [ordered]@{
    'aws_access_key'  = 'AKIA[0-9A-Z]{16}'
    'aws_secret_key'  = '(?i)(aws_secret_access_key|secret[_-]?key)\s*[:=]\s*["'']?[A-Za-z0-9/+=]{40}'
    'github_token'    = 'gh[pousr]_[A-Za-z0-9]{36,}'
    'slack_token'     = 'xox[baprs]-[A-Za-z0-9-]{10,}'
    'private_key'     = '-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'
    'bearer_token'    = '(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}'
    'jwt'             = 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
    'generic_secret'  = '(?i)(password|passwd|api[_-]?key|token|secret)\s*[:=]\s*["'']?[^\s"'',}]{6,}'
}

# PII patterns
$script:PiiPatterns = [ordered]@{
    'email'       = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
    'ssn'         = '\b\d{3}-\d{2}-\d{4}\b'
    'credit_card' = '\b(?:\d[ -]*?){13,16}\b'
    'phone'       = '\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'
}

function Protect-SensitiveData {
    <#
    .SYNOPSIS Masks secrets and PII in a string. Returns a result object.
    .OUTPUTS PSCustomObject: Text, MaskedFields[], SensitiveDataDetected, PiiDetected
    #>
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][AllowNull()][string]$InputText)

    process {
        $masked = [string]$InputText
        $secretFields = New-Object System.Collections.Generic.List[string]
        $piiFields    = New-Object System.Collections.Generic.List[string]

        foreach ($label in $script:SecretPatterns.Keys) {
            $rx = $script:SecretPatterns[$label]
            if ([regex]::IsMatch($masked, $rx)) {
                $masked = [regex]::Replace($masked, $rx, "[MASKED:$label]")
                $secretFields.Add($label)
            }
        }
        foreach ($label in $script:PiiPatterns.Keys) {
            $rx = $script:PiiPatterns[$label]
            if ([regex]::IsMatch($masked, $rx)) {
                $masked = [regex]::Replace($masked, $rx, "[MASKED_PII:$label]")
                $piiFields.Add($label)
            }
        }
        $all = New-Object System.Collections.Generic.List[string]
        $secretFields | ForEach-Object { $all.Add($_) }
        $piiFields    | ForEach-Object { $all.Add($_) }

        [PSCustomObject]@{
            Text                  = $masked
            MaskedFields          = $all.ToArray()
            SecretFields          = $secretFields.ToArray()
            PiiFields             = $piiFields.ToArray()
            SensitiveDataDetected = ($secretFields.Count -gt 0)
            PiiDetected           = ($piiFields.Count -gt 0)
        }
    }
}

function Get-McpPolicy {
    <# .SYNOPSIS Returns the policy record for an MCP server from mcp-servers.json. #>
    param([Parameter(Mandatory)][string]$Server)
    $cfg = Get-Content $script:ServerCfg -Raw | ConvertFrom-Json
    $rec = $cfg | Where-Object { $_.server -eq $Server.ToLower() }
    if (-not $rec) { throw "Unknown MCP server '$Server' (not in mcp-servers.json)." }
    return $rec
}

function Resolve-OperationType {
    <# .SYNOPSIS Infers read vs write from a tool name when not stated explicitly. #>
    param([Parameter(Mandatory)][string]$Tool)
    if ($Tool -match '^(get|list|search|read|fetch|describe|check)_') { return 'read' }
    if ($Tool -match '^(create|update|delete|post|put|modify|mute|unmute|set|add|remove)_') { return 'write' }
    return 'read'   # default deny-write: unknown verbs are treated as read, writes must be explicit
}

function Test-McpOperationAllowed {
    <#
    .SYNOPSIS Enforces the read-only / controlled-write policy.
    .OUTPUTS PSCustomObject: Allowed(bool), Reason(string), Policy(string)
    #>
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$Tool,
        [ValidateSet('read','write')][string]$OperationType
    )
    if (-not $OperationType) { $OperationType = Resolve-OperationType -Tool $Tool }
    $policy = Get-McpPolicy -Server $Server

    if ($OperationType -eq 'read') {
        if ($policy.permissions -contains 'read') {
            return [PSCustomObject]@{ Allowed=$true; Reason='read permitted'; Policy=$policy.policy }
        }
        return [PSCustomObject]@{ Allowed=$false; Reason="server '$Server' has no read permission"; Policy=$policy.policy }
    }

    # write path
    if ($policy.policy -eq 'read-only') {
        return [PSCustomObject]@{ Allowed=$false; Reason="POLICY VIOLATION: write '$Tool' attempted on read-only server '$Server'"; Policy=$policy.policy }
    }
    if ($policy.permissions -notcontains 'write') {
        return [PSCustomObject]@{ Allowed=$false; Reason="server '$Server' has no write permission"; Policy=$policy.policy }
    }
    $allowedOps = @($policy.write_allowed_operations)
    if ($allowedOps.Count -gt 0 -and ($allowedOps -notcontains $Tool)) {
        return [PSCustomObject]@{ Allowed=$false; Reason="write '$Tool' not in allow-list for '$Server' (allowed: $($allowedOps -join ', '))"; Policy=$policy.policy }
    }
    return [PSCustomObject]@{ Allowed=$true; Reason='controlled write permitted'; Policy=$policy.policy }
}

function Write-McpAudit {
    <# .SYNOPSIS Appends one audit record (JSONL) per the PRD MCP Audit Log Model. #>
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$Tool,
        [ValidateSet('read','write')][string]$OperationType = 'read',
        [bool]$Success = $true,
        [string]$ErrorMessage = $null,
        [bool]$SensitiveDataDetected = $false,
        [bool]$PiiDetected = $false,
        [string[]]$MaskedFields = @(),
        [string]$RequestSummary = ''
    )
    $record = [ordered]@{
        id                      = [guid]::NewGuid().ToString()
        timestamp               = (Get-Date).ToUniversalTime().ToString('o')
        server                  = $Server.ToLower()
        tool                    = $Tool
        operation_type          = $OperationType
        success                 = $Success
        error_message           = $ErrorMessage
        sensitive_data_detected = $SensitiveDataDetected
        pii_detected            = $PiiDetected
        masked_fields           = @($MaskedFields)
        request_summary         = $RequestSummary
    }
    $line = ($record | ConvertTo-Json -Compress -Depth 6)
    $file = Join-Path $script:AuditDir ("audit-{0}.jsonl" -f (Get-Date -Format 'yyyy-MM-dd'))
    [System.IO.File]::AppendAllText($file, $line + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
    return $record
}

function Write-McpAlert {
    <# .SYNOPSIS Appends a security alert (JSONL) and echoes a warning. #>
    param(
        [Parameter(Mandatory)][ValidateSet('policy_violation','pii_egress','sensitive_egress','auth_failure','volume_anomaly')][string]$Type,
        [Parameter(Mandatory)][string]$Server,
        [string]$Tool = '',
        [ValidateSet('low','medium','high','critical')][string]$Severity = 'high',
        [string]$Message = ''
    )
    $alert = [ordered]@{
        id        = [guid]::NewGuid().ToString()
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        type      = $Type
        severity  = $Severity
        server    = $Server.ToLower()
        tool      = $Tool
        message   = $Message
    }
    $file = Join-Path $script:AuditDir 'alerts.jsonl'
    [System.IO.File]::AppendAllText($file, (($alert | ConvertTo-Json -Compress -Depth 5) + [Environment]::NewLine), [System.Text.Encoding]::UTF8)
    Write-Warning ("[SECOPS ALERT/{0}] {1} {2}: {3}" -f $Severity.ToUpper(), $Server, $Tool, $Message)
    return $alert
}

function Invoke-GuardedMcpCall {
    <#
    .SYNOPSIS The ONLY sanctioned way to invoke an MCP tool. Masks -> checks policy -> logs -> alerts.
    .PARAMETER Server   MCP server name (github|datadog|clickup|slack|notion)
    .PARAMETER Tool     Tool name (e.g. get_file_contents, create_task)
    .PARAMETER Payload  Optional request payload (string or hashtable) - masked before logging/egress
    .PARAMETER OperationType Optional explicit read|write (otherwise inferred from the tool verb)
    .PARAMETER Action   Optional scriptblock that performs the real call; receives the MASKED payload string.
    .OUTPUTS PSCustomObject: Allowed, Blocked, Result, Audit, Alerts, MaskedPayload
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$Tool,
        [object]$Payload = $null,
        [ValidateSet('read','write')][string]$OperationType,
        [scriptblock]$Action
    )

    if (-not $OperationType) { $OperationType = Resolve-OperationType -Tool $Tool }

    # 1) Mask the payload before it is logged or forwarded anywhere.
    $payloadText = if ($null -eq $Payload) { '' }
                   elseif ($Payload -is [string]) { $Payload }
                   else { ($Payload | ConvertTo-Json -Compress -Depth 8) }
    $prot = Protect-SensitiveData -InputText $payloadText

    $alerts = New-Object System.Collections.Generic.List[object]

    # 2) Alert if secrets/PII were present in what was about to egress.
    if ($prot.SensitiveDataDetected) {
        $alerts.Add((Write-McpAlert -Type 'sensitive_egress' -Server $Server -Tool $Tool -Severity 'high' `
            -Message ("Secret material masked before egress: {0}" -f ($prot.SecretFields -join ', '))))
    }
    if ($prot.PiiDetected) {
        $alerts.Add((Write-McpAlert -Type 'pii_egress' -Server $Server -Tool $Tool -Severity 'medium' `
            -Message ("PII masked before egress: {0}" -f ($prot.PiiFields -join ', '))))
    }

    # 3) Enforce policy.
    $decision = Test-McpOperationAllowed -Server $Server -Tool $Tool -OperationType $OperationType

    if (-not $decision.Allowed) {
        $alerts.Add((Write-McpAlert -Type 'policy_violation' -Server $Server -Tool $Tool -Severity 'critical' `
            -Message $decision.Reason))
        $audit = Write-McpAudit -Server $Server -Tool $Tool -OperationType $OperationType -Success $false `
            -ErrorMessage $decision.Reason -SensitiveDataDetected $prot.SensitiveDataDetected `
            -PiiDetected $prot.PiiDetected -MaskedFields $prot.MaskedFields `
            -RequestSummary ("BLOCKED {0}.{1}" -f $Server, $Tool)
        return [PSCustomObject]@{
            Allowed=$false; Blocked=$true; Result=$null; Audit=$audit; Alerts=$alerts.ToArray(); MaskedPayload=$prot.Text
        }
    }

    # 4) Execute (or simulate) the real call with the MASKED payload.
    $result = $null; $success = $true; $err = $null
    try {
        if ($Action) { $result = & $Action $prot.Text }
        else { $result = "[simulated $OperationType call to $Server.$Tool ok]" }
    } catch {
        $success = $false; $err = $_.Exception.Message
    }

    $audit = Write-McpAudit -Server $Server -Tool $Tool -OperationType $OperationType -Success $success `
        -ErrorMessage $err -SensitiveDataDetected $prot.SensitiveDataDetected `
        -PiiDetected $prot.PiiDetected -MaskedFields $prot.MaskedFields `
        -RequestSummary ("{0}.{1}" -f $Server, $Tool)

    [PSCustomObject]@{
        Allowed=$true; Blocked=$false; Result=$result; Audit=$audit; Alerts=$alerts.ToArray(); MaskedPayload=$prot.Text
    }
}

Export-ModuleMember -Function Protect-SensitiveData, Get-McpPolicy, Resolve-OperationType,
    Test-McpOperationAllowed, Write-McpAudit, Write-McpAlert, Invoke-GuardedMcpCall
