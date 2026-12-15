#Requires -Version 5.1
<#
.SYNOPSIS
    Install & register the in-guest helper services (hidden at logon).

.DESCRIPTION
    Two background services are registered as logon scheduled tasks under the
    current user (interactive token, highest privileges):

      1) windows-mcp  - third-party SSE MCP server (pip package `windows-mcp`,
                        CursorTouch/Windows-MCP). Listens on :8000, started
                        hidden through wscript.exe + start-server-hidden.vbs.
      2) vm-agent     - self-contained vm_agent.py daemon on :8001: POST /cmd
                        runs PowerShell, GET /shot returns a JPEG screenshot,
                        GET /ping health check. Unauthenticated - only expose
                        it on an isolated / host-only network.

    Nothing here is anti-VM specific; this is the remote-control plumbing
    used while developing the bypass (agent-facing command + screenshot).

.PARAMETER Python
    Path to python.exe. Default: `python` from PATH.

.PARAMETER McpVersion
    Pin a windows-mcp version (e.g. "0.8.5"). Default: latest.

.PARAMETER AllowHostIp
    Optional IP/CIDR of the host machine to add to config.toml ip_allowlist
    (in addition to 127.0.0.1/32). e.g. "192.0.2.10/32".

.PARAMETER SkipInstall
    Do not run pip (windows-mcp already installed).

.PARAMETER SkipAgent
    Do not deploy/register vm-agent (only windows-mcp).

.EXAMPLE
    .\setup-windows-mcp.ps1 -AllowHostIp "192.0.2.10/32"
#>
[CmdletBinding()]
param(
    [string]$Python = '',
    [string]$McpVersion = '',
    [string]$AllowHostIp = '',
    [int]$McpPort = 8000,
    [int]$AgentPort = 8001,
    [string]$Collector = '',
    [string]$VmId = '',
    [string]$PkiCert = '',
    [string]$PkiKey = '',
    [string]$PkiCa = '',
    [string]$PkiPassword = '',
    [switch]$SkipInstall,
    [switch]$SkipAgent
)

$ErrorActionPreference = 'Stop'

function Fail([string]$msg) {
    Write-Host "[!] $msg" -ForegroundColor Red
    exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail 'Run this script from an elevated PowerShell (Run as Administrator).' }

# --- python -----------------------------------------------------------------
if (-not $Python) {
    $c = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($c) { $Python = $c.Source }
}
if (-not $Python -or -not (Test-Path -LiteralPath $Python)) {
    Fail 'python.exe not found. Pass -Python "<full path to python.exe>".'
}
Write-Host "[*] python : $Python"

# --- install windows-mcp ----------------------------------------------------
if (-not $SkipInstall) {
    $spec = 'windows-mcp'
    if ($McpVersion) { $spec = "windows-mcp==$McpVersion" }
    Write-Host "[*] pip install $spec ..."
    & $Python -m pip install --upgrade --disable-pip-version-check $spec
    if ($LASTEXITCODE -ne 0) { Fail "pip install failed (exit $LASTEXITCODE)." }
} else {
    Write-Host '[*] Skipping pip install (-SkipInstall).'
}

$base = Join-Path $env:USERPROFILE '.windows-mcp'
New-Item -ItemType Directory -Force -Path $base | Out-Null

# --- config.toml (keep existing) --------------------------------------------
$cfgPath = Join-Path $base 'config.toml'
if (Test-Path -LiteralPath $cfgPath) {
    Write-Host "[*] config.toml exists, kept: $cfgPath"
} else {
    $hex = -join (1..48 | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
    $ips = @('127.0.0.1/32')
    if ($AllowHostIp) { $ips = @($AllowHostIp) + $ips }
    $ipLine = ($ips | ForEach-Object { '"' + $_ + '"' }) -join ', '
    $toml = @"
[server]
transport = "sse"
host = "0.0.0.0"
port = $McpPort
auth_key = "$hex"

[security]
ip_allowlist = [$ipLine]
"@
    Set-Content -LiteralPath $cfgPath -Value $toml -Encoding ASCII
    Write-Host "[+] wrote config.toml (auth_key randomized, ip_allowlist=$ipLine)"
}

# --- start-server.cmd + hidden launcher -------------------------------------
$serverCmd = Join-Path $base 'start-server.cmd'
$serverLines = @(
    '@echo off'
    'setlocal'
    ('cd /d "' + $base + '"')
    ':loop'
    ('"' + $Python + '" -m windows_mcp serve --transport sse --host 0.0.0.0 --port ' + $McpPort +
        ' 1>>"' + $base + '\server.log" 2>>"' + $base + '\server.error.log"')
    ('"' + $Python + '" -c "import time; time.sleep(2)"')
    'goto loop'
)
Set-Content -LiteralPath $serverCmd -Value $serverLines -Encoding ASCII

$vbsDst = Join-Path $base 'start-server-hidden.vbs'
$vbsSrc = Join-Path $PSScriptRoot 'start-server-hidden.vbs'
if (Test-Path -LiteralPath $vbsSrc) {
    Copy-Item -LiteralPath $vbsSrc -Destination $vbsDst -Force
} else {
    $vbs = @(
        'Set sh = CreateObject("WScript.Shell")'
        'cmd = sh.ExpandEnvironmentStrings("%USERPROFILE%\.windows-mcp\start-server.cmd")'
        'sh.Run "cmd.exe /c """ & cmd & """", 0, False'
    )
    Set-Content -LiteralPath $vbsDst -Value $vbs -Encoding ASCII
}
Write-Host "[+] wrote $serverCmd / start-server-hidden.vbs"

# --- vm-agent ---------------------------------------------------------------
$agentCmd = $null
if (-not $SkipAgent) {
    $agentSrc = Join-Path $PSScriptRoot 'vm_agent.py'
    if (-not (Test-Path -LiteralPath $agentSrc)) { Fail "vm_agent.py not found: $agentSrc" }
    Copy-Item -LiteralPath $agentSrc -Destination (Join-Path $base 'vm_agent.py') -Force
    $envLines = @()
    if ($Collector -or $VmId) {
        if (-not ($Collector -and $VmId -and $PkiCert -and $PkiKey -and $PkiCa)) {
            Fail 'heartbeat needs -Collector, -VmId, -PkiCert, -PkiKey and -PkiCa together.'
        }
        $pkiDir = Join-Path $base 'pki'
        New-Item -ItemType Directory -Force -Path $pkiDir | Out-Null
        Copy-Item -LiteralPath $PkiCa -Destination (Join-Path $pkiDir 'ca.crt') -Force
        Copy-Item -LiteralPath $PkiCert -Destination (Join-Path $pkiDir 'client.crt') -Force
        Copy-Item -LiteralPath $PkiKey -Destination (Join-Path $pkiDir 'client.key') -Force
        $envLines += ('set "VM_BRIDGE_COLLECTOR=' + $Collector + '"')
        $envLines += ('set "VM_BRIDGE_VM_ID=' + $VmId + '"')
        if ($PkiPassword) { $envLines += ('set "VM_BRIDGE_PKI_PASSWORD=' + $PkiPassword + '"') }
        Write-Host "[+] heartbeat: $VmId -> $Collector (certs in $pkiDir)"
    }
    $agentCmd = Join-Path $base 'start-agent.cmd'
    $agentLines = @(
        '@echo off'
        'setlocal'
        ('cd /d "' + $base + '"')
    ) + $envLines + @(
        ':loop'
        ('"' + $Python + '" "' + $base + '\vm_agent.py" ' + $AgentPort +
            ' 1>>"' + $base + '\vm_agent.log" 2>>"' + $base + '\vm_agent.err.log"')
        ('"' + $Python + '" -c "import time; time.sleep(2)"')
        'goto loop'
    )
    Set-Content -LiteralPath $agentCmd -Value $agentLines -Encoding ASCII
    $agentVbs = Join-Path $base 'start-agent-hidden.vbs'
    $agentVbsLines = @(
        'Set sh = CreateObject("WScript.Shell")'
        'cmd = sh.ExpandEnvironmentStrings("%USERPROFILE%\.windows-mcp\start-agent.cmd")'
        'sh.Run "cmd.exe /c """ & cmd & """", 0, False'
    )
    Set-Content -LiteralPath $agentVbs -Value $agentVbsLines -Encoding ASCII
    Write-Host "[+] wrote $agentCmd / start-agent-hidden.vbs"
}

# --- scheduled tasks ---------------------------------------------------------
$user = "$env:USERDOMAIN\$env:USERNAME"

function Register-LogonTask {
    param([string]$Name, [string]$Execute, [string]$Argument)
    Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $Execute -Argument $Argument
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings | Out-Null
    Write-Host "[+] task : $Name"
}

Register-LogonTask -Name 'windows-mcp-server' -Execute 'wscript.exe' -Argument ('//B "' + $vbsDst + '"')
if (-not $SkipAgent) {
    Register-LogonTask -Name 'vm-agent' -Execute 'wscript.exe' -Argument ('//B "' + $agentVbs + '"')
}

# --- start now ----------------------------------------------------------------
$taskNames = @('windows-mcp-server')
if (-not $SkipAgent) { $taskNames += 'vm-agent' }
foreach ($n in $taskNames) {
    $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    if ($t -and $t.State -eq 'Running') { Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue }
    Start-ScheduledTask -TaskName $n
}
Write-Host ''
Write-Host '=== Done ==='
Write-Host ("  MCP SSE    : http://<guest-ip>:{0}/sse  (auth_key + ip_allowlist in {1})" -f $McpPort, $cfgPath)
if (-not $SkipAgent) {
    Write-Host ("  vm-agent   : http://<guest-ip>:{0}/ping  (unauthenticated; isolated network only)" -f $AgentPort)
}
Write-Host '  Verify     : netstat -ano | findstr ":8000 :8001"'
Write-Host '               Invoke-WebRequest http://127.0.0.1:8001/ping'
Write-Host ('  Rollback   : Unregister-ScheduledTask -TaskName windows-mcp-server,vm-agent -Confirm:$false')
