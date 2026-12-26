# Shared by the scripts of this folder. It is loaded with ". .\LabCommon.ps1" and does nothing by itself.
$ErrorActionPreference = 'Stop'

$DvaaPorts     = 7001..7008 + 7010..7018 + 7020, 7021, 9000
$ProxyOffset   = 10000
$StreamPort    = 17900
$SysmonExe     = Join-Path $env:SystemRoot 'Sysmon64.exe'
$SysmonLog     = 'Microsoft-Windows-Sysmon/Operational'
$PowerShellLog = 'Microsoft-Windows-PowerShell/Operational'
$ProxyLog      = 'C:\lab\proxy\dvaa_proxy.jsonl'
# Audit subcategories by GUID, so that they work in every display language of Windows.
$Audit = [ordered]@{
    'Process Creation (4688)'             = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    'Process Termination (4689)'          = '{0CCE922C-69AE-11D9-BED3-505054503030}'
    'File System (4663)'                  = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    'Logon (4624/4625)'                   = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Logoff (4634)'                       = '{0CCE9216-69AE-11D9-BED3-505054503030}'
    'User Account Management (4720)'      = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Security Group Management (4732)'    = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'Other Object Access Events (4698)'   = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'Security System Extension (4697)'    = '{0CCE9211-69AE-11D9-BED3-505054503030}'
    'Audit Policy Change (4719)'          = '{0CCE922F-69AE-11D9-BED3-505054503030}'
    'Security State Change (4616)'        = '{0CCE9210-69AE-11D9-BED3-505054503030}'
}

function Assert-LabVm {
    # These scripts open and change a system on purpose. They stop on every computer that is not a VMware VM, for example the host.
    $model = (Get-CimInstance Win32_ComputerSystem).Model
    if ($model -notmatch 'VMware') { throw "This is not the lab VM (model: $model). Nothing was changed." }
    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Start PowerShell as administrator. Nothing was changed.' }
}

function Set-Value {
    # Creates the registry key if needed and sets one value.
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Invoke-Tool {
    # Runs a console program and stops if it fails.
    param([string]$File, [string[]]$Arguments)
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & $File @Arguments 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$File ended with $LASTEXITCODE. $(($out | Select-Object -Last 3) -join ' ')" }
    $out
}

function Get-AuditState {
    # Returns GUID -> 0 to 3. 3 means that success and failure are recorded.
    $csv = Join-Path $env:TEMP "audit_$PID.csv"
    try {
        Invoke-Tool 'auditpol.exe' @('/backup', "/file:$csv") | Out-Null
        $state = @{}
        foreach ($line in Get-Content -LiteralPath $csv | Select-Object -Skip 1) {
            $f = $line -split ','
            if ($f.Count -ge 7 -and $f[3] -match '^\{') { $state[$f[3].ToUpper()] = $f[6] }
        }
        $state
    } finally { Remove-Item -LiteralPath $csv -Force -ErrorAction SilentlyContinue }
}

function Get-Sandbox {
    # DVAA creates a new folder dvaa-sandbox-<process id> at every start and deletes it when it ends.
    Get-ChildItem -Path 'C:\Users\*\AppData\Local\Temp\dvaa-sandbox-*' -Directory -ErrorAction SilentlyContinue |
        Where-Object { Get-Process -Id ($_.Name -replace '\D', '') -ErrorAction SilentlyContinue }
}
