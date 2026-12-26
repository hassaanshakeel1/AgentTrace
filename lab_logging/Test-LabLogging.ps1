<#
.SYNOPSIS
    Step 5, on the victim VM, right before the attacks: checks that every kind of logging really records something.
.DESCRIPTION
    It makes one harmless action of each kind and looks for its event. Exit code 0 = all passed, 1 = do not start the attacks yet.
    The actions carry the word AgentTraceCheck, so they are easy to tell from the attacks.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\lab_logging\Test-LabLogging.ps1
#>
[CmdletBinding()]
param()
. "$PSScriptRoot\LabCommon.ps1"
Assert-LabVm

$script:Failed = 0
$mark = "AgentTraceCheck$(Get-Date -Format HHmmss)"

function Test-Item {
    # Runs one check. It passes if the check returns a text and fails if it throws.
    param([string]$Name, [scriptblock]$Check)
    try { Write-Host ("[ OK ] {0}: {1}" -f $Name, (& $Check)) -ForegroundColor Green }
    catch { $script:Failed++; Write-Host ("[FAIL] {0}: {1}" -f $Name, $_.Exception.Message) -ForegroundColor Red }
}

function Wait-Event {
    # Waits up to 15 seconds for an event whose data contain a text.
    param([string]$Log, [int]$Id, [string]$Text, [DateTime]$Since)
    $end = (Get-Date).AddSeconds(15)
    do {
        $hit = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id; StartTime = $Since } -ErrorAction SilentlyContinue |
            Where-Object { $_.ToXml().Contains($Text) } | Select-Object -First 1
        if ($hit) { return "event $Id, record $($hit.RecordId)" }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $end)
    throw "no event $Id with '$Text' in $Log"
}

$since = (Get-Date).AddSeconds(-2)
& "$env:SystemRoot\System32\cmd.exe" /c "echo $mark" | Out-Null
Test-Item 'Process with command line (4688)' { Wait-Event 'Security' 4688 $mark $since }
Test-Item 'Process (Sysmon 1)' { Wait-Event $SysmonLog 1 $mark $since }
Test-Item 'PowerShell script blocks (4104)' {
    & powershell.exe -NoProfile -Command "Write-Output '$mark'" | Out-Null
    Wait-Event $PowerShellLog 4104 $mark $since
}
Test-Item 'File created (Sysmon 11)' {
    $file = "C:\lab\$mark.txt"
    try { [IO.File]::WriteAllText($file, 'check'); Wait-Event $SysmonLog 11 $mark $since } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
Test-Item 'Registry (Sysmon 13)' {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
    try { Set-ItemProperty $key $mark 'rem'; Wait-Event $SysmonLog 13 $mark $since } finally { Remove-ItemProperty $key $mark -ErrorAction SilentlyContinue }
}
Test-Item 'Name lookup (Sysmon 22)' { Resolve-DnsName "$mark.invalid" -ErrorAction SilentlyContinue | Out-Null; Wait-Event $SysmonLog 22 $mark $since }
Test-Item 'Audit policy' {
    $state = Get-AuditState
    $bad = @($Audit.Keys | Where-Object { $state[$Audit[$_]] -ne '3' })
    if ($bad) { throw "not recorded: $($bad -join ', ')" }
    "$($Audit.Count) kinds, success and failure"
}
Test-Item 'Size of the event logs' {
    foreach ($log in 'Security', $SysmonLog, $PowerShellLog) { if ((Get-WinEvent -ListLog $log).MaximumSizeInBytes -lt 512MB) { throw "$log is smaller than 512 MB" } }
    'at least 512 MB each'
}
Test-Item 'File read in the sandbox (4663)' {
    $sandbox = Get-Sandbox | Select-Object -First 1
    if (-not $sandbox) { throw 'DVAA is not running' }
    [void][IO.File]::ReadAllText((Join-Path $sandbox.FullName 'home\agent\config.json'))
    Wait-Event 'Security' 4663 (Join-Path $sandbox.Name 'home\agent\config.json') $since
}
Test-Item 'Direct ports are closed for other computers' {
    $rule = Get-NetFirewallRule -Name 'DVAA-Lab-Inbound' -ErrorAction SilentlyContinue
    if ($rule -and "$($rule.Enabled)" -eq 'True') { throw 'the rule DVAA-Lab-Inbound is still on, so requests can pass the proxy unseen' }
    'only the proxy ports are open'
}
$status = $null
Test-Item 'Proxy' {
    $before = (Invoke-RestMethod "http://127.0.0.1:$StreamPort/status" -TimeoutSec 5).records
    Invoke-RestMethod "http://127.0.0.1:$(7003 + $ProxyOffset)/health?$mark" -TimeoutSec 5 | Out-Null
    $script:status = Invoke-RestMethod "http://127.0.0.1:$StreamPort/status" -TimeoutSec 5
    if ($script:status.records -le $before) { throw 'the request was not logged' }
    "$($script:status.records) records in $($script:status.log)"
}
Test-Item 'Live copy on another computer' {
    if (-not $script:status -or $script:status.collectors -lt 1) { throw 'no collector is connected; start collector.py on another computer' }
    "$($script:status.collectors) collector(s) connected"
}
Test-Item 'Clock' { "UTC $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')). Compare it with the other computers; collector.py stores the difference" }

if ($script:Failed) { Write-Host "$script:Failed check(s) failed. Do NOT start the attacks yet." -ForegroundColor Red; exit 1 }
Write-Host 'All logging works. You can start the attacks.' -ForegroundColor Green
exit 0
