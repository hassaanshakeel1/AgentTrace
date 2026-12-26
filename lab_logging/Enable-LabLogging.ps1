<#
.SYNOPSIS
    Step 1, on the victim VM: PowerShell logging, command lines, audit policy, bigger event logs, wide Sysmon configuration, clock.
.DESCRIPTION
    Can be run again. It stops on every computer that is not a VMware VM. Take a snapshot of the VM before you run it.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\lab_logging\Enable-LabLogging.ps1
#>
[CmdletBinding()]
param([long]$LogSize = 1GB)
. "$PSScriptRoot\LabCommon.ps1"
Assert-LabVm

Write-Host '1. PowerShell: script blocks (4104), modules (4103), transcripts'
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
Set-Value "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
Set-Value "$ps\ModuleLogging" 'EnableModuleLogging' 1
Set-Value "$ps\ModuleLogging\ModuleNames" '*' '*' 'String'
New-Item -ItemType Directory -Force 'C:\lab\transcripts' | Out-Null
Set-Value "$ps\Transcription" 'EnableTranscripting' 1
Set-Value "$ps\Transcription" 'EnableInvocationHeader' 1
Set-Value "$ps\Transcription" 'OutputDirectory' 'C:\lab\transcripts' 'String'

Write-Host '2. Command line in event 4688, audit policy'
Set-Value 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
foreach ($guid in $Audit.Values) { Invoke-Tool 'auditpol.exe' @('/set', "/subcategory:$guid", '/success:enable', '/failure:enable') | Out-Null }

Write-Host '3. Sysmon with the wide configuration'
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) { throw 'Sysmon is not installed. Run victim_setup.ps1 first.' }
Invoke-Tool $SysmonExe @('-c', "$PSScriptRoot\sysmon\sysmon_lab.xml") | Out-Null

Write-Host "4. Event logs: $([int]($LogSize / 1MB)) MB each"
foreach ($log in 'Security', 'System', 'Application', $SysmonLog, $PowerShellLog) { Invoke-Tool 'wevtutil.exe' @('sl', $log, "/ms:$LogSize") | Out-Null }

Write-Host '5. Clock: the lab network has no internet, so VMware Tools takes the time of the host'
$tools = Join-Path $env:ProgramFiles 'VMware\VMware Tools\VMwareToolboxCmd.exe'
if (Test-Path -LiteralPath $tools) { Invoke-Tool $tools @('timesync', 'enable') | Out-Null }
else { Write-Warning 'VMware Tools were not found. Compare the clocks by hand, see the guide.' }

Write-Host 'Done. Next: start DVAA, then Enable-FileAudit.ps1 and Start-DvaaProxy.ps1.' -ForegroundColor Green
