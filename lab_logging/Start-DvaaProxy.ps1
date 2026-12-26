<#
.SYNOPSIS
    Step 3, on the victim VM: starts the logging proxy and lets other computers reach DVAA only through it.
.DESCRIPTION
    Agent on port 7003 -> proxy on port 17003, and so on. The firewall rule of victim_setup.ps1 for the direct ports is switched off, so
    that no request from another computer passes the proxy unseen. Requests made on the victim itself can still use the direct ports.
    Only the collector may read the live copy on port 17900. The window must stay open; Ctrl+C stops the proxy.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\lab_logging\Start-DvaaProxy.ps1 -Collector 192.168.56.1
#>
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Collector)
. "$PSScriptRoot\LabCommon.ps1"
Assert-LabVm

$own = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress })
if ($own -contains $Collector) { throw 'The collector must run on ANOTHER computer. A copy on the victim is not independent.' }

Get-NetFirewallRule -Name 'DVAA-Lab-Inbound' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Get-NetFirewallRule -Name 'DVAA-Proxy-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$ports = @($DvaaPorts | ForEach-Object { "$($_ + $ProxyOffset)" })
New-NetFirewallRule -Name 'DVAA-Proxy-Agents' -DisplayName 'DVAA through the logging proxy (lab only)' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort $ports -Profile Private | Out-Null
New-NetFirewallRule -Name 'DVAA-Proxy-Copy' -DisplayName 'Live copy of the proxy log (collector only)' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort $StreamPort -RemoteAddress $Collector -Profile Private | Out-Null

$node = (Get-Command node.exe).Source
& $node "$PSScriptRoot\proxy\dvaa_proxy.cjs" --collector $Collector --log $ProxyLog
