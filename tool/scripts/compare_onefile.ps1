<#
.SYNOPSIS
    Compares the single-file trial build with the folder build (Step 3): start time, selftest, size.
    Build the trial first (see scripts\agenttrace_onefile.spec). Takes about a minute.
#>
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'env.ps1')
$Tool = Split-Path $PSScriptRoot -Parent
$programs = [ordered]@{ folder = "$Tool\dist\AgentTrace\agenttrace-cli.exe"; onefile = "$Tool\build\onefile\agenttrace-cli-onefile.exe" }
$work = Join-Path $Tool 'build\onefile test'
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }   # only this script's own folder
New-Item -ItemType Directory -Force -Path $work | Out-Null
$rows = foreach ($name in $programs.Keys) {
    $exe = $programs[$name]
    $env:AGENTTRACE_HOME = "$work\$name"
    try {
        $times = foreach ($i in 1..3) { (Measure-Command { & $exe needs | Out-Null }).TotalSeconds }
        $selftest = Measure-Command { & $exe selftest | Out-File "$work\$name.txt" -Encoding utf8 }
        $ok = $LASTEXITCODE -eq 0
    } finally { Remove-Item Env:AGENTTRACE_HOME }
    $size = if ($name -eq 'folder') { (Get-ChildItem -LiteralPath (Split-Path $exe) -Recurse -File | Measure-Object Length -Sum).Sum } else { (Get-Item -LiteralPath $exe).Length }
    [pscustomobject]@{
        build = $name
        'start (s), 3 runs' = ($times | ForEach-Object { '{0:n1}' -f $_ }) -join ' / '
        'selftest (s)' = '{0:n0}' -f $selftest.TotalSeconds
        'selftest passed' = $ok
        'size (MB)' = '{0:n0}' -f ($size / 1MB)
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
