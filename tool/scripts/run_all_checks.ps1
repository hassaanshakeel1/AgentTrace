<#
.SYNOPSIS
    Runs every check of AgentTrace. Parts that do not depend on each other run at the same time.
.DESCRIPTION
    Tests with coverage, ruff, bandit, secret scan, pip-audit, detector accuracy, then the sample case (two identical runs) and its validation.
    Writes docs\TEST_REPORT.md and docs\ACCURACY_REPORT.md. -Offline skips pip-audit, which needs the internet.
#>
[CmdletBinding()]
param([switch]$Offline)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'env.ps1')
$Tool   = Split-Path $PSScriptRoot -Parent
$Docs   = Join-Path (Split-Path $Tool -Parent) 'docs'
$Python = Join-Path $Tool '.venv\Scripts\python.exe'
$Work   = Join-Path ([IO.Path]::GetTempPath()) "agenttrace_checks_$PID"
New-Item -ItemType Directory -Force -Path $Work | Out-Null

$checks = [ordered]@{
    'pytest'    = '-m pytest -q -n 4 --dist worksteal -m "not realdisk" --cov=agenttrace --cov-report='
    'realdisk'  = '-m pytest -q -n 4 -m realdisk --cov=agenttrace --cov-report='
    'ruff'      = '-m ruff check .'
    'bandit'    = '-m bandit -q -r src scripts -ll'
    'secrets'   = 'scripts\scan_repo.py'
    'pip-audit' = '-m pip_audit --skip-editable --progress-spinner off'
    'accuracy'  = "-m agenttrace.cli eval --out `"$Docs\ACCURACY_REPORT.md`""
}
if ($Offline) { $checks.Remove('pip-audit') }

function Start-Check {
    param([string]$Name, [string]$Arguments)
    $env:COVERAGE_FILE = "$Work\.coverage.$Name"   # the two test groups run at the same time
    $process = Start-Process $Python -ArgumentList $Arguments -WorkingDirectory $Tool -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$Work\$Name.txt" -RedirectStandardError "$Work\$Name.err"
    [void]$process.Handle   # without this, PowerShell 5.1 does not keep the exit code
    $process
}

function Wait-Check {
    param([string]$Name, $Process)
    $Process.WaitForExit()
    [pscustomobject]@{ Check = $Name; Result = if ($Process.ExitCode -eq 0) { 'OK' } else { 'FAILED' } }
}

$watch  = [Diagnostics.Stopwatch]::StartNew()
$failed = @()
try {
    $running = [ordered]@{}
    foreach ($name in $checks.Keys) { $running[$name] = Start-Check $name $checks[$name] }
    $rows = @(foreach ($name in $running.Keys) { Wait-Check $name $running[$name] })
    # The sample case comes last, because the validation needs its results.
    $sample = '-c "import sys; from agenttrace import sample; p, e = sample.check_sample(); print(p, *e); sys.exit(bool(e))"'
    $rows += Wait-Check 'determinism' (Start-Check 'determinism' $sample)
    $rows += Wait-Check 'validation' (Start-Check 'validation' '-m agenttrace.cli validate --case sample')

    $env:COVERAGE_FILE = "$Work\.coverage"
    Push-Location $Tool
    try { & $Python -m coverage combine -q $Work; $table = & $Python -m coverage report } finally { Pop-Location }
    $summary = foreach ($name in 'pytest', 'realdisk') {
        $name + ': ' + @(Get-Content "$Work\$name.txt" | Where-Object { $_ -match '\d+ (passed|failed|skipped|error)' })[-1]
    }
    # The tests of the real disk skip themselves while the VM runs. That is not a pass, so the report says it.
    if ($summary[1] -match 'skipped' -and $summary[1] -notmatch 'passed') { ($rows | Where-Object Check -eq 'realdisk').Result = 'NOT RUN: the VM is running or its disk is absent' }
    $summary  = $summary -join '; '
    $coverage = @($table | Where-Object { $_ -match '^TOTAL' })[-1] -replace '\s+', ' '
    foreach ($row in $rows) { Write-Host ('{0,-12} {1}' -f $row.Check, $row.Result) }
    Write-Host "tests        $summary"
    Write-Host "coverage     $coverage"
    Get-Content "$Work\accuracy.txt" | Write-Host
    Write-Host ('finished in {0:n0} s' -f $watch.Elapsed.TotalSeconds)
    $failed = @($rows | Where-Object Result -eq 'FAILED')
    foreach ($row in $failed) {
        Write-Host "--- $($row.Check)"
        Get-Content "$Work\$($row.Check).txt", "$Work\$($row.Check).err" -Tail 40 | Write-Host
    }

    $now   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    $lines = @('# Test report', '', "Written by ``tool\scripts\run_all_checks.ps1`` at $now UTC.", '', '| Check | Result |', '|---|---|')
    $lines += $rows | ForEach-Object { "| $($_.Check) | $($_.Result) |" }
    $lines += '', "Tests: $summary", '', '```', ($table -join "`n"), '```'
    [IO.File]::WriteAllLines("$Docs\TEST_REPORT.md", [string[]]$lines)
} finally {
    Remove-Item Env:COVERAGE_FILE -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failed.Count) { exit 1 }
if ($rows | Where-Object Result -like 'NOT RUN*') { Write-Host 'ALL CHECKS THAT RAN PASSED; see NOT RUN above' } else { Write-Host 'ALL CHECKS PASSED' }
