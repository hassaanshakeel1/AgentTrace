<#
.SYNOPSIS
    Tests the built programs themselves (not the source): Step 4 of the release.
.DESCRIPTION
    1. Copies tool\dist\AgentTrace to a folder whose path has spaces and runs everything from there.
    2. Icon: reads the icon of both exe files and saves it as PNG (build\exe test\icon_*.png) to look at.
    3. AgentTrace.exe --smoke: the window opens, every screen is shown, a Word report is exported; the log must
       hold no error and no traceback.
    4. agenttrace-cli.exe selftest: the full synthetic case, evidence to report, twice.
    5. The same synthetic case from source: findings.json, timeline.csv and iocs.csv must be identical.
    6. A second case from evidence files on a path with spaces (RAM image, baseline, ground truth) with
       agenttrace-cli.exe analyze; the evidence hashes are compared before and after, and the same case is
       analysed from source and compared.
    7. Network: every TCP connection of the programs is recorded during the runs; only 127.0.0.1 is allowed.
    The result is written to build\exe test\exe_test_result.json and printed.
#>
[CmdletBinding()]
param([string]$Dist = '')

$ErrorActionPreference = 'Stop'
if (-not $Dist) { $Dist = Join-Path (Split-Path $PSScriptRoot -Parent) 'dist\AgentTrace' }
. (Join-Path $PSScriptRoot 'env.ps1')
$Tool   = Split-Path $PSScriptRoot -Parent
$Python = Join-Path $Tool '.venv\Scripts\python.exe'
$Root   = Join-Path $Tool 'build\exe test'
$Copy   = Join-Path $Root 'folder with spaces\Agent Trace'
$Utf8   = New-Object Text.UTF8Encoding $false
$checks = [ordered]@{}
$watched = 0
$remote = [Collections.Generic.HashSet[string]]::new()
function Write-Check { param([string]$Name, [bool]$Ok, [string]$Detail) $checks[$Name] = [ordered]@{ ok = $Ok; detail = $Detail }; Write-Host ('{0,-5} {1}: {2}' -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Name, $Detail) }

function Start-Watched {
    # Starts a program with its own AGENTTRACE_HOME and returns the process.
    param([string]$File, [string[]]$Arguments, [string]$Home_, [string]$Out)
    $env:AGENTTRACE_HOME = $Home_
    try {
        $start = @{ FilePath = $File; PassThru = $true; NoNewWindow = $true; RedirectStandardOutput = $Out; RedirectStandardError = "$Out.err" }
        if ($Arguments) { $start.ArgumentList = $Arguments }
        $p = Start-Process @start; [void]$p.Handle
        return $p
    } finally { Remove-Item Env:AGENTTRACE_HOME -ErrorAction SilentlyContinue }
}

function Wait-Watched {
    # Waits for all processes and records their TCP connections (with child processes) until they end.
    param([Diagnostics.Process[]]$Processes, [int]$Seconds = 300)
    $until = (Get-Date).AddSeconds($Seconds)
    while ($Processes | Where-Object { -not $_.HasExited }) {
        if ((Get-Date) -gt $until) { $Processes | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Kill() }; throw "a program did not finish in $Seconds s" }
        # All descendants: WebView2 makes its connections in a child of its own child process.
        $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId -ErrorAction SilentlyContinue); $ids = @($Processes.Id); $new = $ids
        while ($new) { $new = @($all | Where-Object { $_.ParentProcessId -in $new -and $_.ProcessId -notin $ids } | ForEach-Object { [int]$_.ProcessId }); $ids += $new }
        if ($ids.Count -gt $watched) { $script:watched = $ids.Count }
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in $ids -and $_.RemoteAddress -notin '127.0.0.1', '::1', '0.0.0.0', '::' } | ForEach-Object { [void]$remote.Add("$($_.RemoteAddress):$($_.RemotePort)") }
        Start-Sleep -Milliseconds 250
    }
}

function Invoke-Watched {
    param([string]$File, [string[]]$Arguments, [string]$Home_, [string]$Out)
    $p = Start-Watched $File $Arguments $Home_ $Out
    Wait-Watched @($p)
    return $p.ExitCode
}

function Compare-Outputs {
    param([string]$A, [string]$B, [string]$Name, [switch]$Sample)
    $extra = @(); if ($Sample) { $extra = @('--sample') }
    $diff = & $Python (Join-Path $PSScriptRoot 'compare_outputs.py') $A $B @extra
    $result = $diff | ConvertFrom-Json
    Write-Check $Name (-not $result.different) ("{0} findings; different parts: {1}{2}" -f $result.findings, $(if ($result.different) { $result.different -join ', ' } else { 'none' }), $(if ($result.notes) { '; note: ' + ($result.notes -join '; ') } else { '' }))
}

if (-not (Test-Path -LiteralPath "$Dist\AgentTrace.exe")) { throw "No build in ${Dist}: run build_exe.ps1 first" }
if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }   # only this test's own folder
New-Item -ItemType Directory -Force -Path $Copy | Out-Null
Copy-Item -Path "$Dist\*" -Destination $Copy -Recurse
$gui = Join-Path $Copy 'AgentTrace.exe'; $cli = Join-Path $Copy 'agenttrace-cli.exe'
Write-Check 'copy with spaces' (Test-Path -LiteralPath $cli) $Copy

# Without the disk support the program must start, analyse RAM and say what is missing; then it is installed like a user does it.
$agpl = @(Get-ChildItem -LiteralPath $Copy -Recurse | Where-Object { $_.Name -match '^(dissect|flow)([._]|$)' })
Write-Check 'no AGPL files shipped' ($agpl.Count -eq 0) "$($agpl.Count) files of dissect or flow.record"
$code = Invoke-Watched $cli @('selftest') "$Root\home bare" "$Root\bare.txt"
Write-Check 'says what is missing' ($code -eq 1 -and (Get-Content -LiteralPath "$Root\bare.txt.err" -Raw) -match 'install_disk_support') "exit $code"
$ErrorActionPreference = 'Continue'   # pip writes warnings (a short network failure) to stderr; only the exit code counts
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Copy\install_disk_support.ps1" -Python $Python | Select-Object -Last 1   # as a user starts it
$installed = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
if ($installed) { throw 'the disk support could not be installed (is the internet connected?)' }
Write-Check 'disk support installed' (Test-Path -LiteralPath "$Copy\components\dissect\target") "$Copy\components"

# The build has no volatility3: it must say so and the rest must work.
$code = Invoke-Watched $cli @('needs') "$Root\home needs" "$Root\needs.txt"
$needs = Get-Content -LiteralPath "$Root\needs.txt"
Write-Check 'needs check' ($code -eq 0 -and ($needs -match 'Volatility 3.*MISSING') -and -not ($needs -match 'Ollama')) (($needs | Where-Object { $_ -match '^\S' }) -join ' | ')

# Icon of both programs
Add-Type -AssemblyName System.Drawing
foreach ($exe in $gui, $cli) {
    $icon = [Drawing.Icon]::ExtractAssociatedIcon($exe)
    $png = Join-Path $Root ("icon_{0}.png" -f [IO.Path]::GetFileNameWithoutExtension($exe))
    $icon.ToBitmap().Save($png, [Drawing.Imaging.ImageFormat]::Png)
    $info = (Get-Item -LiteralPath $exe).VersionInfo
    Write-Check "icon and version $([IO.Path]::GetFileName($exe))" ($icon.Width -eq 32 -and $info.ProductVersion -eq '1.0.0') ("icon {0}x{1} saved to {2}; {3} {4}, {5}" -f $icon.Width, $icon.Height, $png, $info.ProductName, $info.ProductVersion, $info.FileDescription)
}
$manifest = & $Python -c "import sys; d = open(sys.argv[1], 'rb').read(); i = d.find(b'requestedExecutionLevel'); print(d[i:i+60].decode('ascii', 'replace'))" $gui
Write-Check 'runs as normal user' ($manifest -match 'asInvoker') "manifest: $manifest"

# Four independent runs at the same time: the window, the exe selftest, the sample from source, a case from files.
$evidence = Join-Path $Root 'evidence with spaces & signs'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
& $Python -c "import sys; from pathlib import Path; from agenttrace import sample; f = Path(sys.argv[1]); sample.build_memory(f / 'ram image.vmem'); sample.build_baseline(f / 'baseline.json'); sample.build_ground_truth(f / 'ground truth.csv')" $evidence
$before = Get-ChildItem -LiteralPath $evidence -File | ForEach-Object { "$($_.Name)=$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)" }
$plain = @('analyze', '--case', 'files', '--mem', "$evidence\ram image.vmem", '--baseline', "$evidence\baseline.json", '--ground-truth', "$evidence\ground truth.csv")
$quoted = @($plain | ForEach-Object { if ($_ -match ' ') { "`"$_`"" } else { $_ } })   # Start-Process joins the arguments as they are
$runSource = "`"$PSScriptRoot\run_source.py`""
$window = Start-Watched $gui @('--smoke') "$Root\home gui" "$Root\gui.txt"
$selftest = Start-Watched $cli @('selftest') "$Root\home exe" "$Root\selftest.txt"
$sourceSample = Start-Watched $Python @($runSource, 'sample') "$Root\home source" "$Root\source_sample.txt"
$files = Start-Watched $cli $quoted "$Root\home files exe" "$Root\analyze.txt"
$sourceFiles = Start-Watched $Python (@($runSource, 'cli') + $quoted) "$Root\home files source" "$Root\source_files.txt"
Wait-Watched @($window, $selftest, $sourceSample, $files, $sourceFiles)

$log = Get-Content -LiteralPath "$Root\home gui\agenttrace_gui.log" -Raw -ErrorAction SilentlyContinue
$state = Get-Content -LiteralPath "$Root\home gui\smoke_result.json" -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
$bad = @(([regex]::Matches([string]$log, '(?m)^\S+ \S+ \S+ (ERROR|CRITICAL) .*$|^Traceback.*$')).Value)   # the level field, not the word
Write-Check 'window opens' ($window.ExitCode -eq 0 -and $state.screens -gt 0 -and -not $bad) ("exit {0}; {1} screens shown, {2} findings, Word report {3} bytes; error lines in the log: {4}" -f $window.ExitCode, $state.screens, $state.state.findings, $state.export.data.size, $(if ($bad) { $bad -join ' / ' } else { 'none' }))
Write-Check 'selftest of the exe' ($selftest.ExitCode -eq 0) ((Get-Content -LiteralPath "$Root\selftest.txt") -join ' | ')
$source = (Get-Content -LiteralPath "$Root\source_sample.txt") -join ' '
Write-Check 'same case from source' ($sourceSample.ExitCode -eq 0 -and $source -eq 'OK') "$source"
Compare-Outputs "$Root\home exe\cases\sample" "$Root\home source\cases\sample" 'exe = source (sample case)' -Sample

$after = Get-ChildItem -LiteralPath $evidence -File | ForEach-Object { "$($_.Name)=$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)" }
Write-Check 'analyze from files (exe)' ($files.ExitCode -eq 0 -and (Test-Path -LiteralPath "$Root\home files exe\cases\files\report.html")) ("exit {0}; {1}" -f $files.ExitCode, ((Get-Content -LiteralPath "$Root\analyze.txt" | Select-Object -Last 3) -join ' | '))
Write-Check 'evidence unchanged' (($before -join ';') -eq ($after -join ';')) ($after -join '; ')
$code = Invoke-Watched $cli @('verify', '--case', 'files') "$Root\home files exe" "$Root\verify.txt"
Write-Check 'verify (exe)' ($code -eq 0) ((Get-Content -LiteralPath "$Root\verify.txt" | Select-Object -Last 2) -join ' | ')
Write-Check 'analyze from files (source)' ($sourceFiles.ExitCode -eq 0) ((Get-Content -LiteralPath "$Root\source_files.txt" | Select-Object -Last 1) -join '')
Compare-Outputs "$Root\home files exe\cases\files" "$Root\home files source\cases\files" 'exe = source (case from files)'

Write-Check 'no network' ($remote.Count -eq 0) $(if ($remote.Count) { "connections to: $($remote -join ', ')" } else { "no connection other than 127.0.0.1 during all runs; up to $watched processes watched at once, with all child processes" })
$failed = @($checks.Keys | Where-Object { -not $checks[$_].ok })
[IO.File]::WriteAllText("$Root\exe_test_result.json", ([ordered]@{ tested_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'; folder = $Copy; checks = $checks; failed = $failed } | ConvertTo-Json -Depth 5), $Utf8)
if ($failed) { Write-Host "EXE TEST FAILED: $($failed -join ', ')"; exit 1 }
Write-Host 'EXE TEST PASSED'
