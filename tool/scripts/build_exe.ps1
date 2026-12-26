<#
.SYNOPSIS
    Builds tool\dist\AgentTrace (AgentTrace.exe and agenttrace-cli.exe), tests both programs and writes the release zip.
.DESCRIPTION
    The test uses the synthetic sample case in a temporary folder. The programs are not signed, so Windows SmartScreen
    shows a warning on other computers. The output is also written to tool\build\build_exe.log.
#>
[CmdletBinding()]
param([switch]$SkipBuild)     # only test and pack an existing build

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'env.ps1')
$Tool   = Split-Path $PSScriptRoot -Parent
$Python = Join-Path $Tool '.venv\Scripts\python.exe'
$Build  = Join-Path $Tool 'build'
$Dist   = Join-Path $Tool 'dist\AgentTrace'
$Log    = Join-Path $Build 'build_exe.log'
$Utf8   = New-Object Text.UTF8Encoding $false
New-Item -ItemType Directory -Force -Path $Build, (Join-Path $Tool 'release') | Out-Null
$lines  = [Collections.Generic.List[string]]::new()
function Write-Step { param([string]$Text) $line = '{0:HH:mm:ss} {1}' -f (Get-Date).ToUniversalTime(), $Text; Write-Host $line; $lines.Add($line) }

try {
    $version = (& $Python -c 'import agenttrace; print(agenttrace.__version__)').Trim()
    if (-not $SkipBuild) {
        Write-Step "Building AgentTrace $version"
        foreach ($name in 'icon.ico', 'icon.svg') { if (-not (Test-Path -LiteralPath "$Tool\assets\$name")) { throw "assets\$name is missing (drawn by scripts\make_icon.py)" } }
        & $Python -c "import json, sys; from agenttrace.eval import corpus; r = corpus.without_texts(corpus.results()); json.dump(r, open(sys.argv[1], 'w', encoding='utf-8'), indent=1); sys.exit(0 if r['passed'] else 1)" "$Build\accuracy.json"
        if ($LASTEXITCODE) { throw 'The accuracy limits are not met; no program is built' }
        [IO.File]::WriteAllText("$Build\build_info.json", (@{ build_date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'; version = $version } | ConvertTo-Json), $Utf8)
        $n = ($version -split '\.')[0..2] -join ', '
        $strings = [ordered]@{ CompanyName = 'Hassaan Shakeel'; FileDescription = 'AgentTrace - AI Agent Forensics Suite'; FileVersion = $version; LegalCopyright = 'Copyright (c) 2026 Hassaan Shakeel. MIT License.'; ProductName = 'AgentTrace'; ProductVersion = $version }
        $table = ($strings.Keys | ForEach-Object { "StringStruct('$_', '$($strings[$_])')" }) -join ', '
        [IO.File]::WriteAllText("$Build\version.txt", "VSVersionInfo(ffi=FixedFileInfo(filevers=($n, 0), prodvers=($n, 0)), kids=[StringFileInfo([StringTable('040904B0', [$table])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])])", $Utf8)
        $run = Start-Process $Python -ArgumentList "-m PyInstaller --noconfirm --log-level WARN --distpath `"$Tool\dist`" --workpath `"$Build\work`" `"$PSScriptRoot\agenttrace.spec`"" -NoNewWindow -PassThru -RedirectStandardError "$Build\pyinstaller.log"
        [void]$run.Handle; $run.WaitForExit()
        if ($run.ExitCode) { Get-Content "$Build\pyinstaller.log" -Tail 30 | Write-Host; throw 'PyInstaller failed' }
        Write-Step 'PyInstaller finished'
    }
    $test = Join-Path ([IO.Path]::GetTempPath()) "agenttrace_smoke_$PID"
    New-Item -ItemType Directory -Force -Path "$test\cli", "$test\gui" | Out-Null
    foreach ($name in 'install_disk_support.ps1') { Copy-Item "$PSScriptRoot\$name" $Dist -Force }
    Copy-Item "$Tool\disk_support.lock" $Dist -Force
    try {
        # dissect is not shipped, so the test runs in a copy that has it, like the computer of a user after the installation.
        $Copy = "$test\AgentTrace"
        Copy-Item -LiteralPath $Dist -Destination $Copy -Recurse
        $ErrorActionPreference = 'Continue'   # pip writes warnings (a short network failure) to stderr; only the exit code counts
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Copy\install_disk_support.ps1" -Python $Python | Select-Object -Last 1 | ForEach-Object { Write-Step ($_ -replace [regex]::Escape($test), '(test folder)') }
        $installed = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
        if ($installed) { throw 'the disk support could not be installed (is the internet connected?)' }
        $env:AGENTTRACE_HOME = "$test\cli"
        $cli = Start-Process "$Copy\agenttrace-cli.exe" -ArgumentList 'selftest' -NoNewWindow -PassThru -RedirectStandardOutput "$test\cli.txt" -RedirectStandardError "$test\cli.err"; [void]$cli.Handle
        $env:AGENTTRACE_HOME = "$test\gui"
        $gui = Start-Process "$Copy\AgentTrace.exe" -ArgumentList '--smoke' -PassThru; [void]$gui.Handle
        foreach ($p in $cli, $gui) { if (-not $p.WaitForExit(150000)) { $p.Kill(); throw "$($p.ProcessName) did not finish" } }
        Get-Content "$test\cli.txt" | ForEach-Object { Write-Step "agenttrace-cli: $_" }
        if ($cli.ExitCode) { Get-Content "$test\cli.err" -Tail 30 | Write-Host; throw 'The selftest of agenttrace-cli.exe failed' }
        $result = if (Test-Path "$test\gui\smoke_result.json") { [IO.File]::ReadAllText("$test\gui\smoke_result.json") } else { 'no result file' }
        if ($gui.ExitCode) { Get-Content "$test\gui\agenttrace_gui.log" -Tail 40 -ErrorAction SilentlyContinue | Write-Host; throw "The smoke test of AgentTrace.exe failed: $result" }
        $state = $result | ConvertFrom-Json
        Write-Step "AgentTrace.exe: started, opened the sample case ($($state.state.findings) findings), showed all $($state.screens) screens, exported a Word report ($($state.export.data.size) bytes), closed"
    } finally {
        Remove-Item Env:AGENTTRACE_HOME -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $test -Recurse -Force -ErrorAction SilentlyContinue
    }
    & $Python (Join-Path $PSScriptRoot 'licenses.py') "$Dist\licenses" | ForEach-Object { Write-Step "licences: $_" }
    foreach ($name in 'LICENSE', 'THIRD_PARTY_LICENSES.md') { if (Test-Path "$Tool\$name") { Copy-Item "$Tool\$name" $Dist -Force } }
    $zip = Join-Path $Tool "release\AgentTrace-$version-win64.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($Dist, $zip, 'Optimal', $true)
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    [IO.File]::WriteAllText("$zip.sha256", "$hash  $(Split-Path $zip -Leaf)`n", $Utf8)
    Write-Step ('{0} ({1:n0} MB) SHA-256 {2}' -f (Split-Path $zip -Leaf), ((Get-Item $zip).Length / 1MB), $hash)
    Write-Step 'The programs are not signed: SmartScreen shows a warning on other computers.'
    Write-Step 'BUILD AND SMOKE TEST PASSED'
} finally { [IO.File]::WriteAllLines($Log, $lines, $Utf8) }
