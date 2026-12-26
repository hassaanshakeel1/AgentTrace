<#
.SYNOPSIS
    Installs the disk support of AgentTrace (dissect, licence AGPL-3.0) into the folder "components" next to AgentTrace.exe.
.DESCRIPTION
    AgentTrace does not contain dissect because of its licence. This script gets it from the official Python package index
    (pypi.org) with fixed versions, and pip refuses every file whose SHA-256 is not in disk_support.lock. Nothing is installed
    in Windows or in Python; delete the folder "components" to remove it. No administrator rights are needed.
    Needed once: an internet connection and any Python 3 with pip (python.org).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install_disk_support.ps1
#>
[CmdletBinding()]
param(
    [string]$Python = '',                                   # python.exe to use; found by itself when empty
    [string]$Program = ''                                   # folder that holds AgentTrace.exe; the folder of this script when empty
)

$ErrorActionPreference = 'Stop'
if (-not $Program) { $Program = $PSScriptRoot }          # as a default value it is empty when started with powershell -File
$lock = Join-Path $PSScriptRoot 'disk_support.lock'
$target = Join-Path $Program 'components'
if (-not (Test-Path -LiteralPath $lock)) { throw "disk_support.lock is missing in $PSScriptRoot" }
if (-not (Test-Path -LiteralPath (Join-Path $Program 'AgentTrace.exe'))) { throw "AgentTrace.exe is not in $Program" }
if (Test-Path -LiteralPath $target) { throw "$target exists already. Delete this folder first to install again." }
if (-not $Python) {
    foreach ($name in 'py.exe', 'python.exe') {
        $found = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
        if ($found) { $Python = $found.Source; break }
    }
    if (-not $Python) { throw 'Python was not found. Install it from python.org, or give its path with -Python.' }
}
& $Python -m pip install --disable-pip-version-check --no-deps --require-hashes --only-binary ':all:' --python-version 3.11 `
    --implementation cp --platform win_amd64 --target $target -r $lock
if ($LASTEXITCODE) {
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }   # only this script's own, incomplete folder
    throw 'pip could not install the disk support; nothing was changed.'
}
Write-Host "Disk support is installed in $target. Start AgentTrace again."
