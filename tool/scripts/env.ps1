# Dot-source this first in every script: keeps temporary files and caches inside the project folder on D:.
$ProjectRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
foreach ($folder in 'temp', 'cache\pip', 'cache\pyinstaller', 'cache\agentdfir') {
    New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot $folder) -WhatIf:$false | Out-Null
}
$env:TEMP = $env:TMP = Join-Path $ProjectRoot 'temp'
$env:PIP_CACHE_DIR         = Join-Path $ProjectRoot 'cache\pip'
$env:PYINSTALLER_CONFIG_DIR = Join-Path $ProjectRoot 'cache\pyinstaller'
$env:AGENTDFIR_HOME        = Join-Path $ProjectRoot 'cache\agentdfir'
