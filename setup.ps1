# Makes the environment in tool\.venv, installs the pinned packages and analyses the synthetic sample case.
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'tool'
$python = Join-Path $tool '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { & py -3.11 -m venv (Join-Path $tool '.venv'); if ($LASTEXITCODE) { throw 'Python 3.11 is needed: https://www.python.org/downloads/' } }
Push-Location $tool
try {
    & $python -m pip install --quiet --disable-pip-version-check --require-hashes -r requirements.lock
    if ($LASTEXITCODE) { throw 'The packages could not be installed' }
    & $python -m pip install --quiet --disable-pip-version-check --no-deps -e .
    if ($LASTEXITCODE) { throw 'AgentTrace could not be installed' }
    & $python -c 'from agenttrace import sample; sample.run_sample()'
    if ($LASTEXITCODE) { throw 'The sample case failed' }
} finally { Pop-Location }
'Ready. Start the window with: .\tool\.venv\Scripts\agenttrace.exe gui'
