param([int]$Port = 8765)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$projectPython = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
$requirementsStamp = Join-Path $PSScriptRoot '.venv/requirements.sha256'
if (-not (Test-Path -LiteralPath $projectPython)) {
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    $bundledPython = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    if ($pythonCommand) { $bootstrapPython = $pythonCommand.Source }
    elseif (Test-Path -LiteralPath $bundledPython) { $bootstrapPython = $bundledPython }
    else { throw 'Python 3.12+ est requis. Installez Python puis relancez ce script.' }
    & $bootstrapPython -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Impossible de créer .venv.' }
}
$digest = (Get-FileHash -LiteralPath requirements.txt -Algorithm SHA256).Hash
if (-not (Test-Path -LiteralPath $requirementsStamp) -or (Get-Content -LiteralPath $requirementsStamp -Raw).Trim() -ne $digest) {
    & $projectPython -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Installation des dépendances impossible.' }
    Set-Content -LiteralPath $requirementsStamp -Value $digest -Encoding ascii
}
Write-Host "OT Sentinel : http://127.0.0.1:$Port"
Write-Host 'Ctrl+C pour arrêter. Données et modèles conservés dans .runtime/.'
& $projectPython -m uvicorn otids.app:create_app --factory --host 127.0.0.1 --port $Port
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
