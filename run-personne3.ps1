param([int]$Port = 8766)
$ErrorActionPreference = 'Stop'
$env:OTIDS_STATE_DIR = Join-Path $PSScriptRoot '.runtime/personne3'
& (Join-Path $PSScriptRoot 'run.ps1') -Port $Port
