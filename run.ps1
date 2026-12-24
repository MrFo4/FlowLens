$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
$previous = $env:DATA_DIR
try {
function Invoke-LabCompose {
    & docker compose @args
    if ($LASTEXITCODE -ne 0) { throw "Compose failed ($LASTEXITCODE): $args" }
}
$env:DATA_DIR = './run'
if (Test-Path -LiteralPath 'run') {
    if (Get-ChildItem -LiteralPath 'run' -Force) { throw 'Save or rename run/ before starting another experiment.' }
} else { New-Item -ItemType Directory -Path 'run' | Out-Null }
Invoke-LabCompose build catalog
try {
    Invoke-LabCompose up -d --no-build sensor
    Invoke-LabCompose wait sensor
    Invoke-LabCompose wait client
    Invoke-LabCompose logs --no-color sensor client
    Invoke-LabCompose run --rm --no-deps evaluate
    Invoke-LabCompose run --rm --no-deps evaluate /lab/infer view /data conflict 3
} catch {
    & docker compose logs --no-color sensor client catalog archive
    throw
} finally {
    & docker compose down --timeout 5
}
} finally {
    $env:DATA_DIR=$previous
    Pop-Location
}
