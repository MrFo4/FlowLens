$ErrorActionPreference='Stop'
Push-Location -LiteralPath $PSScriptRoot
$previous = $env:DATA_DIR
try {
$env:DATA_DIR='./replay'
if (Test-Path -LiteralPath 'replay') {
    if (Get-ChildItem -LiteralPath 'replay' -Force) { throw 'Save or rename replay/ before another replay.' }
} else { New-Item -ItemType Directory -Path replay | Out-Null }
foreach ($name in 'capture.json','manifest.csv','flows.csv') {
    Copy-Item -LiteralPath "evidence/$name" -Destination replay
}
& docker compose build catalog
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    & docker compose -p flowlab-study-replay run --rm --no-deps evaluate
    if ($LASTEXITCODE -ne 0) { throw 'Analysis failed' }
    foreach ($name in 'sessions.csv','tree.txt','profile.txt','predictions.csv','journal.tsv') {
        if ((Get-FileHash -LiteralPath "replay/$name").Hash -ne (Get-FileHash -LiteralPath "evidence/$name").Hash) {
            throw "Replay mismatch: $name"
        }
    }
    Write-Output 'Reference sessions, model, profile, predictions and decisions reproduced.'
} finally {
    $env:DATA_DIR=$previous
    Pop-Location
}
