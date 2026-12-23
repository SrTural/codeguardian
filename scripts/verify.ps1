# CodeGuardian verification runner. Activate .venv first.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

foreach ($cmd in @("ruff", "pytest", "python")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Write-Host "ERROR: '$cmd' not found. Activate .venv first."
        exit 2
    }
}

function Invoke-Step {
    param(
        [string]$Label,
        [int[]]$Expected,
        [scriptblock]$Command
    )
    Write-Host ""
    Write-Host "== $Label =="
    & $Command
    $code = $LASTEXITCODE
    if ($Expected -notcontains $code) {
        Write-Host "FAIL: $Label exited with $code (expected $($Expected -join ' or '))"
        exit $code
    }
    Write-Host "OK: $Label (exit $code)"
}

Invoke-Step -Label "ruff check ." -Expected @(0) -Command { ruff check . }
Invoke-Step -Label "pytest -q" -Expected @(0) -Command { pytest -q }
Invoke-Step -Label "scan fixtures/vuln_sample.py (expect findings)" -Expected @(1) -Command { python -m app.cli scan fixtures/vuln_sample.py --no-default-excludes }
Invoke-Step -Label "scan repo root (expect clean)" -Expected @(0) -Command { python -m app.cli scan . }

Write-Host ""
Write-Host "All verification steps passed."
exit 0
