[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$OverallStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

Push-Location $RepoRoot
try {
    Write-Host "[1/5] Checking Python 3.12 virtual environment..."
    if (-not (Test-Path $VenvPython)) {
        Write-Error "Project virtual environment not found at $VenvPython. Create it first (python -m venv .venv)."
        exit 1
    }

    $pyVersion = & $VenvPython -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'); sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Python 3.12 is required inside .venv (detected output: $pyVersion)."
        exit 1
    }
    Write-Host "      Python $pyVersion detected in .venv."

    Write-Host "[2/5] Checking database configuration (without exposing secrets)..."
    & $VenvPython -m sentinelvoice.demo --check-config
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    Write-Host "[3/5] Probing PostgreSQL connectivity..."
    & $VenvPython -m sentinelvoice.demo --probe-db
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    Write-Host "[4/5] Applying pending Alembic migrations (upgrade head)..."
    & $VenvPython -m sentinelvoice.demo --migrate
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    Write-Host "[5/5] Running SentinelVoice end-to-end API, OutboxWorker, State & Audit demo..."
    & $VenvPython -m sentinelvoice.demo
    $demoExit = $LASTEXITCODE
    $OverallStopwatch.Stop()
    Write-Host ("Total script runtime: {0:N2}s" -f $OverallStopwatch.Elapsed.TotalSeconds)
    if ($demoExit -ne 0) {
        exit $demoExit
    }
    exit 0
}
finally {
    Pop-Location
}
