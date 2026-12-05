[CmdletBinding()]
param(
    [ValidateRange(1, 3600)]
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$BootstrapMarker = Join-Path $VenvDir ".sentinelvoice-bootstrap-incomplete"
$DemoLock = Join-Path $RepoRoot "requirements-demo.lock"
$OverallStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

function Get-RemainingSeconds {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Phase
    )

    $remaining = [int][Math]::Floor($TimeoutSeconds - $OverallStopwatch.Elapsed.TotalSeconds)
    if ($remaining -le 0) {
        [Console]::Error.WriteLine("TIMEOUT ERROR: Exceeded ${TimeoutSeconds}s global execution deadline before phase '$Phase'.")
        [Console]::Error.WriteLine("Exit code: 124")
        exit 124
    }
    return $remaining
}

function Format-WindowsArguments {
    param(
        [string[]]$ArgumentList = @()
    )

    $escaped = foreach ($arg in $ArgumentList) {
        if ($null -eq $arg -or $arg -eq "") {
            '""'
        }
        elseif ($arg -notmatch '[\s"]') {
            $arg
        }
        else {
            '"' + ($arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
        }
    }
    return ($escaped -join " ")
}

function Stop-ProcessTreeSafe {
    param(
        [Parameter(Mandatory = $true)]
        [int]$ProcessId
    )

    $taskkill = Get-Command taskkill.exe -ErrorAction SilentlyContinue
    if ($null -ne $taskkill) {
        & $taskkill.Source /PID $ProcessId /T /F *> $null
    }
    else {
        Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
    }
}

# Note: Uses ReadToEndAsync() + WaitForExit(200) polling for zero pipe-buffer deadlocks and deterministic
# tree termination on Windows PowerShell 5.1; subprocess stdout/stderr prints upon step completion or timeout.
function Invoke-BoundedProcess {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)]
        [string]$Phase,
        [switch]$StreamOutput
    )

    $null = Get-RemainingSeconds -Phase $Phase
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = Format-WindowsArguments -ArgumentList $Arguments
    $psi.WorkingDirectory = $RepoRoot
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = $null
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
    }
    catch {
        [Console]::Error.WriteLine("ERROR ($Phase): Failed to start '$FilePath': $($_.Exception.Message)")
        return [pscustomobject]@{
            ExitCode = 1
            Stdout   = ""
            Stderr   = $_.Exception.Message
            TimedOut = $false
        }
    }

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $timedOut = $false

    try {
        while (-not $proc.WaitForExit(200)) {
            if ($OverallStopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                Stop-ProcessTreeSafe -ProcessId $proc.Id
                $null = $proc.WaitForExit(2000)
                break
            }
        }
        $null = [System.Threading.Tasks.Task]::WaitAll(@($stdoutTask, $stderrTask), 2000)
        $stdout = if ($stdoutTask.IsCompleted) { $stdoutTask.Result } else { "" }
        $stderr = if ($stderrTask.IsCompleted) { $stderrTask.Result } else { "" }
        $exitCode = if ($timedOut) { 124 } else { $proc.ExitCode }

        if ($StreamOutput) {
            if ($stdout) { Write-Host $stdout.TrimEnd("`r", "`n") }
            if ($stderr) { [Console]::Error.WriteLine($stderr.TrimEnd("`r", "`n")) }
        }
        if ($timedOut) {
            [Console]::Error.WriteLine("TIMEOUT ERROR: Exceeded ${TimeoutSeconds}s global execution deadline during phase '$Phase' (limit applied after $([Math]::Round($OverallStopwatch.Elapsed.TotalSeconds, 2))s).")
        }

        return [pscustomobject]@{
            ExitCode = $exitCode
            Stdout   = $stdout
            Stderr   = $stderr
            TimedOut = $timedOut
        }
    }
    finally {
        if ($null -ne $proc) {
            if (-not $proc.HasExited) {
                Stop-ProcessTreeSafe -ProcessId $proc.Id
            }
            $proc.Dispose()
        }
    }
}

function Find-Python312Interpreter {
    $candidates = @()
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($null -ne $pyCmd) {
        $candidates += [pscustomobject]@{ Executable = $pyCmd.Source; PrefixArgs = @("-3.12"); Label = "py -3.12" }
    }
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($null -ne $pythonCmd) {
        $candidates += [pscustomobject]@{ Executable = $pythonCmd.Source; PrefixArgs = @(); Label = "python" }
    }
    $python312Cmd = Get-Command python3.12 -ErrorAction SilentlyContinue
    if ($null -ne $python312Cmd) {
        $candidates += [pscustomobject]@{ Executable = $python312Cmd.Source; PrefixArgs = @(); Label = "python3.12" }
    }

    foreach ($candidate in $candidates) {
        $checkArgs = @($candidate.PrefixArgs) + @(
            "-c",
            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'); sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)"
        )
        $res = Invoke-BoundedProcess -FilePath $candidate.Executable -Arguments $checkArgs -Phase "python-discovery"
        if ($res.TimedOut) {
            exit 124
        }
        if ($res.ExitCode -eq 0) {
            $detected = $res.Stdout.Trim()
            return [pscustomobject]@{
                Executable = $candidate.Executable
                PrefixArgs = $candidate.PrefixArgs
                Label      = $candidate.Label
                Version    = $detected
            }
        }
    }
    return $null
}

Push-Location $RepoRoot
try {
    $requiredImports = "import alembic, asyncpg, certifi, fastapi, httpcore, httpx, pydantic, pydantic_settings, sqlalchemy, uvicorn, sentinelvoice.demo"
    Write-Host "[1/5] Preparing Python 3.12 virtual environment (global limit: ${TimeoutSeconds}s)..."

    $venvExists = Test-Path $VenvDir
    $isMarkedIncomplete = Test-Path $BootstrapMarker

    if ($venvExists -and (-not $isMarkedIncomplete)) {
        if (-not (Test-Path $VenvPython)) {
            [Console]::Error.WriteLine("ENVIRONMENT ERROR: '$VenvDir' already exists without '$VenvPython'. Repair or recreate it manually; demo.ps1 will never delete or overwrite a pre-existing environment.")
            exit 1
        }
        $verRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
            "-c",
            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}'); sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)"
        ) -Phase "venv-version-check"
        if ($verRes.TimedOut) { exit 124 }
        if ($verRes.ExitCode -ne 0) {
            [Console]::Error.WriteLine("ENVIRONMENT ERROR: Existing '.venv' is not Python 3.12 (detected: $($verRes.Stdout.Trim())). Update or replace '.venv' manually.")
            exit 1
        }
        $pyVersion = $verRes.Stdout.Trim()
        Write-Host "      Existing Python $pyVersion virtual environment detected in .venv."

        $pkgRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @("-c", $requiredImports) -Phase "venv-package-check"
        if ($pkgRes.TimedOut) { exit 124 }
        if ($pkgRes.ExitCode -ne 0) {
            if ($pkgRes.Stderr) { [Console]::Error.WriteLine($pkgRes.Stderr.TrimEnd("`r", "`n")) }
            [Console]::Error.WriteLine("DEPENDENCY ERROR: Existing '.venv' is missing required demo packages or editable 'sentinelvoice' install.")
            [Console]::Error.WriteLine("Install strictly pinned demo dependencies cleanly into your existing '.venv':")
            [Console]::Error.WriteLine("  .\.venv\Scripts\python.exe -m pip install --no-deps -r requirements-demo.lock")
            [Console]::Error.WriteLine("  .\.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .")
            exit 1
        }
    }
    else {
        if (-not (Test-Path $DemoLock)) {
            [Console]::Error.WriteLine("DEPENDENCY ERROR: Required pinned demo lockfile not found at '$DemoLock'.")
            exit 1
        }
        if ($isMarkedIncomplete) {
            Write-Host "      Resuming incomplete SentinelVoice-created .venv bootstrap (.sentinelvoice-bootstrap-incomplete marker present)..."
        }
        if (-not $venvExists) {
            $null = New-Item -ItemType Directory -Path $VenvDir -Force
            Set-Content -Path $BootstrapMarker -Value "bootstrap-in-progress" -Encoding UTF8
        }
        elseif (-not (Test-Path $VenvPython)) {
            Write-Host "      Recreating python binaries inside incomplete SentinelVoice-created .venv..."
        }

        if (-not (Test-Path $VenvPython)) {
            $basePy = Find-Python312Interpreter
            if ($null -eq $basePy) {
                [Console]::Error.WriteLine("PREREQUISITE ERROR: Python 3.12 interpreter not found (checked 'py -3.12', 'python', 'python3.12'). Install Python 3.12 and re-run .\scripts\demo.ps1.")
                exit 3
            }
            Write-Host "      Creating .venv using $($basePy.Label) (Python $($basePy.Version))..."
            $createRes = Invoke-BoundedProcess -FilePath $basePy.Executable -Arguments (@($basePy.PrefixArgs) + @("-m", "venv", ".venv")) -Phase "venv-create" -StreamOutput
            if ($createRes.TimedOut) { exit 124 }
            if ($createRes.ExitCode -ne 0 -or -not (Test-Path $VenvPython)) {
                [Console]::Error.WriteLine("BOOTSTRAP ERROR: Failed to create '.venv' (exit code $($createRes.ExitCode)). Verify Python venv support is installed.")
                exit 1
            }
        }
        else {
            $markedVer = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
                "-c",
                "import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)"
            ) -Phase "marked-venv-version-check"
            if ($markedVer.TimedOut) { exit 124 }
            if ($markedVer.ExitCode -ne 0) {
                [Console]::Error.WriteLine("ENVIRONMENT ERROR: Incomplete '.venv' does not contain Python 3.12. Remove '.venv' manually and re-run .\scripts\demo.ps1.")
                exit 1
            }
        }

        $pipTimeout = [Math]::Max(5, [Math]::Min(30, (Get-RemainingSeconds -Phase "pip-lock-install")))
        Write-Host "      Installing strictly pinned demo dependencies from requirements-demo.lock (output prints on step completion)..."
        $lockInstallRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
            "-m", "pip", "install",
            "--disable-pip-version-check",
            "--no-input",
            "--timeout", "$pipTimeout",
            "--no-deps",
            "-r", $DemoLock
        ) -Phase "pip-lock-install" -StreamOutput
        if ($lockInstallRes.TimedOut) { exit 124 }
        if ($lockInstallRes.ExitCode -ne 0) {
            [Console]::Error.WriteLine("INSTALL ERROR: Failed to install pinned dependencies from requirements-demo.lock (exit code $($lockInstallRes.ExitCode)). Re-run .\scripts\demo.ps1 to resume after resolving network/TLS issues.")
            exit $lockInstallRes.ExitCode
        }

        Write-Host "      Installing SentinelVoice package in editable mode (--no-deps --no-build-isolation)..."
        $editableRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
            "-m", "pip", "install",
            "--disable-pip-version-check",
            "--no-input",
            "--no-deps",
            "--no-build-isolation",
            "-e", "."
        ) -Phase "pip-editable-install" -StreamOutput
        if ($editableRes.TimedOut) { exit 124 }
        if ($editableRes.ExitCode -ne 0) {
            [Console]::Error.WriteLine("INSTALL ERROR: Failed editable package install (exit code $($editableRes.ExitCode)). Re-run .\scripts\demo.ps1 to resume.")
            exit $editableRes.ExitCode
        }

        $verifyRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @("-c", $requiredImports) -Phase "venv-verify-imports"
        if ($verifyRes.TimedOut) { exit 124 }
        if ($verifyRes.ExitCode -ne 0) {
            if ($verifyRes.Stderr) { [Console]::Error.WriteLine($verifyRes.Stderr.TrimEnd("`r", "`n")) }
            [Console]::Error.WriteLine("BOOTSTRAP ERROR: Dependency installation finished but import verification failed.")
            exit 1
        }
        Remove-Item -Path $BootstrapMarker -Force -ErrorAction SilentlyContinue
        Write-Host "      Pinned Python 3.12 demo environment verified cleanly."
    }

    Write-Host "[2/5] Checking database configuration (without exposing secrets)..."
    $remCfg = Get-RemainingSeconds -Phase "check-config"
    $cfgRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
        "-m", "sentinelvoice.demo", "--check-config", "--timeout-seconds", "$remCfg"
    ) -Phase "check-config" -StreamOutput
    if ($cfgRes.TimedOut) { exit 124 }
    if ($cfgRes.ExitCode -ne 0) {
        $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
        [Console]::Error.WriteLine("")
        [Console]::Error.WriteLine("Database setup options (SentinelVoice will never invent a database URL or modify existing user databases):")
        [Console]::Error.WriteLine("  1. Local PostgreSQL (port 5432 on this machine):")
        [Console]::Error.WriteLine('     $env:SENTINELVOICE_DATABASE_URL = "postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/<database>"')
        [Console]::Error.WriteLine("     (If copying .env.example to .env for local host execution, change host 'postgres' to '127.0.0.1'.)")
        if ($null -ne $dockerCmd) {
            [Console]::Error.WriteLine("  2. Docker PostgreSQL service (Docker CLI detected at '$($dockerCmd.Source)'):")
            [Console]::Error.WriteLine('     $env:SENTINELVOICE_API_BEARER_TOKEN = & python -c "import secrets; print(secrets.token_urlsafe(24))"')
            [Console]::Error.WriteLine("     docker compose up -d postgres")
            [Console]::Error.WriteLine('     $env:SENTINELVOICE_DATABASE_URL = "postgresql+asyncpg://sentinelvoice:sentinelvoice_dev@127.0.0.1:5432/sentinelvoice"')
        }
        else {
            [Console]::Error.WriteLine("  2. Docker Desktop / Compose is NOT installed on this workstation (only local PostgreSQL can run here).")
        }
        exit $cfgRes.ExitCode
    }

    Write-Host "[3/5] Probing PostgreSQL connectivity..."
    $remProbe = Get-RemainingSeconds -Phase "db-probe"
    $probeWait = [Math]::Min(10, $remProbe)
    $probeRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
        "-m", "sentinelvoice.demo", "--probe-db",
        "--probe-wait-seconds", "$probeWait",
        "--timeout-seconds", "$remProbe"
    ) -Phase "db-probe" -StreamOutput
    if ($probeRes.TimedOut) { exit 124 }
    if ($probeRes.ExitCode -ne 0) {
        exit $probeRes.ExitCode
    }

    Write-Host "[4/5] Applying pending Alembic migrations (forward-only upgrade head)..."
    $remMig = Get-RemainingSeconds -Phase "migrate"
    $migRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
        "-m", "sentinelvoice.demo", "--migrate", "--timeout-seconds", "$remMig"
    ) -Phase "migrate" -StreamOutput
    if ($migRes.TimedOut) { exit 124 }
    if ($migRes.ExitCode -ne 0) {
        exit $migRes.ExitCode
    }

    Write-Host "[5/5] Running SentinelVoice end-to-end API, OutboxWorker, State & Audit demo..."
    $remDemo = Get-RemainingSeconds -Phase "demo-execution"
    $workerWait = [Math]::Min(20, $remDemo)
    $demoRes = Invoke-BoundedProcess -FilePath $VenvPython -Arguments @(
        "-m", "sentinelvoice.demo",
        "--worker-timeout", "$workerWait",
        "--timeout-seconds", "$remDemo"
    ) -Phase "demo-execution" -StreamOutput
    if ($demoRes.TimedOut) { exit 124 }

    $OverallStopwatch.Stop()
    Write-Host ("Total script runtime: {0:N2}s (budget: {1}s)" -f $OverallStopwatch.Elapsed.TotalSeconds, $TimeoutSeconds)
    exit $demoRes.ExitCode
}
finally {
    Pop-Location
}
