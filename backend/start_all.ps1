# Starts both NIDS Backend (127.0.0.1:5000) and Frontend (localhost:8000)
# For real Npcap packet capture on Windows, run PowerShell as Administrator.

$ErrorActionPreference = "Stop"
$BackendDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $BackendDir
$FrontendDir = Join-Path $RepoRoot "frontend"

Set-Location $BackendDir

function Resolve-Python {
    $StorePy313 = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\python.exe"
    $candidates = @(
        "C:\Program Files\Python313\python.exe",
        $StorePy313,
        "C:\Program Files\Python312\python.exe",
        "C:\Program Files\Python311\python.exe",
        "C:\Program Files\Python314\python.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return "python"
}

$SysPy = Resolve-Python

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment using $SysPy ..."
    & $SysPy -m venv .venv
}

$VenvPy = Join-Path $BackendDir ".venv\Scripts\python.exe"
$VenvPip = Join-Path $BackendDir ".venv\Scripts\pip.exe"

Write-Host "Ensuring backend dependencies are installed..."
& $VenvPip install -r requirements.txt

Write-Host "Checking Npcap / Scapy capture readiness..."
try {
    & $VenvPy check_capture.py
} catch {
    Write-Warning "Capture check returned a warning (see above)."
}

Write-Host "Launching frontend server on http://localhost:8000 in a new window..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd `"$FrontendDir`"; `"$VenvPy`" -m http.server 8000"

if (-not $env:NIDS_SECRET_KEY) {
    $env:NIDS_SECRET_KEY = (& $VenvPy -c "import secrets; print(secrets.token_hex(32))")
}
if (-not $env:NIDS_ENV) {
    $env:NIDS_ENV = "development"
}

Write-Host "Starting NIDS Flask backend on http://127.0.0.1:5000 ..."
Write-Host "Open http://localhost:8000 in your browser when ready."
& $VenvPy app.py
