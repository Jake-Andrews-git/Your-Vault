$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$python = Join-Path $root "venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Virtual environment Python not found at $python"
}

$env:DATABASE_URL = "sqlite:///./local-yourvault.db"
$env:COOKIE_SECURE = "false"
$port = 8001

Write-Host "Using DATABASE_URL=$env:DATABASE_URL"
Write-Host "Running Alembic migrations..."
& $python -m alembic upgrade head

Write-Host "Starting YourVault at http://127.0.0.1:$port/web/login"
& $python -m uvicorn app.main:app --host 127.0.0.1 --port $port --reload
