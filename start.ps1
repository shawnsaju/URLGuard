# URLGuard — Startup Script (PowerShell)
# Runs both the Django backend and React frontend simultaneously.
#
# Usage: Right-click → "Run with PowerShell" OR run from terminal:
#     .\start.ps1

$ROOT = $PSScriptRoot
$BACKEND = Join-Path $ROOT "backend"
$FRONTEND = Join-Path $ROOT "frontend"

Write-Host ""
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  URLGuard - AI URL Maliciousness Checker" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

# ─── Step 1: Check Python virtual environment ───────────────────────────────
$VENV = Join-Path $BACKEND "venv"
if (-not (Test-Path (Join-Path $VENV "Scripts\python.exe"))) {
    Write-Host "[1/5] Creating Python virtual environment..." -ForegroundColor Yellow
    python -m venv $VENV
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: Failed to create venv. Is Python installed?" -ForegroundColor Red; exit 1 }
    Write-Host "      Created: $VENV" -ForegroundColor Green
} else {
    Write-Host "[1/5] Virtual environment found." -ForegroundColor Green
}

$PYTHON = Join-Path $VENV "Scripts\python.exe"
$PIP = Join-Path $VENV "Scripts\pip.exe"

# ─── Step 2: Install Python dependencies ────────────────────────────────────
Write-Host "[2/5] Installing Python dependencies..." -ForegroundColor Yellow
& $PIP install -r (Join-Path $BACKEND "requirements.txt") --quiet
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: pip install failed." -ForegroundColor Red; exit 1 }
Write-Host "      Dependencies installed." -ForegroundColor Green

# ─── Step 3: Train ML model if not already trained ──────────────────────────
$MODEL = Join-Path $BACKEND "ml\model.pkl"
if (-not (Test-Path $MODEL)) {
    Write-Host "[3/5] Training ML model (first-time setup)..." -ForegroundColor Yellow
    Push-Location $BACKEND
    & $PYTHON ml/trainer.py
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: Model training failed." -ForegroundColor Red; exit 1 }
    Pop-Location
    Write-Host "      Model trained and saved." -ForegroundColor Green
} else {
    Write-Host "[3/5] ML model already trained." -ForegroundColor Green
}

# ─── Step 4: Django migrations ──────────────────────────────────────────────
Write-Host "[4/5] Running Django migrations..." -ForegroundColor Yellow
Push-Location $BACKEND
& $PYTHON manage.py migrate --run-syncdb 2>&1 | Out-Null
Write-Host "      Migrations complete." -ForegroundColor Green
Pop-Location

# ─── Step 5: Launch servers ─────────────────────────────────────────────────
Write-Host "[5/5] Starting servers..." -ForegroundColor Yellow
Write-Host ""
Write-Host "  Backend  →  http://localhost:8000/api/" -ForegroundColor Cyan
Write-Host "  Frontend →  http://localhost:5173/" -ForegroundColor Cyan
Write-Host "  Admin    →  http://localhost:8000/admin/" -ForegroundColor Cyan
Write-Host ""
Write-Host "Press Ctrl+C to stop all servers." -ForegroundColor DarkGray
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

# Start Django in a new window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$BACKEND'; & '$PYTHON' manage.py runserver 8000"

# Start React in a new window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$FRONTEND'; npm run dev"

Write-Host "Both servers launched in separate windows." -ForegroundColor Green
Write-Host "Opening browser..." -ForegroundColor Yellow
Start-Sleep -Seconds 3
Start-Process "http://localhost:5173"
