# ====================================
# Guardio Insight - Automated Setup Script
# Run: .\setup.ps1
# ====================================

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Guardio Insight - Automated Setup    " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Python
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host "[ERROR] Python not found! Install from https://python.org" -ForegroundColor Red
    Write-Host "        Make sure to check 'Add Python to PATH' during installation" -ForegroundColor Yellow
    exit 1
}
$pyVersion = python --version 2>&1
Write-Host "[OK] $pyVersion found" -ForegroundColor Green

# 2. Create virtual environment
if (-not (Test-Path "venv")) {
    Write-Host "[..] Creating virtual environment..." -ForegroundColor Yellow
    python -m venv venv
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to create virtual environment" -ForegroundColor Red
        exit 1
    }
    Write-Host "[OK] Virtual environment created" -ForegroundColor Green
} else {
    Write-Host "[OK] Virtual environment already exists" -ForegroundColor Green
}

# 3. Activate venv
try {
    .\venv\Scripts\Activate.ps1
    Write-Host "[OK] Virtual environment activated" -ForegroundColor Green
} catch {
    Write-Host "[WARN] Could not activate venv. Run: Set-ExecutionPolicy RemoteSigned -Scope CurrentUser" -ForegroundColor Yellow
    Write-Host "       Then run this script again" -ForegroundColor Yellow
    exit 1
}

# 4. Upgrade pip
Write-Host "[..] Upgrading pip..." -ForegroundColor Yellow
python -m pip install --upgrade pip 2>&1 | Out-Null
Write-Host "[OK] pip upgraded" -ForegroundColor Green

# 5. Install dependencies
Write-Host "[..] Installing dependencies (this may take a few minutes)..." -ForegroundColor Yellow
pip install -r requirements.txt 2>&1 | ForEach-Object {
    if ($_ -match "ERROR") { Write-Host "  $_" -ForegroundColor Red }
}
Write-Host "[OK] Dependencies installed" -ForegroundColor Green

# 6. Create .env if missing
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[OK] .env created from .env.example" -ForegroundColor Green
    Write-Host "     Edit .env to customize settings if needed" -ForegroundColor Yellow
} else {
    Write-Host "[OK] .env already exists" -ForegroundColor Green
}

# 7. Create instance directory for SQLite
if (-not (Test-Path "instance")) {
    New-Item -ItemType Directory -Path "instance" | Out-Null
}
Write-Host "[OK] Instance directory ready" -ForegroundColor Green

# 8. Create logs directory
if (-not (Test-Path "logs")) {
    New-Item -ItemType Directory -Path "logs" | Out-Null
}
Write-Host "[OK] Logs directory ready" -ForegroundColor Green

# 9. Initialize database
Write-Host "[..] Initializing database..." -ForegroundColor Yellow
python manage.py init_db 2>&1 | Out-Null
Write-Host "[OK] Database initialized" -ForegroundColor Green

# 10. Create admin account
Write-Host "[..] Creating admin account..." -ForegroundColor Yellow
python manage.py create_admin 2>&1 | Out-Null
Write-Host "[OK] Admin account ready (password from ADMIN_PASSWORD in .env)" -ForegroundColor Green

# 11. Seed blacklist
Write-Host "[..] Seeding blacklist..." -ForegroundColor Yellow
python manage.py seed_blacklist 2>&1 | Out-Null
Write-Host "[OK] Blacklist seeded" -ForegroundColor Green

# 12. Check BERT models
$bertEnglish = Test-Path "ml_models\text_detector\bert_english\model.safetensors"
$bertArabic  = Test-Path "ml_models\arabic_detector\model.safetensors"

if ($bertEnglish -and $bertArabic) {
    Write-Host "[OK] BERT models found" -ForegroundColor Green
} else {
    Write-Host "[WARN] BERT models not found (~1.8 GB)" -ForegroundColor Yellow
    Write-Host "       Run from project root: python download_models.py" -ForegroundColor Yellow
    Write-Host "       Or download manually from:" -ForegroundColor Yellow
    Write-Host "       https://drive.google.com/file/d/1fz6XazEJntXRikTckADSEogt0x2NIeaU" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "   Setup Complete!                      " -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green
Write-Host ""
Write-Host "To start the backend:" -ForegroundColor White
Write-Host "  .\run.ps1" -ForegroundColor Cyan
Write-Host ""
Write-Host "Or manually:" -ForegroundColor White
Write-Host "  1. .\venv\Scripts\Activate.ps1" -ForegroundColor Cyan
Write-Host "  2. flask run --port 5000" -ForegroundColor Cyan
Write-Host ""
Write-Host "The app will be available at: http://127.0.0.1:5000" -ForegroundColor White
Write-Host ""
