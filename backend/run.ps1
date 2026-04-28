# Guardio Insight Backend - Run Script
# تشغيل خادم Flask

Write-Host ""
Write-Host "Starting Guardio Insight Backend..." -ForegroundColor Green
Write-Host ""

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Set Flask environment variables
$env:FLASK_APP = "app.py"
$env:FLASK_ENV = "development"

# Run Flask server
flask run --port 5001
