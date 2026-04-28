# Guardio Insight API Testing Script
# سكريبت اختبار الواجهة البرمجية

$baseUrl = "http://127.0.0.1:5000"

Write-Host "🧪 Testing Guardio Insight API..." -ForegroundColor Cyan
Write-Host ""

# Test 1: Health Check
Write-Host "1️⃣ Testing Health Check..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "$baseUrl/api/health" -Method Get
    Write-Host "✅ Health Check: " -ForegroundColor Green -NoNewline
    Write-Host $response.status
    Write-Host ""
} catch {
    Write-Host "❌ Health Check Failed: $_" -ForegroundColor Red
}

# Test 2: Analyze URL (Legitimate)
Write-Host "2️⃣ Testing URL Analysis (Legitimate URL)..." -ForegroundColor Yellow
try {
    $body = @{
        url = "https://www.google.com"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "$baseUrl/api/url/analyze" -Method Post -Body $body -ContentType "application/json"
    Write-Host "✅ URL Analysis Result:" -ForegroundColor Green
    Write-Host "   URL: $($response.url)"
    Write-Host "   Prediction: $($response.prediction)"
    Write-Host "   Confidence: $($response.confidence)%"
    Write-Host "   Risk Level: $($response.risk_level)"
    Write-Host ""
} catch {
    Write-Host "❌ URL Analysis Failed: $_" -ForegroundColor Red
}

# Test 3: Analyze URL (Suspicious)
Write-Host "3️⃣ Testing URL Analysis (Suspicious URL)..." -ForegroundColor Yellow
try {
    $body = @{
        url = "http://paypal-secure-login.tk/verify"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "$baseUrl/api/url/analyze" -Method Post -Body $body -ContentType "application/json"
    Write-Host "✅ URL Analysis Result:" -ForegroundColor Green
    Write-Host "   URL: $($response.url)"
    Write-Host "   Prediction: $($response.prediction)"
    Write-Host "   Confidence: $($response.confidence)%"
    Write-Host "   Risk Level: $($response.risk_level)"
    Write-Host ""
} catch {
    Write-Host "❌ URL Analysis Failed: $_" -ForegroundColor Red
}

# Test 4: Register User
Write-Host "4️⃣ Testing User Registration..." -ForegroundColor Yellow
try {
    $body = @{
        username = "testuser"
        email = "test@example.com"
        password = "Test@123"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "$baseUrl/api/auth/register" -Method Post -Body $body -ContentType "application/json"
    Write-Host "✅ User Registered:" -ForegroundColor Green
    Write-Host "   Username: $($response.user.username)"
    Write-Host "   Email: $($response.user.email)"
    Write-Host ""
} catch {
    if ($_.Exception.Response.StatusCode -eq 409) {
        Write-Host "⚠️  User already exists (this is OK)" -ForegroundColor Yellow
    } else {
        Write-Host "❌ Registration Failed: $_" -ForegroundColor Red
    }
}

# Test 5: Login
Write-Host "5️⃣ Testing User Login..." -ForegroundColor Yellow
try {
    $body = @{
        email = "test@example.com"
        password = "Test@123"
    } | ConvertTo-Json
    
    $response = Invoke-RestMethod -Uri "$baseUrl/api/auth/login" -Method Post -Body $body -ContentType "application/json"
    Write-Host "✅ Login Successful:" -ForegroundColor Green
    Write-Host "   Access Token: $($response.access_token.Substring(0, 50))..."
    Write-Host ""
    
    # Save token for next tests
    $global:accessToken = $response.access_token
} catch {
    Write-Host "❌ Login Failed: $_" -ForegroundColor Red
}

# Test 6: Get Current User (with auth)
if ($global:accessToken) {
    Write-Host "6️⃣ Testing Get Current User (Authenticated)..." -ForegroundColor Yellow
    try {
        $headers = @{
            "Authorization" = "Bearer $global:accessToken"
        }
        
        $response = Invoke-RestMethod -Uri "$baseUrl/api/auth/me" -Method Get -Headers $headers
        Write-Host "✅ Current User:" -ForegroundColor Green
        Write-Host "   Username: $($response.username)"
        Write-Host "   Email: $($response.email)"
        Write-Host "   Role: $($response.role)"
        Write-Host ""
    } catch {
        Write-Host "❌ Get Current User Failed: $_" -ForegroundColor Red
    }
}

# Test 7: Get URL Analysis History (with auth)
if ($global:accessToken) {
    Write-Host "7️⃣ Testing URL Analysis History (Authenticated)..." -ForegroundColor Yellow
    try {
        $headers = @{
            "Authorization" = "Bearer $global:accessToken"
        }
        
        $response = Invoke-RestMethod -Uri "$baseUrl/api/url/history" -Method Get -Headers $headers
        Write-Host "✅ Analysis History:" -ForegroundColor Green
        Write-Host "   Total Analyses: $($response.total)"
        Write-Host ""
    } catch {
        Write-Host "❌ Get History Failed: $_" -ForegroundColor Red
    }
}

Write-Host "✅ All Tests Completed!" -ForegroundColor Green
Write-Host ""
Write-Host "📝 Notes:" -ForegroundColor Cyan
Write-Host "   - Server is running on: $baseUrl"
Write-Host "   - Admin credentials: admin@guardio-insight.com / Admin@123"
Write-Host "   - Check logs/ folder for detailed logs"
Write-Host ""
