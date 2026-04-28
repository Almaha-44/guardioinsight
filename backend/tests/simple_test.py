"""
Simple test to verify everything works
"""
import sys
import os

print("=" * 60)
print("🧪 Guardio Insight - Simple System Test")
print("=" * 60)
print()

# Test 1: Python version
print("1️⃣ Python Version:")
print(f"   {sys.version}")
print(f"   ✅ Python {sys.version_info.major}.{sys.version_info.minor}")
print()

# Test 2: Check if in virtual environment
print("2️⃣ Virtual Environment:")
if hasattr(sys, 'real_prefix') or (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix):
    print("   ✅ Running in virtual environment")
    print(f"   Path: {sys.prefix}")
else:
    print("   ⚠️  NOT in virtual environment!")
print()

# Test 3: Import Flask
print("3️⃣ Flask Import:")
try:
    import flask
    print(f"   ✅ Flask {flask.__version__} imported successfully")
except ImportError as e:
    print(f"   ❌ Flask import failed: {e}")
    sys.exit(1)
print()

# Test 4: Import SQLAlchemy
print("4️⃣ SQLAlchemy Import:")
try:
    import sqlalchemy
    print(f"   ✅ SQLAlchemy {sqlalchemy.__version__} imported successfully")
except ImportError as e:
    print(f"   ❌ SQLAlchemy import failed: {e}")
    sys.exit(1)
print()

# Test 5: Import XGBoost
print("5️⃣ XGBoost Import:")
try:
    import xgboost as xgb
    print(f"   ✅ XGBoost {xgb.__version__} imported successfully")
except ImportError as e:
    print(f"   ❌ XGBoost import failed: {e}")
    sys.exit(1)
print()

# Test 6: Check model files
print("6️⃣ Model Files:")
model_path = "ml_models/url_detector/xgboost_model.json"
scaler_path = "ml_models/url_detector/scaler.pkl"

if os.path.exists(model_path):
    print(f"   ✅ XGBoost model found: {model_path}")
else:
    print(f"   ❌ XGBoost model NOT found: {model_path}")

if os.path.exists(scaler_path):
    print(f"   ✅ Scaler found: {scaler_path}")
else:
    print(f"   ❌ Scaler NOT found: {scaler_path}")
print()

# Test 7: Load model
print("7️⃣ Load ML Model:")
try:
    import joblib
    model = xgb.Booster()
    model.load_model(model_path)
    scaler = joblib.load(scaler_path)
    print("   ✅ Model and scaler loaded successfully")
except Exception as e:
    print(f"   ❌ Model loading failed: {e}")
print()

# Test 8: Import app
print("8️⃣ Import Application:")
try:
    from app import app
    print("   ✅ Application imported successfully")
except Exception as e:
    print(f"   ❌ Application import failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
print()

# Test 9: Check database
print("9️⃣ Database Check:")
try:
    from database.models import db, User
    with app.app_context():
        user_count = User.query.count()
        print(f"   ✅ Database connected")
        print(f"   Users in database: {user_count}")
except Exception as e:
    print(f"   ❌ Database check failed: {e}")
print()

# Test 10: Test URL Detector
print("🔟 URL Detector Test:")
try:
    from ml_models.url_detector import URLDetector
    detector = URLDetector(model_path, scaler_path)
    
    # Test with safe URL
    prediction, confidence, features = detector.predict("https://www.google.com")
    print(f"   ✅ URL Detector working")
    print(f"   Test URL: https://www.google.com")
    print(f"   Prediction: {prediction}")
    print(f"   Confidence: {confidence}%")
except Exception as e:
    print(f"   ❌ URL Detector test failed: {e}")
    import traceback
    traceback.print_exc()
print()

print("=" * 60)
print("✅ All tests completed!")
print("=" * 60)
print()
print("📝 Next steps:")
print("   1. Run: python app.py")
print("   2. Open: http://127.0.0.1:5000/")
print("   3. Test: http://127.0.0.1:5000/api/health")
print()
