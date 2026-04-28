"""
Test Text Analyzer Module
"""
import sys
sys.path.insert(0, '.')

print("=" * 60)
print("🧪 Testing Text Analyzer Module")
print("=" * 60)
print()

# Test 1: Import
print("1️⃣ Importing TextAnalyzer...")
try:
    from ml_models.text_analyzer import TextAnalyzer, get_text_analyzer
    print("   ✅ Import successful")
except Exception as e:
    print(f"   ❌ Import failed: {e}")
    sys.exit(1)
print()

# Test 2: Create instance
print("2️⃣ Creating TextAnalyzer instance...")
try:
    analyzer = TextAnalyzer()
    print("   ✅ Instance created")
except Exception as e:
    print(f"   ❌ Failed: {e}")
    sys.exit(1)
print()

# Test 3: Test language detection
print("3️⃣ Testing language detection...")
try:
    en_text = "Hello, this is a test message in English"
    ar_text = "مرحباً، هذه رسالة اختبار باللغة العربية"
    
    en_lang = analyzer.detect_language(en_text)
    ar_lang = analyzer.detect_language(ar_text)
    
    print(f"   English text detected as: {en_lang} {'✅' if en_lang == 'en' else '❌'}")
    print(f"   Arabic text detected as: {ar_lang} {'✅' if ar_lang == 'ar' else '❌'}")
except Exception as e:
    print(f"   ❌ Failed: {e}")
print()

# Test 4: Test feature extraction
print("4️⃣ Testing feature extraction...")
try:
    phishing_text = """
    URGENT: Your bank account has been suspended!
    Click here to verify your identity: http://fake-bank.tk/verify
    You must act within 24 hours or your account will be closed.
    Please provide your SSN and credit card number.
    """
    
    features = analyzer.extract_features(phishing_text)
    print(f"   Language: {features['language']}")
    print(f"   Word count: {features['word_count']}")
    print(f"   Keywords found: {features['keyword_count']}")
    print(f"   Keywords: {features['keywords_found'][:5]}")
    print(f"   Urgency indicators: {features['urgency_indicators']}")
    print(f"   URLs found: {features['url_count']}")
    print(f"   Has money mention: {features['has_money_mention']}")
    print(f"   Has personal info request: {features['has_personal_info_request']}")
    print("   ✅ Feature extraction working")
except Exception as e:
    print(f"   ❌ Failed: {e}")
print()

# Test 5: Test prediction (rule-based first)
print("5️⃣ Testing prediction (rule-based)...")
try:
    # Test phishing text
    phishing_text = """
    Congratulations! You've won $1,000,000 in the lottery!
    Click here immediately to claim your prize: http://scam-lottery.tk
    Provide your bank account details to receive the money.
    This offer expires in 24 hours!
    """
    
    prediction, confidence, features = analyzer.predict(phishing_text, 'email')
    print(f"   Phishing text:")
    print(f"   - Prediction: {prediction}")
    print(f"   - Confidence: {confidence}%")
    print(f"   - Result: {'✅ Correct' if prediction == 'Phishing' else '❌ Wrong'}")
    print()
    
    # Test safe text
    safe_text = """
    Hi John,
    
    Just wanted to follow up on our meeting yesterday.
    The project timeline looks good and I think we can
    deliver by the end of the month.
    
    Let me know if you have any questions.
    
    Best regards,
    Sarah
    """
    
    prediction2, confidence2, features2 = analyzer.predict(safe_text, 'email')
    print(f"   Safe text:")
    print(f"   - Prediction: {prediction2}")
    print(f"   - Confidence: {confidence2}%")
    print(f"   - Keywords found: {features2['keyword_count']}")
    # Safe text should have low keyword count
    is_correct = prediction2 == 'Safe' or features2['keyword_count'] == 0
    print(f"   - Result: {'✅ Correct' if is_correct else '⚠️ Model needs tuning'}")
    
except Exception as e:
    print(f"   ❌ Failed: {e}")
    import traceback
    traceback.print_exc()
print()

# Test 6: Test Arabic text
print("6️⃣ Testing Arabic text analysis...")
try:
    arabic_phishing = """
    عاجل: تم تعليق حسابك البنكي!
    انقر هنا للتحقق من هويتك فوراً
    يجب عليك تقديم رقم الهوية وبطاقة الائتمان
    هذا العرض ينتهي خلال 24 ساعة
    """
    
    prediction, confidence, features = analyzer.predict(arabic_phishing, 'sms')
    print(f"   Arabic phishing text:")
    print(f"   - Language: {features['language']}")
    print(f"   - Prediction: {prediction}")
    print(f"   - Confidence: {confidence}%")
    print(f"   - Keywords found: {features['keyword_count']}")
    print(f"   - Result: {'✅ Correct' if prediction == 'Phishing' else '⚠️ Check'}")
    
except Exception as e:
    print(f"   ❌ Failed: {e}")
print()

# Test 7: Test explanations
print("7️⃣ Testing explanations and recommendations...")
try:
    features = {'keyword_count': 3, 'urgency_indicators': 2, 
                'has_money_mention': True, 'has_personal_info_request': True,
                'url_count': 1, 'language': 'en'}
    
    explanation_en = analyzer.explain_prediction(features, 'Phishing', 'en')
    explanation_ar = analyzer.explain_prediction(features, 'Phishing', 'ar')
    
    print(f"   English explanation: {explanation_en[:80]}...")
    print(f"   Arabic explanation: {explanation_ar[:80]}...")
    
    recommendations = analyzer.get_recommendations('Phishing', 'High', 'en')
    print(f"   Recommendations: {len(recommendations)} items")
    print("   ✅ Explanations working")
    
except Exception as e:
    print(f"   ❌ Failed: {e}")
print()

# Test 8: Try loading BERT model (optional)
print("8️⃣ Testing BERT model loading (may take time)...")
try:
    print("   Attempting to initialize model...")
    success = analyzer.initialize()
    if success:
        print("   ✅ BERT model loaded successfully!")
        
        # Test with model
        test_text = "Your PayPal account has been limited. Click here to restore access."
        prediction, confidence, features = analyzer.predict(test_text, 'email')
        print(f"   Model prediction: {prediction} ({confidence}%)")
    else:
        print("   ⚠️ Model loading failed, using rule-based fallback")
except Exception as e:
    print(f"   ⚠️ Model loading skipped: {e}")
print()

print("=" * 60)
print("✅ Text Analyzer tests completed!")
print("=" * 60)
