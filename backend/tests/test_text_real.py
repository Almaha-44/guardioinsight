"""
Real-world test for Text Analyzer
Testing with actual phishing and legitimate texts
"""
from ml_models.text_analyzer import get_text_analyzer

# Test cases
test_cases = [
    {
        "name": "Legitimate Email",
        "text": "Hi John, Hope you're doing well. Just wanted to follow up on our meeting yesterday. Let me know if you have any questions. Best regards, Sarah",
        "expected": "Safe"
    },
    {
        "name": "Obvious Phishing - Urgent + Money",
        "text": "URGENT! Your bank account has been suspended. Click here immediately to verify your account or you will lose $5000. Act now within 24 hours!",
        "expected": "Phishing"
    },
    {
        "name": "Arabic Phishing",
        "text": "عاجل! تم تعليق حسابك البنكي. انقر هنا فوراً للتحقق من حسابك أو ستفقد 5000 ريال. تصرف الآن خلال 24 ساعة!",
        "expected": "Phishing"
    },
    {
        "name": "Subtle Phishing - No obvious keywords",
        "text": "Hello, We noticed unusual activity. Please review your recent transactions at www.secure-bank-login.com",
        "expected": "Phishing"
    },
    {
        "name": "Normal SMS",
        "text": "Your package will arrive tomorrow between 2-4 PM. Track it here: amazon.com/track",
        "expected": "Safe"
    },
    {
        "name": "Phishing SMS with URL",
        "text": "Your package is waiting. Confirm delivery: bit.ly/pkg123 or it will be returned",
        "expected": "Phishing"
    },
    {
        "name": "Prize Scam",
        "text": "Congratulations! You won $10,000 in our lottery. Click here to claim your prize before it expires!",
        "expected": "Phishing"
    },
    {
        "name": "Work Email",
        "text": "Team meeting scheduled for 3 PM today in conference room B. Please bring your project updates.",
        "expected": "Safe"
    }
]

print("=" * 80)
print("🔍 REAL-WORLD TEXT ANALYSIS TEST")
print("=" * 80)

# Initialize analyzer
print("\n📥 Loading Text Analyzer...")
analyzer = get_text_analyzer(auto_init=True)
print(f"✅ Model: {analyzer.model_name}")
print(f"✅ Device: {analyzer.device}")
print(f"✅ Initialized: {analyzer._initialized}")

# Test each case
results = []
correct = 0
total = len(test_cases)

print("\n" + "=" * 80)
print("TESTING CASES")
print("=" * 80)

for i, case in enumerate(test_cases, 1):
    print(f"\n{'='*80}")
    print(f"Test {i}/{total}: {case['name']}")
    print(f"{'='*80}")
    print(f"Text: {case['text'][:100]}...")
    print(f"Expected: {case['expected']}")
    
    try:
        prediction, confidence, features = analyzer.predict(case['text'], 'general')
        severity = analyzer.get_severity(confidence, prediction)
        
        is_correct = prediction == case['expected']
        if is_correct:
            correct += 1
            status = "✅ CORRECT"
        else:
            status = "❌ WRONG"
        
        print(f"\nResult: {prediction} ({confidence:.2f}%)")
        print(f"Severity: {severity}")
        print(f"Status: {status}")
        
        # Show key features
        print(f"\nKey Features:")
        print(f"  - Language: {features['language']}")
        print(f"  - Keywords found: {features['keyword_count']}")
        print(f"  - Urgency indicators: {features['urgency_indicators']}")
        print(f"  - URLs: {features['url_count']}")
        print(f"  - Money mention: {features['has_money_mention']}")
        print(f"  - Personal info request: {features['has_personal_info_request']}")
        
        if features['keywords_found']:
            print(f"  - Suspicious words: {', '.join(features['keywords_found'][:5])}")
        
        results.append({
            'case': case['name'],
            'expected': case['expected'],
            'predicted': prediction,
            'confidence': confidence,
            'correct': is_correct
        })
        
    except Exception as e:
        print(f"❌ ERROR: {str(e)}")
        results.append({
            'case': case['name'],
            'expected': case['expected'],
            'predicted': 'ERROR',
            'confidence': 0,
            'correct': False
        })

# Summary
print("\n" + "=" * 80)
print("📊 SUMMARY")
print("=" * 80)

accuracy = (correct / total) * 100
print(f"\nAccuracy: {correct}/{total} ({accuracy:.1f}%)")

print("\n📋 Detailed Results:")
print("-" * 80)
for r in results:
    status = "✅" if r['correct'] else "❌"
    print(f"{status} {r['case']:<30} | Expected: {r['expected']:<10} | Got: {r['predicted']:<10} | Conf: {r['confidence']:.1f}%")

# Analysis
print("\n" + "=" * 80)
print("🔍 ANALYSIS")
print("=" * 80)

false_positives = [r for r in results if r['expected'] == 'Safe' and r['predicted'] == 'Phishing']
false_negatives = [r for r in results if r['expected'] == 'Phishing' and r['predicted'] == 'Safe']

print(f"\n❌ False Positives (Safe marked as Phishing): {len(false_positives)}")
for fp in false_positives:
    print(f"   - {fp['case']}")

print(f"\n❌ False Negatives (Phishing marked as Safe): {len(false_negatives)}")
for fn in false_negatives:
    print(f"   - {fn['case']}")

if accuracy >= 80:
    print(f"\n✅ GOOD: Model accuracy is {accuracy:.1f}% (acceptable for production)")
elif accuracy >= 60:
    print(f"\n⚠️ MODERATE: Model accuracy is {accuracy:.1f}% (needs improvement)")
else:
    print(f"\n🔴 POOR: Model accuracy is {accuracy:.1f}% (not suitable for production)")

print("\n" + "=" * 80)
print("✅ TEST COMPLETE")
print("=" * 80)
