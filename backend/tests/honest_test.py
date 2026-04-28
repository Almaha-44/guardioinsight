"""
Honest System Test - Compare with VirusTotal
Testing multiple real URLs to find false positives
"""
import warnings
warnings.filterwarnings('ignore')

import requests
import time
from ml_models.url_detector import URLDetectorV2

print("=" * 70)
print("🔴 HONEST SYSTEM TEST - Finding All Problems")
print("=" * 70)

# Initialize detector
detector = URLDetectorV2()

# Test URLs - mix of safe and suspicious looking
test_urls = [
    # Obviously safe major sites
    "https://www.google.com",
    "https://www.facebook.com",
    "https://www.amazon.com",
    "https://www.microsoft.com",
    
    # Safe but might look suspicious (new domains, unknown, etc)
    "https://www.aliexpress.com",
    "https://www.shopify.com",
    "https://www.github.io",
    
    # Random real websites
    "https://www.bbc.com/news",
    "https://www.cnn.com",
    "https://www.reddit.com",
    
    # URLs that SHOULD be detected as phishing (if they exist)
    "http://paypal-secure-login.tk",
    "http://microsoft-verify-account.ml",
]

print("\n📊 Testing URLs:\n")

results = []
for url in test_urls:
    print(f"Testing: {url}")
    start = time.time()
    
    try:
        prediction, confidence, features = detector.predict(url)
        elapsed = time.time() - start
        
        result = {
            'url': url,
            'prediction': prediction,
            'confidence': confidence,
            'time': elapsed,
            'domain_age': features.get('domain_age', 0),
            'dns_record': features.get('dns_record', 1),
        }
        results.append(result)
        
        status = "✅" if prediction == "Safe" else "🚫" if prediction == "Phishing" else "⚠️"
        print(f"  {status} {prediction} ({confidence}%) - Age: {features.get('domain_age', 0)} days")
        
    except Exception as e:
        print(f"  ❌ Error: {e}")
        results.append({'url': url, 'prediction': 'Error', 'error': str(e)})
    
    print()

# Summary
print("\n" + "=" * 70)
print("📊 SUMMARY")
print("=" * 70)

safe_count = sum(1 for r in results if r.get('prediction') == 'Safe')
phishing_count = sum(1 for r in results if r.get('prediction') == 'Phishing')
error_count = sum(1 for r in results if r.get('prediction') == 'Error')

print(f"Total URLs tested: {len(test_urls)}")
print(f"Safe: {safe_count}")
print(f"Phishing: {phishing_count}")
print(f"Errors: {error_count}")

# Show potential false positives
print("\n🔴 POTENTIAL FALSE POSITIVES (Safe sites marked as Phishing):")
major_sites = ['google.com', 'facebook.com', 'amazon.com', 'microsoft.com', 
               'bbc.com', 'cnn.com', 'reddit.com', 'aliexpress.com', 'shopify.com']
for r in results:
    if r.get('prediction') == 'Phishing':
        is_major = any(site in r['url'] for site in major_sites)
        if is_major:
            print(f"  🆘 FALSE POSITIVE: {r['url']} marked as Phishing!")
