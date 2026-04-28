"""Test the real URL detector with actual WHOIS, DNS, and HTML analysis"""
import warnings
warnings.filterwarnings('ignore')

import time
from ml_models.url_detector import URLDetectorV2

print("=" * 60)
print("Testing Real URL Detector")
print("=" * 60)

# Initialize detector
print("\nLoading model...")
d = URLDetectorV2()
print("Model loaded!\n")

# Test URLs
test_urls = [
    "https://google.com",
    "https://tedxtaiz.com",
    "http://fake-paypal-login.tk",
]

for url in test_urls:
    print(f"\n{'='*60}")
    print(f"Testing: {url}")
    print("-" * 60)
    
    start = time.time()
    prediction, confidence, features = d.predict(url)
    elapsed = time.time() - start
    
    print(f"Time: {elapsed:.2f}s")
    print(f"Prediction: {prediction}")
    print(f"Confidence: {confidence}%")
    print(f"\nReal Features:")
    print(f"  - Domain Age: {features.get('domain_age', 0)} days")
    print(f"  - WHOIS Registered: {features.get('whois_registered_domain', 0)}")
    print(f"  - DNS Record: {features.get('dns_record', 0)}")
    print(f"  - Hyperlinks: {features.get('nb_hyperlinks', 0)}")
    print(f"  - Login Form: {features.get('login_form', 0)}")
    print(f"  - iFrame: {features.get('iframe', 0)}")
    print(f"  - Empty Title: {features.get('empty_title', 0)}")

print("\n" + "=" * 60)
print("Testing Complete!")
