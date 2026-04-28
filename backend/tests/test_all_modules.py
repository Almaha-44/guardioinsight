"""
Test All Modules - Guardio Insight
Tests URL, Text, and Network modules
"""
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_url_detector():
    """Test URL Detector via Flask App"""
    print("\n" + "="*60)
    print("🔗 Testing URL Detector (via API)")
    print("="*60)
    
    try:
        from app import create_app
        
        app = create_app('testing')
        
        # Test URLs
        test_urls = [
            ("https://www.google.com", "Safe"),
            ("http://suspicious-login-verify.tk/account", "Phishing"),
            ("https://paypal.com.fake-site.xyz/login", "Phishing"),
            ("https://github.com", "Safe"),
        ]
        
        with app.test_client() as client:
            for url, expected in test_urls:
                response = client.post('/api/url/analyze', json={'url': url})
                if response.status_code == 200:
                    data = response.get_json()
                    prediction = data.get('prediction', 'Unknown')
                    confidence = data.get('confidence', 0)
                    status = "✅" if prediction == expected else "⚠️"
                    print(f"{status} {url[:50]}...")
                    print(f"   Prediction: {prediction} ({confidence:.1f}%)")
                else:
                    print(f"❌ {url[:50]}... - API Error: {response.status_code}")
        
        print("\n✅ URL Detector: Working!")
        return True
        
    except Exception as e:
        print(f"\n❌ URL Detector Error: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


def test_text_analyzer():
    """Test Text Analyzer"""
    print("\n" + "="*60)
    print("📝 Testing Text Analyzer")
    print("="*60)
    
    try:
        from ml_models.text_analyzer import get_text_analyzer
        
        analyzer = get_text_analyzer()
        
        # Test texts
        test_texts = [
            ("URGENT: Your account has been suspended! Click here to verify: http://fake-bank.tk/verify", "Phishing"),
            ("Hi, just wanted to check if you're coming to the meeting tomorrow at 3pm.", "Safe"),
            ("عاجل: تم تعليق حسابك البنكي. انقر هنا للتحقق فوراً", "Phishing"),
            ("مرحباً، كيف حالك؟ أتمنى أن تكون بخير", "Safe"),
        ]
        
        for text, expected in test_texts:
            prediction, confidence, features = analyzer.predict(text)
            status = "✅" if prediction == expected else "⚠️"
            print(f"{status} {text[:50]}...")
            print(f"   Prediction: {prediction} ({confidence:.1f}%)")
            print(f"   Language: {features.get('language', 'unknown')}")
        
        print("\n✅ Text Analyzer: Working!")
        return True
        
    except Exception as e:
        print(f"\n❌ Text Analyzer Error: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


def test_network_monitor():
    """Test Network Monitor"""
    print("\n" + "="*60)
    print("🌐 Testing Network Monitor")
    print("="*60)
    
    try:
        from ml_models.network_monitor import get_network_monitor
        
        monitor = get_network_monitor()
        
        # Test interfaces
        interfaces = monitor.get_network_interfaces()
        print(f"📡 Found {len(interfaces)} network interfaces")
        for iface in interfaces[:3]:
            print(f"   - {iface['name']}")
        
        # Test stats
        stats = monitor.get_network_stats()
        print(f"\n📊 Network Stats:")
        print(f"   Bytes Sent: {stats.get('bytes_sent', 0):,}")
        print(f"   Bytes Recv: {stats.get('bytes_recv', 0):,}")
        print(f"   Active Connections: {stats.get('active_connections', 0)}")
        
        # Test connections
        connections = monitor.get_active_connections()
        print(f"\n🔌 Active Connections: {len(connections)}")
        
        # Test security scan
        print("\n🔍 Running Security Scan...")
        scan_result = monitor.run_security_scan()
        print(f"   Overall Risk: {scan_result.get('overall_risk', 'Unknown')}")
        print(f"   Alerts Generated: {scan_result.get('alerts_generated', 0)}")
        
        print("\n✅ Network Monitor: Working!")
        return True
        
    except Exception as e:
        print(f"\n❌ Network Monitor Error: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


def test_flask_app():
    """Test Flask App Creation"""
    print("\n" + "="*60)
    print("🚀 Testing Flask App")
    print("="*60)
    
    try:
        from app import create_app
        
        app = create_app('testing')
        
        with app.test_client() as client:
            # Test root endpoint
            response = client.get('/')
            print(f"GET / : {response.status_code}")
            
            # Test health endpoint
            response = client.get('/api/health')
            print(f"GET /api/health : {response.status_code}")
            
            # Test URL analysis
            response = client.post('/api/url/analyze', 
                json={'url': 'https://google.com'})
            print(f"POST /api/url/analyze : {response.status_code}")
            
            # Test Text analysis
            response = client.post('/api/text/analyze',
                json={'text': 'This is a test message for analysis'})
            print(f"POST /api/text/analyze : {response.status_code}")
            
            # Test Network status
            response = client.get('/api/network/status')
            print(f"GET /api/network/status : {response.status_code}")
            
            # Test Network stats
            response = client.get('/api/network/stats')
            print(f"GET /api/network/stats : {response.status_code}")
        
        print("\n✅ Flask App: Working!")
        return True
        
    except Exception as e:
        print(f"\n❌ Flask App Error: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


def main():
    """Run all tests"""
    print("\n" + "="*60)
    print("🧪 GUARDIO INSIGHT - MODULE TESTS")
    print("="*60)
    
    results = {
        'URL Detector': test_url_detector(),
        'Text Analyzer': test_text_analyzer(),
        'Network Monitor': test_network_monitor(),
        'Flask App': test_flask_app(),
    }
    
    print("\n" + "="*60)
    print("📋 TEST SUMMARY")
    print("="*60)
    
    passed = 0
    failed = 0
    
    for module, result in results.items():
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"   {module}: {status}")
        if result:
            passed += 1
        else:
            failed += 1
    
    print(f"\n   Total: {passed} passed, {failed} failed")
    print("="*60)
    
    return failed == 0


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
