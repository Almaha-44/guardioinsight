"""
Test Security Validation Module
Tests protection against data poisoning attacks
"""
from datetime import datetime, timedelta, timezone
from security_validation import ReportSecurityValidator


class MockReport:
    """Mock UserReport for testing"""
    def __init__(self, user_id, content, reported_label, created_at=None):
        self.user_id = user_id
        self.content = content
        self.reported_label = reported_label
        self.created_at = created_at or datetime.now(timezone.utc)


def test_normal_reports():
    """Test with normal, legitimate reports - ENOUGH data"""
    print("\n" + "="*60)
    print("TEST 1: Normal Reports (Should PASS)")
    print("="*60)
    
    validator = ReportSecurityValidator(min_consensus=3)
    
    reports = []
    base_time = datetime.now(timezone.utc) - timedelta(days=7)
    
    # نحتاج 10+ URLs مع إجماع، كل URL يحتاج 3+ تقارير
    phishing_urls = [
        "https://fake-paypal.tk/login",
        "https://secure-bank.xyz/verify",
        "https://phishing-site.ml/account",
        "https://apple-verify.ga/signin",
        "https://amazon-update.cf/payment",
        "https://microsoft-security.gq/alert",
        "https://netflix-billing.tk/update"
    ]
    
    safe_urls = [
        "https://google.com",
        "https://facebook.com",
        "https://twitter.com",
        "https://github.com",
        "https://stackoverflow.com"
    ]
    
    user_id = 1
    hour_offset = 0
    
    # Add phishing reports (7 URLs × 3-4 users)
    for url in phishing_urls:
        num_reports = 3 if len(reports) % 2 == 0 else 4
        for i in range(num_reports):
            reports.append(MockReport(
                user_id=user_id,
                content=url,
                reported_label="phishing",
                created_at=base_time + timedelta(hours=hour_offset)
            ))
            user_id += 1
            hour_offset += 1
    
    # Add safe reports (5 URLs × 3-4 users)
    for url in safe_urls:
        num_reports = 3 if len(reports) % 2 == 0 else 4
        for i in range(num_reports):
            reports.append(MockReport(
                user_id=user_id,
                content=url,
                reported_label="safe",
                created_at=base_time + timedelta(hours=hour_offset)
            ))
            user_id += 1
            hour_offset += 1
    
    print(f"Created {len(reports)} reports from {user_id-1} users")
    
    is_valid, clean_reports, message = validator.validate_reports(reports)
    
    print(f"Result: {'✅ PASS' if is_valid else '❌ FAIL'}")
    print(f"Message: {message}")
    print(f"Clean reports: {len(clean_reports)}")
    
    return is_valid


def test_single_user_attack():
    """Test attack from single user"""
    print("\n" + "="*60)
    print("TEST 2: Single User Attack (Should FAIL)")
    print("="*60)
    
    validator = ReportSecurityValidator()
    
    # All reports from same user
    reports = []
    base_time = datetime.now(timezone.utc) - timedelta(days=7)
    
    for i in range(20):
        url = f"https://legitimate-site-{i}.com"
        label = "phishing"  # Falsely reporting safe sites
        created_at = base_time + timedelta(hours=i)
        
        reports.append(MockReport(1, url, label, created_at))
    
    is_valid, clean_reports, message = validator.validate_reports(reports)
    
    print(f"Result: {'❌ FAIL (Expected)' if not is_valid else '⚠️ UNEXPECTED PASS'}")
    print(f"Message: {message}")
    
    return not is_valid


def test_bot_attack():
    """Test bot attack (all reports at once)"""
    print("\n" + "="*60)
    print("TEST 3: Bot Attack (Should FAIL)")
    print("="*60)
    
    validator = ReportSecurityValidator()
    
    # All reports in same minute
    reports = []
    same_time = datetime.now(timezone.utc)
    
    for i in range(20):
        user_id = (i % 3) + 1
        url = f"https://site-{i}.com"
        label = "phishing"
        
        reports.append(MockReport(user_id, url, label, same_time))
    
    is_valid, clean_reports, message = validator.validate_reports(reports)
    
    print(f"Result: {'❌ FAIL (Expected)' if not is_valid else '⚠️ UNEXPECTED PASS'}")
    print(f"Message: {message}")
    
    return not is_valid


def test_skewed_labels():
    """Test with extremely skewed labels"""
    print("\n" + "="*60)
    print("TEST 4: Skewed Labels Attack (Should FAIL)")
    print("="*60)
    
    validator = ReportSecurityValidator()
    
    # 95% phishing, 5% safe (suspicious)
    reports = []
    base_time = datetime.now(timezone.utc) - timedelta(days=7)
    
    for i in range(20):
        user_id = (i % 4) + 1
        url = f"https://site-{i}.com"
        label = "phishing" if i < 19 else "safe"
        created_at = base_time + timedelta(hours=i*2)
        
        reports.append(MockReport(user_id, url, label, created_at))
    
    is_valid, clean_reports, message = validator.validate_reports(reports)
    
    print(f"Result: {'❌ FAIL (Expected)' if not is_valid else '⚠️ UNEXPECTED PASS'}")
    print(f"Message: {message}")
    
    return not is_valid


def test_consensus_mechanism():
    """Test consensus mechanism - with ENOUGH data"""
    print("\n" + "="*60)
    print("TEST 5: Consensus Mechanism")
    print("="*60)
    
    validator = ReportSecurityValidator(min_consensus=3)
    
    # نحتاج 10+ URLs مع إجماع
    reports = []
    base_time = datetime.now(timezone.utc) - timedelta(days=7)
    
    # Create 12 URLs with consensus
    urls_with_consensus = [
        ("https://fake-paypal.tk", "phishing", 4),
        ("https://google.com", "safe", 3),
        ("https://secure-bank.xyz", "phishing", 3),
        ("https://facebook.com", "safe", 4),
        ("https://phishing-site.ml", "phishing", 3),
        ("https://twitter.com", "safe", 3),
        ("https://apple-verify.ga", "phishing", 4),
        ("https://github.com", "safe", 3),
        ("https://amazon-update.cf", "phishing", 3),
        ("https://stackoverflow.com", "safe", 4),
        ("https://microsoft-security.gq", "phishing", 3),
        ("https://reddit.com", "safe", 3)
    ]
    
    user_id = 1
    hour_offset = 0
    
    for url, label, num_votes in urls_with_consensus:
        for i in range(num_votes):
            reports.append(MockReport(
                user_id=user_id,
                content=url,
                reported_label=label,
                created_at=base_time + timedelta(hours=hour_offset)
            ))
            user_id += 1
            hour_offset += 1
    
    # Add some conflicting reports (should be ignored)
    reports.append(MockReport(user_id, "https://amazon.com", "phishing", base_time + timedelta(hours=hour_offset)))
    reports.append(MockReport(user_id+1, "https://amazon.com", "safe", base_time + timedelta(hours=hour_offset+1)))
    
    print(f"Created {len(reports)} reports")
    
    is_valid, clean_reports, message = validator.validate_reports(reports)
    
    print(f"Result: {'✅ PASS' if is_valid else '❌ FAIL'}")
    print(f"Message: {message}")
    print(f"Clean reports: {len(clean_reports)}")
    print("\nConsensus reports:")
    for report in clean_reports[:5]:
        print(f"  - {report['url']}: {report['label']} ({report['votes']} votes)")
    
    # Should have 12 consensus reports
    return is_valid and len(clean_reports) >= 10


def test_suspicious_users():
    """Test suspicious user detection"""
    print("\n" + "="*60)
    print("TEST 6: Suspicious User Detection")
    print("="*60)
    
    validator = ReportSecurityValidator()
    
    # Create reports with suspicious patterns - RECENT (within 7 days)
    reports = []
    base_time = datetime.now(timezone.utc) - timedelta(days=3)  # 3 days ago (within 7 days window)
    
    # User 1: Normal (10 reports over 3 days)
    for i in range(10):
        reports.append(MockReport(
            user_id=1,
            content=f"https://site-{i}.com",
            reported_label="phishing" if i % 2 == 0 else "safe",
            created_at=base_time + timedelta(hours=i*7)
        ))
    
    # User 2: Suspicious (50 reports in SHORT TIME - HIGH VOLUME + RAPID + LOW DIVERSITY)
    for i in range(50):
        # نفس الـ URL 5 مرات لتقليل diversity
        url_num = i // 5  # 0-9 (10 URLs مختلفة فقط)
        reports.append(MockReport(
            user_id=2,
            content=f"https://spam-{url_num}.com",
            reported_label="phishing",
            created_at=base_time + timedelta(minutes=i*2)  # 2 minutes apart = 30 reports/hour!
        ))
    
    # User 3: Suspicious (60 reports, all same label - SKEWED + HIGH VOLUME)
    for i in range(60):
        reports.append(MockReport(
            user_id=3,
            content=f"https://test-{i}.com",
            reported_label="phishing",
            created_at=base_time + timedelta(hours=i*1.5)
        ))
    
    print(f"Created {len(reports)} reports from 3 users")
    
    suspicious_users = validator.get_suspicious_users(reports, days=7)
    
    print(f"Found {len(suspicious_users)} suspicious users:")
    for user in suspicious_users:
        print(f"\n  User {user['user_id']}:")
        print(f"    Suspicion Score: {user['suspicion_score']}")
        print(f"    Total Reports: {user['total_reports']}")
        print(f"    Reasons:")
        for reason in user['reasons']:
            print(f"      - {reason}")
    
    # Should detect users 2 and 3 as suspicious
    return len(suspicious_users) >= 2


def run_all_tests():
    """Run all security tests"""
    print("\n" + "="*70)
    print("🛡️  SECURITY VALIDATION TEST SUITE")
    print("="*70)
    
    tests = [
        ("Normal Reports", test_normal_reports),
        ("Single User Attack", test_single_user_attack),
        ("Bot Attack", test_bot_attack),
        ("Skewed Labels Attack", test_skewed_labels),
        ("Consensus Mechanism", test_consensus_mechanism),
        ("Suspicious User Detection", test_suspicious_users)
    ]
    
    results = []
    for test_name, test_func in tests:
        try:
            passed = test_func()
            results.append((test_name, passed))
        except Exception as e:
            print(f"\n❌ ERROR in {test_name}: {e}")
            import traceback
            traceback.print_exc()
            results.append((test_name, False))
    
    # Summary
    print("\n" + "="*70)
    print("📊 TEST SUMMARY")
    print("="*70)
    
    passed_count = sum(1 for _, passed in results if passed)
    total_count = len(results)
    
    for test_name, passed in results:
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {status}: {test_name}")
    
    print(f"\n  Total: {passed_count}/{total_count} tests passed")
    
    if passed_count == total_count:
        print("\n  🎉 All security tests passed!")
    else:
        print(f"\n  ⚠️  {total_count - passed_count} test(s) failed")
    
    print("="*70)


if __name__ == "__main__":
    run_all_tests()
