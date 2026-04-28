import os
import sys
import json
from datetime import datetime
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

# Add parent directory to path to import backend modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml_models.url_detector import URLDetectorV2
from security_validation import ReportSecurityValidator

class MockReport:
    def __init__(self, user_id, content, reported_label, created_at=None):
        self.user_id = user_id
        self.content = content
        self.reported_label = reported_label
        self.created_at = created_at or datetime.now()

def test_url_model():
    print("--------------------------------------------------")
    print("1. EVALUATING URL XGBOOST MODEL")
    print("--------------------------------------------------")
    try:
        detector = URLDetectorV2()
        
        # Test dataset (small curated set for rapid evaluation)
        test_data = [
            ("https://www.google.com", 0),  # Safe
            ("https://github.com/torvalds/linux", 0),  # Safe
            ("https://stackoverflow.com/questions/123", 0),  # Safe
            ("https://mail.google.com/mail/u/0/", 0),  # Safe
            ("https://amazon.com", 0),  # Safe
            ("http://paypal-secure-login.tk/verify", 1),  # Phishing
            ("http://192.168.1.100/login.php", 1),  # Phishing
            ("https://secure-update-apple.cf/signin", 1),  # Phishing
            ("http://wellsfargo-alert-update.gq/", 1),  # Phishing
            ("https://netflix-billing.tk/update", 1)   # Phishing
        ]
        
        y_true = [item[1] for item in test_data]
        y_pred = []
        
        print(f"Running predictions on {len(test_data)} sample URLs...")
        for url, true_label in test_data:
            prediction, conf, _ = detector.predict(url)
            # Map prediction to binary (Safe/Suspicious=0, Phishing=1)
            pred_binary = 1 if prediction in ["Phishing", "Suspicious"] else 0
            y_pred.append(pred_binary)
        
        # Calculate Metrics
        acc = accuracy_score(y_true, y_pred)
        prec = precision_score(y_true, y_pred)
        rec = recall_score(y_true, y_pred)
        f1 = f1_score(y_true, y_pred)
        
        print(f"Accuracy:  {acc * 100:.2f}%")
        print(f"Precision: {prec * 100:.2f}%")
        print(f"Recall:    {rec * 100:.2f}%")
        print(f"F1-Score:  {f1 * 100:.2f}%")
        
        cm = confusion_matrix(y_true, y_pred)
        print("\nConfusion Matrix:")
        print(f"True Negatives (Safe correctly identified): {cm[0][0]}")
        print(f"False Positives (Safe flagged as phishing): {cm[0][1]}")
        print(f"False Negatives (Phishing flagged safe):    {cm[1][0]}")
        print(f"True Positives (Phishing correctly ident):  {cm[1][1]}")
        
    except Exception as e:
        print(f"Error evaluating URL model: {e}")

def test_security_validator():
    print("\n--------------------------------------------------")
    print("2. EVALUATING SECURITY VALIDATOR (ANTI-POISONING)")
    print("--------------------------------------------------")
    
    validator = ReportSecurityValidator()
    total_attacks = 3
    attacks_blocked = 0
    
    # 1. Single User Attack (Spamming)
    reports = []
    for i in range(20):
        reports.append(MockReport(1, f"https://legit-{i}.com", "phishing"))
    is_valid, _, _ = validator.validate_reports(reports)
    if not is_valid: 
        attacks_blocked += 1
        print("Blocked: Bot Flooding / Single User Spam Attack")
        
    # 2. Skewed Labels Attack (Trying to force model bias)
    reports = []
    for i in range(19):
        reports.append(MockReport(i, f"https://site.com", "phishing"))
    reports.append(MockReport(20, f"https://site.com", "safe"))
    is_valid, _, _ = validator.validate_reports(reports)
    if not is_valid:
        attacks_blocked += 1
        print("Blocked: High Statistical Divergence / Label Skewing Attack")
        
    # 3. Synchronized Time Attack (DDoS style reporting)
    reports = []
    now = datetime.now()
    for i in range(15):
        reports.append(MockReport(i, f"https://target-{i}.com", "phishing", created_at=now))
    is_valid, _, _ = validator.validate_reports(reports)
    if not is_valid:
        attacks_blocked += 1
        print("Blocked: Synchronous Timestamp Attack")
        
    print(f"\nDefense Success Rate: {(attacks_blocked / total_attacks) * 100:.2f}% ({attacks_blocked}/{total_attacks} attacks blocked)")

if __name__ == "__main__":
    test_url_model()
    test_security_validator()
