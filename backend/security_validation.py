"""
Security Validation Module - Guardio Insight
Protects against Data Poisoning Attacks
Based on OWASP ML Security Top 10 (2023)
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Tuple
from collections import defaultdict
import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger(__name__)


class ReportSecurityValidator:
    """
    Validates user reports to prevent data poisoning attacks
    
    Implements multi-layer defense:
    1. Statistical validation
    2. Consensus mechanism
    3. Anomaly detection
    4. User behavior analysis
    """
    
    def __init__(self, min_consensus=3, max_user_ratio=0.5, contamination=0.1):
        """
        Initialize validator
        
        Args:
            min_consensus: Minimum reports needed for same URL
            max_user_ratio: Maximum ratio of reports from single user
            contamination: Expected ratio of anomalous reports
        """
        self.min_consensus = min_consensus
        self.max_user_ratio = max_user_ratio
        self.contamination = contamination
    
    def validate_reports(self, reports: List) -> Tuple[bool, List, str]:
        """
        Main validation pipeline
        
        Args:
            reports: List of UserReport objects
            
        Returns:
            (is_valid, clean_reports, message)
        """
        logger.info(f"Validating {len(reports)} reports...")
        
        # Step 1: Statistical validation
        is_valid, message = self.validate_statistics(reports)
        if not is_valid:
            logger.warning(f"Statistical validation failed: {message}")
            return False, [], message
        
        # Step 2: User behavior analysis
        is_valid, message = self.analyze_user_behavior(reports)
        if not is_valid:
            logger.warning(f"User behavior check failed: {message}")
            return False, [], message
        
        # Step 3: Consensus mechanism
        consensus_reports = self.get_consensus_reports(reports)
        if len(consensus_reports) < 10:
            message = f"Not enough consensus reports: {len(consensus_reports)}"
            logger.warning(message)
            return False, [], message
        
        # Step 4: Anomaly detection
        clean_reports = self.detect_anomalies(consensus_reports)
        
        logger.info(f"Validation passed: {len(clean_reports)} clean reports")
        return True, clean_reports, "Validation successful"
    
    def validate_statistics(self, reports: List) -> Tuple[bool, str]:
        """
        Validate statistical distribution of reports
        
        Checks:
        - Label distribution (not too skewed)
        - Time distribution (not all at once)
        - Content diversity
        """
        if len(reports) == 0:
            return False, "No reports to validate"
        
        # Extract data (handle both objects and dicts)
        labels = []
        timestamps = []
        contents = []
        
        for r in reports:
            if isinstance(r, dict):
                labels.append(r.get('reported_label', r.get('label', '')).lower())
                timestamps.append(r.get('created_at', datetime.now(timezone.utc)))
                contents.append(r.get('content', r.get('url', '')))
            else:
                labels.append(r.reported_label.lower())
                timestamps.append(r.created_at)
                contents.append(r.content)
        
        # Check label distribution
        phishing_count = sum(1 for label in labels if label == 'phishing')
        safe_count = len(labels) - phishing_count
        
        if safe_count == 0:
            return False, "All reports are phishing - suspicious pattern"
        
        ratio = phishing_count / safe_count
        
        # Ratio should be between 0.1 and 10 (reasonable range)
        if ratio > 10:
            return False, f"Too many phishing reports (ratio: {ratio:.2f})"
        if ratio < 0.1:
            return False, f"Too few phishing reports (ratio: {ratio:.2f})"
        
        # Check time distribution
        time_range = max(timestamps) - min(timestamps)
        
        # All reports in less than 1 minute = suspicious (likely bot)
        if time_range.total_seconds() < 60:
            return False, "All reports created within 1 minute - possible bot attack"
        
        # Check content diversity (relaxed for consensus-based reporting)
        unique_urls = len(set(contents))
        diversity_ratio = unique_urls / len(reports)
        if diversity_ratio < 0.2:  # Less than 20% unique (was 30%)
            return False, f"Low content diversity: {unique_urls}/{len(reports)} unique URLs ({diversity_ratio:.1%})"
        
        return True, "Statistical validation passed"
    
    def analyze_user_behavior(self, reports: List) -> Tuple[bool, str]:
        """
        Analyze user behavior patterns
        
        Checks:
        - Single user dominance
        - Suspicious user patterns
        - Report frequency
        """
        user_counts = defaultdict(int)
        user_timestamps = defaultdict(list)
        
        for report in reports:
            if isinstance(report, dict):
                user_id = report.get('user_id', 0)
                created_at = report.get('created_at', datetime.now(timezone.utc))
            else:
                user_id = report.user_id
                created_at = report.created_at
            
            user_counts[user_id] += 1
            user_timestamps[user_id].append(created_at)
        
        total_reports = len(reports)
        
        # Check if single user dominates
        max_user_reports = max(user_counts.values())
        max_user_ratio = max_user_reports / total_reports
        
        if max_user_ratio > self.max_user_ratio:
            return False, f"Single user dominates: {max_user_reports}/{total_reports} ({max_user_ratio:.1%})"
        
        # Check for suspicious rapid reporting
        for user_id, timestamps in user_timestamps.items():
            if len(timestamps) >= 5:
                # Sort timestamps
                sorted_times = sorted(timestamps)
                # Check if 5+ reports in 5 minutes
                for i in range(len(sorted_times) - 4):
                    time_window = sorted_times[i+4] - sorted_times[i]
                    if time_window.total_seconds() < 300:  # 5 minutes
                        return False, f"User {user_id} submitted 5+ reports in 5 minutes - suspicious"
        
        return True, "User behavior analysis passed"
    
    def get_consensus_reports(self, reports: List) -> List[Dict]:
        """
        Get reports with consensus (multiple users agree)
        
        Args:
            reports: List of UserReport objects or dicts
            
        Returns:
            List of consensus reports with agreed labels
        """
        # Group reports by URL
        url_reports = defaultdict(lambda: {'phishing': 0, 'safe': 0, 'users': set()})
        
        for report in reports:
            # Handle both UserReport objects and dicts
            if isinstance(report, dict):
                url = report.get('content', report.get('url', '')).lower().strip()
                label = report.get('reported_label', report.get('label', '')).lower()
                user_id = report.get('user_id', 0)
            else:
                url = report.content.lower().strip()
                label = report.reported_label.lower()
                user_id = report.user_id
            
            if label in ['phishing', 'safe']:
                url_reports[url][label] += 1
                url_reports[url]['users'].add(user_id)
        
        # Extract consensus reports
        consensus_reports = []
        
        for url, counts in url_reports.items():
            phishing_votes = counts['phishing']
            safe_votes = counts['safe']
            total_votes = phishing_votes + safe_votes
            
            # Need minimum consensus votes
            if total_votes < self.min_consensus:
                continue
            
            # Determine consensus label
            if phishing_votes >= self.min_consensus and phishing_votes > safe_votes:
                consensus_reports.append({
                    'url': url,
                    'label': 'phishing',
                    'votes': phishing_votes,
                    'confidence': phishing_votes / total_votes,
                    'users': len(counts['users'])
                })
            elif safe_votes >= self.min_consensus and safe_votes > phishing_votes:
                consensus_reports.append({
                    'url': url,
                    'label': 'safe',
                    'votes': safe_votes,
                    'confidence': safe_votes / total_votes,
                    'users': len(counts['users'])
                })
            # If votes are tied or conflicting, skip this URL
        
        logger.info(f"Consensus: {len(consensus_reports)} URLs with agreement")
        return consensus_reports
    
    def detect_anomalies(self, reports: List[Dict]) -> List[Dict]:
        """
        Detect anomalous reports using Isolation Forest
        
        Args:
            reports: List of consensus report dictionaries
            
        Returns:
            List of clean (non-anomalous) reports
        """
        if len(reports) < 10:
            logger.warning("Not enough reports for anomaly detection")
            return reports
        
        try:
            # Extract features
            features = []
            for report in reports:
                url = report['url']
                features.append([
                    len(url),  # URL length
                    url.count('.'),  # Number of dots
                    url.count('-'),  # Number of hyphens
                    url.count('/'),  # Number of slashes
                    url.count('?'),  # Number of query params
                    int('https' in url),  # Has HTTPS
                    report['votes'],  # Number of votes
                    report['confidence'],  # Confidence score
                    report['users']  # Number of unique users
                ])
            
            # Apply Isolation Forest
            clf = IsolationForest(
                contamination=self.contamination,
                random_state=42
            )
            predictions = clf.fit_predict(features)
            
            # Filter out anomalies (-1 = anomaly, 1 = normal)
            clean_reports = [
                report for report, pred in zip(reports, predictions)
                if pred == 1
            ]
            
            anomaly_count = len(reports) - len(clean_reports)
            if anomaly_count > 0:
                logger.warning(f"Detected {anomaly_count} anomalous reports")
            
            return clean_reports
            
        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")
            # If anomaly detection fails, return original reports
            return reports
    
    def validate_model_improvement(self, old_accuracy: float, new_accuracy: float, 
                                   threshold: float = 0.05) -> Tuple[bool, str]:
        """
        Validate that new model is not worse than old model
        
        Args:
            old_accuracy: Accuracy of current model
            new_accuracy: Accuracy of new model
            threshold: Maximum acceptable accuracy drop
            
        Returns:
            (is_valid, message)
        """
        accuracy_drop = old_accuracy - new_accuracy
        
        if accuracy_drop > threshold:
            message = f"Model accuracy dropped by {accuracy_drop:.2%} - possible data poisoning!"
            logger.error(message)
            return False, message
        
        if new_accuracy > old_accuracy:
            improvement = new_accuracy - old_accuracy
            message = f"Model improved by {improvement:.2%}"
            logger.info(message)
        else:
            message = f"Model accuracy stable (drop: {accuracy_drop:.2%})"
            logger.info(message)
        
        return True, message
    
    def get_suspicious_users(self, reports: List, days: int = 7) -> List[Dict]:
        """
        Identify suspicious users based on reporting patterns
        
        Args:
            reports: List of UserReport objects or dicts
            days: Number of days to analyze
            
        Returns:
            List of suspicious user information
        """
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days)
        
        # Filter recent reports
        recent_reports = []
        for report in reports:
            if isinstance(report, dict):
                created_at = report.get('created_at', datetime.now(timezone.utc))
            else:
                created_at = report.created_at
            
            if created_at >= cutoff_date:
                recent_reports.append(report)
        
        user_stats = defaultdict(lambda: {
            'total_reports': 0,
            'phishing_reports': 0,
            'safe_reports': 0,
            'unique_urls': set(),
            'timestamps': []
        })
        
        for report in recent_reports:
            # Handle both UserReport objects and dicts
            if isinstance(report, dict):
                user_id = report.get('user_id', 0)
                content = report.get('content', report.get('url', ''))
                label = report.get('reported_label', report.get('label', '')).lower()
                created_at = report.get('created_at', datetime.now(timezone.utc))
            else:
                user_id = report.user_id
                content = report.content
                label = report.reported_label.lower()
                created_at = report.created_at
            
            stats = user_stats[user_id]
            stats['total_reports'] += 1
            stats['unique_urls'].add(content)
            stats['timestamps'].append(created_at)
            
            if label == 'phishing':
                stats['phishing_reports'] += 1
            else:
                stats['safe_reports'] += 1
        
        suspicious_users = []
        
        for user_id, stats in user_stats.items():
            suspicion_score = 0
            reasons = []
            
            # Too many reports
            if stats['total_reports'] > 50:
                suspicion_score += 3
                reasons.append(f"High report count: {stats['total_reports']}")
            
            # Extremely skewed labels
            if stats['total_reports'] > 10:
                ratio = stats['phishing_reports'] / stats['total_reports']
                if ratio > 0.95 or ratio < 0.05:
                    suspicion_score += 2
                    reasons.append(f"Skewed labels: {ratio:.1%} phishing")
            
            # Low URL diversity
            diversity = len(stats['unique_urls']) / stats['total_reports']
            if diversity < 0.5:
                suspicion_score += 2
                reasons.append(f"Low diversity: {diversity:.1%}")
            
            # Rapid reporting
            if len(stats['timestamps']) >= 10:
                sorted_times = sorted(stats['timestamps'])
                max_rate = 0
                for i in range(len(sorted_times) - 9):
                    time_window = sorted_times[i+9] - sorted_times[i]
                    rate = 10 / (time_window.total_seconds() / 3600)  # reports per hour
                    max_rate = max(max_rate, rate)
                
                if max_rate > 20:  # More than 20 reports/hour
                    suspicion_score += 3
                    reasons.append(f"Rapid reporting: {max_rate:.1f} reports/hour")
            
            if suspicion_score >= 5:
                suspicious_users.append({
                    'user_id': user_id,
                    'suspicion_score': suspicion_score,
                    'reasons': reasons,
                    'total_reports': stats['total_reports']
                })
        
        return sorted(suspicious_users, key=lambda x: x['suspicion_score'], reverse=True)


# Singleton instance
_validator = None

def get_validator() -> ReportSecurityValidator:
    """Get or create validator singleton"""
    global _validator
    if _validator is None:
        _validator = ReportSecurityValidator()
    return _validator
