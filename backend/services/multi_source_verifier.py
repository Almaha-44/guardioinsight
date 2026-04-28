"""
Multi-Source URL Verifier
Combines results from multiple sources for accurate phishing detection:
- Local ML Model (XGBoost)
- PhishTank API
- Google Safe Browsing API

This is the REAL way security systems work - not relying on a single source!
"""

import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class ThreatLevel(Enum):
    """Threat level classification."""
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    DANGEROUS = "dangerous"
    UNKNOWN = "unknown"


@dataclass
class VerificationResult:
    """Result from URL verification."""
    url: str
    threat_level: ThreatLevel
    confidence: float  # 0-100
    is_phishing: bool
    sources_checked: int
    sources_flagged: int
    details: Dict
    recommendations: List[str]
    
    def to_dict(self) -> Dict:
        return {
            "url": self.url,
            "threat_level": self.threat_level.value,
            "confidence": self.confidence,
            "is_phishing": self.is_phishing,
            "sources_checked": self.sources_checked,
            "sources_flagged": self.sources_flagged,
            "details": self.details,
            "recommendations": self.recommendations
        }


class MultiSourceVerifier:
    """
    Multi-source URL verification system.
    
    Voting System:
    - If ANY trusted source flags URL as phishing -> DANGEROUS
    - If ML only flags with high confidence -> SUSPICIOUS
    - If all sources agree it's safe -> SAFE
    """
    
    def __init__(self):
        """Initialize verifier with all available sources."""
        self.ml_detector = None
        self.phishtank_service = None
        self.safe_browsing_service = None
        
        self._initialize_services()
    
    def _initialize_services(self):
        """Initialize all verification services."""
        # 1. ML Detector
        try:
            from ml_models.url_detector import URLDetectorV2
            self.ml_detector = URLDetectorV2()
            logger.info("ML Detector initialized")
        except Exception as e:
            logger.error(f"Failed to initialize ML Detector: {e}")
        
        # 2. PhishTank
        try:
            from services.phishtank import get_phishtank_service
            self.phishtank_service = get_phishtank_service()
            logger.info("PhishTank service initialized")
        except Exception as e:
            logger.error(f"Failed to initialize PhishTank: {e}")
        
        # 3. Google Safe Browsing
        try:
            from services.safe_browsing import get_safe_browsing_service
            self.safe_browsing_service = get_safe_browsing_service()
            logger.info("Safe Browsing service initialized")
        except Exception as e:
            logger.error(f"Failed to initialize Safe Browsing: {e}")
    
    def verify_url(self, url: str, language: str = 'en') -> VerificationResult:
        """
        Verify URL using all available sources.
        
        Args:
            url: URL to verify
            language: Output language ('en' or 'ar')
            
        Returns:
            VerificationResult with combined analysis
        """
        sources_checked = 0
        sources_flagged = 0
        details = {
            "ml_model": None,
            "phishtank": None,
            "google_safe_browsing": None
        }
        
        # 1. Check with ML Model
        ml_result = self._check_ml(url)
        if ml_result:
            details["ml_model"] = ml_result
            sources_checked += 1
            if ml_result.get("is_phishing"):
                sources_flagged += 1
        
        # 2. Check with PhishTank
        phishtank_result = self._check_phishtank(url)
        if phishtank_result:
            details["phishtank"] = phishtank_result
            if phishtank_result.get("in_database"):
                sources_checked += 1
                if phishtank_result.get("is_phishing"):
                    sources_flagged += 1
        
        # 3. Check with Google Safe Browsing
        gsb_result = self._check_safe_browsing(url)
        if gsb_result:
            details["google_safe_browsing"] = gsb_result
            if gsb_result.get("is_threat") is not None:
                sources_checked += 1
                if gsb_result.get("is_threat"):
                    sources_flagged += 1
        
        # Calculate final verdict
        threat_level, confidence, is_phishing = self._calculate_verdict(
            ml_result, phishtank_result, gsb_result,
            sources_checked, sources_flagged
        )
        
        # Generate recommendations
        recommendations = self._generate_recommendations(
            threat_level, details, language
        )
        
        return VerificationResult(
            url=url,
            threat_level=threat_level,
            confidence=confidence,
            is_phishing=is_phishing,
            sources_checked=sources_checked,
            sources_flagged=sources_flagged,
            details=details,
            recommendations=recommendations
        )
    
    def _check_ml(self, url: str) -> Optional[Dict]:
        """Check URL with ML model."""
        if not self.ml_detector:
            return None
        
        try:
            # predict() returns (prediction, confidence, features_dict)
            prediction, confidence, features = self.ml_detector.predict(url)
            is_phishing = prediction.lower() == "phishing"
            
            return {
                "source": "ml_model",
                "is_phishing": is_phishing,
                "confidence": confidence,
                "prediction": prediction,
                "risk_level": self.ml_detector.get_severity(confidence, prediction),
                "features_analyzed": len(features) if features else 0,
                "extracted_features": features or {}
            }
        except Exception as e:
            logger.error(f"ML check failed: {e}")
            return None
    
    def _check_phishtank(self, url: str) -> Optional[Dict]:
        """Check URL with PhishTank."""
        if not self.phishtank_service:
            return None
        
        try:
            return self.phishtank_service.check_url(url)
        except Exception as e:
            logger.error(f"PhishTank check failed: {e}")
            return None
    
    def _check_safe_browsing(self, url: str) -> Optional[Dict]:
        """Check URL with Google Safe Browsing."""
        if not self.safe_browsing_service:
            return None
        
        try:
            return self.safe_browsing_service.check_url(url)
        except Exception as e:
            logger.error(f"Safe Browsing check failed: {e}")
            return None
    
    def _calculate_verdict(
        self,
        ml_result: Optional[Dict],
        phishtank_result: Optional[Dict],
        gsb_result: Optional[Dict],
        sources_checked: int,
        sources_flagged: int
    ) -> Tuple[ThreatLevel, float, bool]:
        """
        Calculate final verdict based on all sources.
        
        Voting logic:
        - PhishTank or Google flags it -> DANGEROUS (trusted blacklists)
        - Only ML flags with >80% confidence -> SUSPICIOUS
        - Only ML flags with <80% confidence -> SUSPICIOUS (lower)
        - No flags -> SAFE
        """
        
        # Check trusted sources first (they have verified databases)
        phishtank_flagged = phishtank_result and phishtank_result.get("is_phishing")
        gsb_flagged = gsb_result and gsb_result.get("is_threat")
        ml_flagged = ml_result and ml_result.get("is_phishing")
        ml_confidence = ml_result.get("confidence", 0) if ml_result else 0
        
        # Scenario 1: Trusted source flags it -> DANGEROUS
        if phishtank_flagged or gsb_flagged:
            # High confidence - verified by trusted database
            confidence = 95.0
            if phishtank_flagged and gsb_flagged:
                confidence = 99.0  # Both agree
            if ml_flagged:
                confidence = min(99.5, confidence + 3)  # ML also agrees
            
            return ThreatLevel.DANGEROUS, confidence, True
        
        # Scenario 2: Only ML flags it
        if ml_flagged:
            if ml_confidence >= 80:
                return ThreatLevel.SUSPICIOUS, ml_confidence * 0.85, True
            else:
                return ThreatLevel.SUSPICIOUS, ml_confidence * 0.7, True
        
        # Scenario 3: Not flagged by anyone
        if sources_checked == 0:
            return ThreatLevel.UNKNOWN, 0, False
        
        # Calculate safe confidence
        safe_confidence = min(95, 70 + (sources_checked * 8))
        return ThreatLevel.SAFE, safe_confidence, False
    
    def _generate_recommendations(
        self,
        threat_level: ThreatLevel,
        details: Dict,
        language: str = 'en'
    ) -> List[str]:
        """Generate actionable recommendations based on threat level and language."""
        
        recommendations = []
        
        if threat_level == ThreatLevel.DANGEROUS:
            if language == 'ar':
                recommendations = [
                    "لا تزور هذا الموقع - تم تأكيده كموقع تصيد احتيالي",
                    "إذا أدخلت بياناتك، قم بتغيير كلمات المرور فوراً",
                    "أبلغ عن هذا الرابط للسلطات المختصة"
                ]
            else:
                recommendations = [
                    "Do NOT visit this website - confirmed phishing",
                    "If you entered data, change your passwords immediately",
                    "Report this link to relevant authorities"
                ]
        
        elif threat_level == ThreatLevel.SUSPICIOUS:
            if language == 'ar':
                recommendations = [
                    "توخَّ الحذر - هذا الموقع مشبوه",
                    "لا تدخل بيانات حساسة (كلمات مرور، بطاقات)",
                    "تحقق من عنوان URL بعناية"
                ]
            else:
                recommendations = [
                    "Be cautious - this website is suspicious",
                    "Don't enter sensitive data (passwords, cards)",
                    "Verify the URL carefully"
                ]
        
        elif threat_level == ThreatLevel.SAFE:
            if language == 'ar':
                recommendations = [
                    "يبدو هذا الموقع آمناً",
                    "مع ذلك، كن حذراً دائماً عند إدخال بياناتك"
                ]
            else:
                recommendations = [
                    "This website appears to be safe",
                    "However, always be careful when entering your data"
                ]
        
        else:
            if language == 'ar':
                recommendations = [
                    "لم نتمكن من التحقق من هذا الموقع",
                    "توخَّ الحذر الشديد"
                ]
            else:
                recommendations = [
                    "We couldn't verify this website",
                    "Exercise extreme caution"
                ]
        
        return recommendations


# Singleton instance
_verifier: Optional[MultiSourceVerifier] = None


def get_verifier() -> MultiSourceVerifier:
    """Get or create verifier singleton."""
    global _verifier
    if _verifier is None:
        _verifier = MultiSourceVerifier()
    return _verifier
