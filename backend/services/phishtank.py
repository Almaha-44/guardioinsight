"""
PhishTank API Service
Real-time phishing URL verification using PhishTank database
"""

import requests
import hashlib
import base64
import logging
import time
from typing import Dict, Optional, Tuple
from functools import lru_cache

logger = logging.getLogger(__name__)


class PhishTankService:
    """
    PhishTank API integration for real-time phishing URL verification.
    Free API - no key required (but rate limited without key)
    """
    
    API_URL = "https://checkurl.phishtank.com/checkurl/"
    
    # Cache for results (in-memory)
    _cache: Dict[str, Tuple[bool, float, float]] = {}  # url_hash -> (is_phishing, confidence, timestamp)
    CACHE_DURATION = 3600  # 1 hour
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize PhishTank service.
        
        Args:
            api_key: Optional PhishTank API key for higher rate limits
        """
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Guardio-Insight/1.0 (Phishing Detection System)'
        })
    
    def _get_url_hash(self, url: str) -> str:
        """Generate hash for URL caching."""
        return hashlib.sha256(url.lower().encode()).hexdigest()
    
    def _is_cache_valid(self, url_hash: str) -> bool:
        """Check if cached result is still valid."""
        if url_hash not in self._cache:
            return False
        _, _, timestamp = self._cache[url_hash]
        return (time.time() - timestamp) < self.CACHE_DURATION
    
    def check_url(self, url: str) -> Dict:
        """
        Check if a URL is in PhishTank's phishing database.
        
        Args:
            url: The URL to check
            
        Returns:
            Dict with:
                - source: "phishtank"
                - is_phishing: bool or None if check failed
                - confidence: 0-100
                - in_database: bool
                - verified: bool (if verified by community)
                - message: str
        """
        url_hash = self._get_url_hash(url)
        
        # Check cache first
        if self._is_cache_valid(url_hash):
            is_phishing, confidence, _ = self._cache[url_hash]
            logger.info(f"PhishTank cache hit for {url[:50]}...")
            return {
                "source": "phishtank",
                "is_phishing": is_phishing,
                "confidence": confidence,
                "in_database": is_phishing is not None,
                "verified": True,
                "message": "Cached result",
                "cached": True
            }
        
        try:
            # Prepare request
            data = {
                "url": base64.b64encode(url.encode()).decode(),
                "format": "json"
            }
            
            if self.api_key:
                data["app_key"] = self.api_key
            
            # Make request
            response = self.session.post(
                self.API_URL,
                data=data,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                
                # Parse response
                in_database = result.get("results", {}).get("in_database", False)
                is_phishing = None
                confidence = 0.0
                verified = False
                
                if in_database:
                    is_phishing = result.get("results", {}).get("valid", False)
                    verified = result.get("results", {}).get("verified", False)
                    
                    if is_phishing and verified:
                        confidence = 99.0  # Verified phishing
                    elif is_phishing:
                        confidence = 85.0  # Unverified but in database
                    else:
                        confidence = 50.0  # In database but not valid
                
                # Cache result
                self._cache[url_hash] = (is_phishing, confidence, time.time())
                
                logger.info(f"PhishTank check: {url[:50]}... -> in_db={in_database}, phishing={is_phishing}")
                
                return {
                    "source": "phishtank",
                    "is_phishing": is_phishing,
                    "confidence": confidence,
                    "in_database": in_database,
                    "verified": verified,
                    "message": "URL checked successfully",
                    "cached": False
                }
            else:
                logger.warning(f"PhishTank API returned status {response.status_code}")
                return {
                    "source": "phishtank",
                    "is_phishing": None,
                    "confidence": 0,
                    "in_database": False,
                    "verified": False,
                    "message": f"API error: {response.status_code}",
                    "cached": False
                }
                
        except requests.exceptions.Timeout:
            logger.warning("PhishTank API timeout")
            return {
                "source": "phishtank",
                "is_phishing": None,
                "confidence": 0,
                "in_database": False,
                "verified": False,
                "message": "Request timeout",
                "cached": False
            }
        except Exception as e:
            logger.error(f"PhishTank API error: {e}")
            return {
                "source": "phishtank",
                "is_phishing": None,
                "confidence": 0,
                "in_database": False,
                "verified": False,
                "message": f"Error: {str(e)}",
                "cached": False
            }
    
    def clear_cache(self):
        """Clear the URL cache."""
        self._cache.clear()
        logger.info("PhishTank cache cleared")


# Singleton instance
_phishtank_service: Optional[PhishTankService] = None


def get_phishtank_service(api_key: Optional[str] = None) -> PhishTankService:
    """Get or create PhishTank service singleton."""
    global _phishtank_service
    if _phishtank_service is None:
        _phishtank_service = PhishTankService(api_key)
    return _phishtank_service
