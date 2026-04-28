"""
Google Safe Browsing API Service
Real-time URL safety verification using Google's threat database
"""

import requests
import hashlib
import logging
import time
import os
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class SafeBrowsingService:
    """
    Google Safe Browsing API integration for URL safety verification.
    
    Note: For non-commercial use. Commercial apps should use Web Risk API.
    API Key required - get from Google Cloud Console.
    """
    
    # Lookup API endpoint
    API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    
    # Threat types to check
    THREAT_TYPES = [
        "MALWARE",
        "SOCIAL_ENGINEERING",  # Phishing
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION"
    ]
    
    # Platform types
    PLATFORM_TYPES = ["ANY_PLATFORM", "WINDOWS", "LINUX", "OSX"]
    
    # Cache for results
    _cache: Dict[str, Tuple[bool, List[str], float]] = {}  # url_hash -> (is_threat, threat_types, timestamp)
    CACHE_DURATION = 1800  # 30 minutes
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize Safe Browsing service.
        
        Args:
            api_key: Google Safe Browsing API key (required)
        """
        self.api_key = api_key or os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
        self.session = requests.Session()
        
        if not self.api_key:
            logger.warning("Google Safe Browsing API key not configured. Service will be limited.")
    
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
        Check if a URL is flagged in Google Safe Browsing.
        
        Args:
            url: The URL to check
            
        Returns:
            Dict with:
                - source: "google_safe_browsing"
                - is_threat: bool
                - threat_types: list of threat types found
                - confidence: 0-100
                - message: str
        """
        if not self.api_key:
            return {
                "source": "google_safe_browsing",
                "is_threat": None,
                "threat_types": [],
                "confidence": 0,
                "message": "API key not configured",
                "cached": False
            }
        
        url_hash = self._get_url_hash(url)
        
        # Check cache first
        if self._is_cache_valid(url_hash):
            is_threat, threat_types, _ = self._cache[url_hash]
            logger.info(f"Safe Browsing cache hit for {url[:50]}...")
            return {
                "source": "google_safe_browsing",
                "is_threat": is_threat,
                "threat_types": threat_types,
                "confidence": 99.0 if is_threat else 0.0,
                "message": "Cached result",
                "cached": True
            }
        
        try:
            # Prepare request body
            request_body = {
                "client": {
                    "clientId": "guardio-insight",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": self.THREAT_TYPES,
                    "platformTypes": self.PLATFORM_TYPES,
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            # Make request
            response = self.session.post(
                f"{self.API_URL}?key={self.api_key}",
                json=request_body,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                
                # Check for matches
                matches = result.get("matches", [])
                is_threat = len(matches) > 0
                threat_types = []
                
                if is_threat:
                    threat_types = list(set(m.get("threatType", "UNKNOWN") for m in matches))
                    logger.warning(f"Safe Browsing threat found for {url[:50]}...: {threat_types}")
                
                # Cache result
                self._cache[url_hash] = (is_threat, threat_types, time.time())
                
                return {
                    "source": "google_safe_browsing",
                    "is_threat": is_threat,
                    "threat_types": threat_types,
                    "confidence": 99.0 if is_threat else 0.0,
                    "message": f"Found threats: {threat_types}" if is_threat else "No threats found",
                    "cached": False
                }
            
            elif response.status_code == 400:
                logger.error("Safe Browsing API: Invalid request")
                return self._error_response("Invalid request format")
            
            elif response.status_code == 403:
                logger.error("Safe Browsing API: Invalid API key or quota exceeded")
                return self._error_response("API key invalid or quota exceeded")
            
            else:
                logger.warning(f"Safe Browsing API returned status {response.status_code}")
                return self._error_response(f"API error: {response.status_code}")
                
        except requests.exceptions.Timeout:
            logger.warning("Safe Browsing API timeout")
            return self._error_response("Request timeout")
        except Exception as e:
            logger.error(f"Safe Browsing API error: {e}")
            return self._error_response(f"Error: {str(e)}")
    
    def _error_response(self, message: str) -> Dict:
        """Generate error response."""
        return {
            "source": "google_safe_browsing",
            "is_threat": None,
            "threat_types": [],
            "confidence": 0,
            "message": message,
            "cached": False
        }
    
    def check_urls_batch(self, urls: List[str]) -> List[Dict]:
        """
        Check multiple URLs at once (more efficient).
        
        Args:
            urls: List of URLs to check
            
        Returns:
            List of results for each URL
        """
        if not self.api_key or not urls:
            return [self._error_response("API key not configured or no URLs") for _ in urls]
        
        try:
            request_body = {
                "client": {
                    "clientId": "guardio-insight",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": self.THREAT_TYPES,
                    "platformTypes": self.PLATFORM_TYPES,
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url} for url in urls]
                }
            }
            
            response = self.session.post(
                f"{self.API_URL}?key={self.api_key}",
                json=request_body,
                timeout=15
            )
            
            if response.status_code == 200:
                result = response.json()
                matches = result.get("matches", [])
                
                # Map threats to URLs
                threat_map = {}
                for match in matches:
                    url = match.get("threat", {}).get("url", "")
                    threat_type = match.get("threatType", "UNKNOWN")
                    if url not in threat_map:
                        threat_map[url] = []
                    threat_map[url].append(threat_type)
                
                # Build results
                results = []
                for url in urls:
                    is_threat = url in threat_map
                    threat_types = threat_map.get(url, [])
                    results.append({
                        "source": "google_safe_browsing",
                        "url": url,
                        "is_threat": is_threat,
                        "threat_types": threat_types,
                        "confidence": 99.0 if is_threat else 0.0,
                        "message": f"Found: {threat_types}" if is_threat else "Safe",
                        "cached": False
                    })
                
                return results
            else:
                return [self._error_response(f"API error: {response.status_code}") for _ in urls]
                
        except Exception as e:
            logger.error(f"Safe Browsing batch check error: {e}")
            return [self._error_response(str(e)) for _ in urls]
    
    def clear_cache(self):
        """Clear the URL cache."""
        self._cache.clear()
        logger.info("Safe Browsing cache cleared")


# Singleton instance
_safe_browsing_service: Optional[SafeBrowsingService] = None


def get_safe_browsing_service(api_key: Optional[str] = None) -> SafeBrowsingService:
    """Get or create Safe Browsing service singleton."""
    global _safe_browsing_service
    if _safe_browsing_service is None:
        _safe_browsing_service = SafeBrowsingService(api_key)
    return _safe_browsing_service
