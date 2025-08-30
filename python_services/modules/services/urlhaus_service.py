"""
URLhaus Service for PhishGuard AI Chatbot
Enhanced threat intelligence integration for precise phishing detection
"""

import os
import requests
import logging
import json
import time
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
import hashlib

# Import enhanced environment loader
from modules.utils.env_loader import load_environment_variables, is_api_key_configured

logger = logging.getLogger(__name__)

class URLhausService:
    """
    Enhanced URLhaus service for chatbot integration
    Provides threat intelligence to enhance 4B Ollama model responses
    """
    
    def __init__(self, config):
        self.config = config
        self.base_url = "https://urlhaus-api.abuse.ch/v1"
        
        # Ensure environment variables are loaded
        load_environment_variables()
        
        self.auth_key = os.getenv('URLHAUS_AUTH_KEY')
        self.session = requests.Session()
        
        # Rate limiting
        self.last_request_time = 0
        self.min_request_interval = 1.0  # 1 second between requests
        
        # Cache for recent queries
        self.query_cache = {}
        self.cache_ttl = 3600  # 1 hour cache
        
        if self.auth_key:
            logger.info("✅ URLhaus service initialized with authentication")
        else:
            logger.warning("⚠️ URLhaus service initialized without authentication (limited functionality)")
    
    def _rate_limit(self):
        """Enforce rate limiting"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_request_interval:
            sleep_time = self.min_request_interval - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
    
    def _make_request(self, endpoint: str, data: Optional[Dict] = None, method: str = "POST") -> Optional[Dict]:
        """Make authenticated request to URLhaus API"""
        self._rate_limit()
        
        url = f"{self.base_url}/{endpoint}"
        headers = {
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': 'PhishGuard-Chatbot/1.0'
        }
        
        # Add authentication header if available
        if self.auth_key:
            headers['Auth-Key'] = self.auth_key
        
        try:
            if method == "POST":
                response = self.session.post(url, data=data, headers=headers, timeout=10)
            else:
                response = self.session.get(url, headers=headers, timeout=10)
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            logger.error(f"URLhaus API request failed: {e}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Failed to decode URLhaus response: {e}")
            return None
    
    def query_url(self, url: str) -> Dict[str, Any]:
        """
        Query URLhaus for comprehensive URL analysis
        
        Args:
            url (str): The URL to analyze
            
        Returns:
            Dict containing detailed threat analysis
        """
        # Check cache first
        cache_key = hashlib.md5(url.encode()).hexdigest()
        if cache_key in self.query_cache:
            cache_entry = self.query_cache[cache_key]
            if datetime.now() - cache_entry['timestamp'] < timedelta(seconds=self.cache_ttl):
                logger.info(f"✅ Returning cached URLhaus result for {url}")
                return cache_entry['data']
        
        # Prepare request data
        data = {
            'url': url
        }
        
        # Make API request
        response = self._make_request('url/', data)
        
        if not response:
            return {
                'is_malicious': False,
                'confidence': 0.0,
                'threat_level': 'unknown',
                'warnings': ['API request failed'],
                'detection_methods': ['urlhaus_api'],
                'analysis_time': datetime.now().isoformat()
            }
        
        # Process response
        result = self._process_urlhaus_response(response, url)
        
        # Cache result
        self.query_cache[cache_key] = {
            'data': result,
            'timestamp': datetime.now()
        }
        
        return result
    
    def check_url(self, url: str) -> Dict[str, Any]:
        """Alias for query_url for compatibility"""
        return self.query_url(url)
    
    def _process_urlhaus_response(self, response: Dict, url: str) -> Dict[str, Any]:
        """Process URLhaus API response into structured format"""
        try:
            if response.get("query_status") == "ok":
                # URL is in database
                result = {
                    'status': 'success',
                    'url': url,
                    'is_malicious': True,
                    'positives': 1,
                    'total': 1,
                    'detection_ratio': '1/1',
                    'confidence': 100,
                    'analysis_date': datetime.now().isoformat(),
                    'scan_results': response.get("urlhaus_reference", {}),
                    'categories': response.get("tags", []),
                    'tags': response.get("tags", []),
                    'last_analysis_stats': {'malicious': 1, 'clean': 0},
                    'reputation': -100
                }
            else:
                # URL not found in database (likely clean)
                result = {
                    'status': 'success',
                    'url': url,
                    'is_malicious': False,
                    'positives': 0,
                    'total': 1,
                    'detection_ratio': '0/1',
                    'confidence': 50,
                    'analysis_date': datetime.now().isoformat(),
                    'scan_results': {},
                    'categories': [],
                    'tags': [],
                    'last_analysis_stats': {'malicious': 0, 'clean': 1},
                    'reputation': 0
                }
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to process URLhaus response: {e}")
            return {
                'status': 'error',
                'url': url,
                'is_malicious': False,
                'confidence': 0,
                'error': str(e)
            }
    
    def _parse_urlhaus_response(self, response: Dict, url: str) -> Dict[str, Any]:
        """Parse URLhaus API response into structured format"""
        try:
            query_status = response.get('query_status', 'no_results')
            
            if query_status == 'ok':
                # URL found in database
                result = response.get('urls', [{}])[0]
                
                return {
                    'status': 'found',
                    'is_malicious': True,
                    'confidence': 0.95,
                    'threat_level': 'critical',
                    'url': url,
                    'tags': result.get('tags', []),
                    'threat_intelligence': {
                        'first_seen': result.get('date_added'),
                        'last_seen': result.get('date_added'),
                        'threat_type': result.get('threat', 'malware'),
                        'payloads': result.get('payloads', []),
                        'reporter': result.get('reporter', 'unknown'),
                        'url_status': result.get('url_status', 'online'),
                        'tags': result.get('tags', []),
                        'threat_family': result.get('threat', 'unknown')
                    },
                    'message': f"🚨 CRITICAL: URL found in URLhaus malware database! Threat type: {result.get('threat', 'malware')}"
                }
            elif query_status == 'no_results':
                # URL not found - check if it's suspicious
                return {
                    'status': 'not_found',
                    'is_malicious': False,
                    'confidence': 0.3,
                    'threat_level': 'low',
                    'url': url,
                    'tags': [],
                    'threat_intelligence': {
                        'first_seen': None,
                        'last_seen': None,
                        'threat_type': 'none',
                        'payloads': [],
                        'reporter': None,
                        'url_status': 'unknown',
                        'tags': [],
                        'threat_family': 'none'
                    },
                    'message': "✅ URL not found in URLhaus database (good sign)"
                }
            else:
                return {
                    'status': 'error',
                    'message': f'URLhaus query failed: {query_status}',
                    'is_malicious': False,
                    'confidence': 0.0,
                    'threat_level': 'unknown',
                    'tags': [],
                    'threat_intelligence': {}
                }
                
        except Exception as e:
            logger.error(f"Failed to parse URLhaus response: {e}")
            return {
                'status': 'error',
                'message': f'Failed to parse URLhaus response: {str(e)}',
                'is_malicious': False,
                'confidence': 0.0,
                'threat_level': 'unknown',
                'tags': [],
                'threat_intelligence': {}
            }
    
    def get_threat_summary(self, url: str) -> str:
        """
        Get a human-readable threat summary for chatbot responses
        
        Args:
            url (str): The URL to analyze
            
        Returns:
            str: Formatted threat summary for chatbot
        """
        result = self.query_url(url)
        
        if result['status'] == 'found':
            threat_info = result['threat_intelligence']
            tags = ', '.join(threat_info.get('tags', []))
            threat_type = threat_info.get('threat_type', 'malware')
            
            summary = f"""
🚨 **CRITICAL THREAT DETECTED** 🚨

**URLhaus Intelligence:**
• **Threat Type**: {threat_type}
• **Tags**: {tags if tags else 'None specified'}
• **First Seen**: {threat_info.get('first_seen', 'Unknown')}
• **Status**: {threat_info.get('url_status', 'Unknown')}

**Recommendation**: This URL is confirmed malicious and should be avoided at all costs!
"""
        elif result['status'] == 'not_found':
            summary = """
✅ **URLhaus Analysis Complete**

**Result**: URL not found in malware database
**Confidence**: Low risk (but still exercise caution)

**Note**: While not in our database, this doesn't guarantee safety. Always be cautious with unfamiliar URLs.
"""
        else:
            summary = f"""
⚠️ **URLhaus Analysis Failed**

**Error**: {result.get('message', 'Unknown error')}
**Recommendation**: Unable to verify with threat intelligence. Proceed with extreme caution.
"""
        
        return summary.strip()
    
    def get_enhanced_context(self, url: str) -> Dict[str, Any]:
        """
        Get enhanced context for chatbot responses combining multiple data sources
        
        Args:
            url (str): The URL to analyze
            
        Returns:
            Dict: Enhanced context for chatbot processing
        """
        urlhaus_result = self.query_url(url)
        
        # Combine with local analysis
        enhanced_context = {
            'url': url,
            'urlhaus_data': urlhaus_result,
            'combined_confidence': 0.0,
            'recommendations': [],
            'risk_factors': []
        }
        
        # Calculate combined confidence
        if urlhaus_result['status'] == 'found':
            enhanced_context['combined_confidence'] = 0.95
            enhanced_context['risk_factors'].append('URLhaus malware database match')
            enhanced_context['recommendations'].append('Immediately avoid this URL')
        elif urlhaus_result['status'] == 'not_found':
            enhanced_context['combined_confidence'] = 0.3
            enhanced_context['risk_factors'].append('Not in threat database (good sign)')
            enhanced_context['recommendations'].append('Proceed with caution')
        else:
            enhanced_context['combined_confidence'] = 0.5
            enhanced_context['risk_factors'].append('Unable to verify with threat intelligence')
            enhanced_context['recommendations'].append('Extreme caution recommended')
        
        return enhanced_context
    
    async def initialize(self) -> bool:
        """Initialize URLhaus service"""
        try:
            # Test connection
            if self.auth_key:
                test_result = self.query_url("https://example.com")
                logger.info(f"✅ URLhaus service initialized successfully")
                return True
            else:
                logger.warning("⚠️ URLhaus service initialized without auth key (limited functionality)")
                return True
        except Exception as e:
            logger.error(f"❌ Failed to initialize URLhaus service: {e}")
            return False 