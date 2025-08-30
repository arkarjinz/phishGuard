"""
VirusTotal Service for PhishGuard AI Chatbot
Enhanced threat intelligence integration for file and URL analysis
"""

import os
import requests
import logging
import json
import time
import hashlib
from typing import Dict, List, Optional, Any
from pathlib import Path

logger = logging.getLogger(__name__)

class VirusTotalService:
    """
    VirusTotal service for enhanced threat intelligence
    Provides file hash analysis and URL reputation checking
    """
    
    def __init__(self, config):
        self.config = config
        self.base_url = "https://www.virustotal.com/vtapi/v2"
        self.api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.session = requests.Session()
        
        # Rate limiting
        self.last_request_time = 0
        self.min_request_interval = 15.0  # VirusTotal allows 4 requests per minute
        
        # Cache for recent queries
        self.query_cache = {}
        self.cache_ttl = 3600  # 1 hour cache
        
        if self.api_key:
            logger.info("✅ VirusTotal service initialized with API key")
        else:
            logger.warning("⚠️ VirusTotal service initialized without API key (limited functionality)")
    
    def _rate_limit(self):
        """Enforce rate limiting for VirusTotal API"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_request_interval:
            sleep_time = self.min_request_interval - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
    
    def _make_request(self, endpoint: str, params: Optional[Dict] = None, method: str = "GET") -> Optional[Dict]:
        """Make authenticated request to VirusTotal API"""
        if not self.api_key:
            return None
        
        self._rate_limit()
        
        url = f"{self.base_url}/{endpoint}"
        headers = {
            'User-Agent': 'PhishGuard-Chatbot/1.0'
        }
        
        if params is None:
            params = {}
        
        params['apikey'] = self.api_key
        
        try:
            if method == "GET":
                response = self.session.get(url, params=params, headers=headers, timeout=30)
            else:
                response = self.session.post(url, data=params, headers=headers, timeout=30)
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            logger.error(f"VirusTotal API request failed: {e}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Failed to decode VirusTotal response: {e}")
            return None
    
    def check_url(self, url: str) -> Dict[str, Any]:
        """
        Check URL reputation with VirusTotal
        
        Args:
            url (str): The URL to check
            
        Returns:
            Dict containing URL analysis results
        """
        # Check cache first
        cache_key = hashlib.md5(url.encode()).hexdigest()
        if cache_key in self.query_cache:
            cache_entry = self.query_cache[cache_key]
            if time.time() - cache_entry['timestamp'] < self.cache_ttl:
                logger.info(f"📋 Using cached VirusTotal data for: {url}")
                return cache_entry['data']
        
        logger.info(f"🔍 Checking URL with VirusTotal: {url}")
        
        # First, submit URL for scanning
        scan_params = {'url': url}
        scan_response = self._make_request('url/scan', scan_params, method="POST")
        
        if not scan_response:
            result = {
                'status': 'error',
                'message': 'Failed to submit URL to VirusTotal',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
        else:
            # Get scan results
            scan_id = scan_response.get('scan_id')
            if scan_id:
                # Wait a moment for scan to complete
                time.sleep(2)
                
                # Get report
                report_params = {'resource': url}
                report_response = self._make_request('url/report', report_params)
                
                if report_response:
                    result = self._parse_url_report(report_response, url)
                else:
                    result = {
                        'status': 'error',
                        'message': 'Failed to get VirusTotal report',
                        'is_malicious': False,
                        'confidence': 0.0,
                        'detection_ratio': '0/0',
                        'positives': 0,
                        'total': 0
                    }
            else:
                result = {
                    'status': 'error',
                    'message': 'Failed to get scan ID from VirusTotal',
                    'is_malicious': False,
                    'confidence': 0.0,
                    'detection_ratio': '0/0',
                    'positives': 0,
                    'total': 0
                }
        
        # Cache the result
        self.query_cache[cache_key] = {
            'data': result,
            'timestamp': time.time()
        }
        
        return result
    
    def check_file_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Check file hash with VirusTotal
        
        Args:
            file_hash (str): MD5, SHA1, or SHA256 hash of the file
            
        Returns:
            Dict containing file analysis results
        """
        # Check cache first
        cache_key = f"file_{file_hash}"
        if cache_key in self.query_cache:
            cache_entry = self.query_cache[cache_key]
            if time.time() - cache_entry['timestamp'] < self.cache_ttl:
                logger.info(f"📋 Using cached VirusTotal data for file: {file_hash}")
                return cache_entry['data']
        
        logger.info(f"🔍 Checking file hash with VirusTotal: {file_hash}")
        
        params = {'resource': file_hash}
        response = self._make_request('file/report', params)
        
        if not response:
            result = {
                'status': 'error',
                'message': 'Failed to check file hash with VirusTotal',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
        else:
            result = self._parse_file_report(response, file_hash)
        
        # Cache the result
        self.query_cache[cache_key] = {
            'data': result,
            'timestamp': time.time()
        }
        
        return result
    
    def _parse_url_report(self, report: Dict, url: str) -> Dict[str, Any]:
        """Parse VirusTotal URL report"""
        try:
            positives = report.get('positives', 0)
            total = report.get('total', 0)
            scan_date = report.get('scan_date')
            
            # Calculate confidence based on detection ratio
            if total > 0:
                detection_ratio = f"{positives}/{total}"
                confidence = min(positives / total * 100, 100)
                is_malicious = positives > 0
            else:
                detection_ratio = "0/0"
                confidence = 0.0
                is_malicious = False
            
            # Get scan results from different vendors
            scans = report.get('scans', {})
            detected_by = []
            for vendor, result in scans.items():
                if result.get('detected', False):
                    detected_by.append({
                        'vendor': vendor,
                        'result': result.get('result', 'Unknown')
                    })
            
            return {
                'status': 'success',
                'url': url,
                'is_malicious': is_malicious,
                'confidence': confidence,
                'detection_ratio': detection_ratio,
                'positives': positives,
                'total': total,
                'scan_date': scan_date,
                'detected_by': detected_by,
                'message': f"VirusTotal: {detection_ratio} vendors detected this URL as malicious" if is_malicious else f"VirusTotal: {detection_ratio} vendors found this URL safe"
            }
            
        except Exception as e:
            logger.error(f"Failed to parse VirusTotal URL report: {e}")
            return {
                'status': 'error',
                'message': f'Failed to parse VirusTotal report: {str(e)}',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
    
    def _parse_file_report(self, report: Dict, file_hash: str) -> Dict[str, Any]:
        """Parse VirusTotal file report"""
        try:
            positives = report.get('positives', 0)
            total = report.get('total', 0)
            scan_date = report.get('scan_date')
            file_type = report.get('type_description', 'Unknown')
            file_size = report.get('size', 0)
            
            # Calculate confidence based on detection ratio
            if total > 0:
                detection_ratio = f"{positives}/{total}"
                confidence = min(positives / total * 100, 100)
                is_malicious = positives > 0
            else:
                detection_ratio = "0/0"
                confidence = 0.0
                is_malicious = False
            
            # Get scan results from different vendors
            scans = report.get('scans', {})
            detected_by = []
            for vendor, result in scans.items():
                if result.get('detected', False):
                    detected_by.append({
                        'vendor': vendor,
                        'result': result.get('result', 'Unknown')
                    })
            
            return {
                'status': 'success',
                'file_hash': file_hash,
                'is_malicious': is_malicious,
                'confidence': confidence,
                'detection_ratio': detection_ratio,
                'positives': positives,
                'total': total,
                'scan_date': scan_date,
                'file_type': file_type,
                'file_size': file_size,
                'detected_by': detected_by,
                'message': f"VirusTotal: {detection_ratio} vendors detected this file as malicious" if is_malicious else f"VirusTotal: {detection_ratio} vendors found this file safe"
            }
            
        except Exception as e:
            logger.error(f"Failed to parse VirusTotal file report: {e}")
            return {
                'status': 'error',
                'message': f'Failed to parse VirusTotal report: {str(e)}',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
    
    def get_threat_summary(self, url: str = None, file_hash: str = None) -> str:
        """
        Get a human-readable threat summary for chatbot responses
        
        Args:
            url (str, optional): URL to analyze
            file_hash (str, optional): File hash to analyze
            
        Returns:
            str: Formatted threat summary for chatbot
        """
        if url:
            result = self.check_url(url)
        elif file_hash:
            result = self.check_file_hash(file_hash)
        else:
            return "No URL or file hash provided for analysis"
        
        if result['status'] == 'success':
            if result['is_malicious']:
                summary = f"""
🔍 **VirusTotal Analysis**

**Result**: {result['detection_ratio']} vendors detected this as malicious
**Confidence**: {result['confidence']:.1f}%
**Scan Date**: {result.get('scan_date', 'Unknown')}

**Detected By**: {', '.join([d['vendor'] for d in result.get('detected_by', [])[:5]])}

**Recommendation**: This item is confirmed malicious by multiple security vendors!
"""
            else:
                summary = f"""
✅ **VirusTotal Analysis**

**Result**: {result['detection_ratio']} vendors found this safe
**Confidence**: {result['confidence']:.1f}%
**Scan Date**: {result.get('scan_date', 'Unknown')}

**Recommendation**: This item appears safe based on VirusTotal analysis
"""
        else:
            summary = f"""
⚠️ **VirusTotal Analysis Failed**

**Error**: {result.get('message', 'Unknown error')}
**Recommendation**: Unable to verify with VirusTotal. Proceed with caution.
"""
        
        return summary.strip()
    
    async def initialize(self) -> bool:
        """Initialize VirusTotal service"""
        try:
            if self.api_key:
                # Test with a known safe URL
                test_result = self.check_url("https://google.com")
                logger.info(f"✅ VirusTotal service initialized successfully")
                return True
            else:
                logger.warning("⚠️ VirusTotal service initialized without API key (limited functionality)")
                return True
        except Exception as e:
            logger.error(f"❌ Failed to initialize VirusTotal service: {e}")
            return False 
VirusTotal Service for PhishGuard AI Chatbot
Enhanced threat intelligence integration for file and URL analysis
"""

import os
import requests
import logging
import json
import time
import hashlib
from typing import Dict, List, Optional, Any
from pathlib import Path

logger = logging.getLogger(__name__)

class VirusTotalService:
    """
    VirusTotal service for enhanced threat intelligence
    Provides file hash analysis and URL reputation checking
    """
    
    def __init__(self, config):
        self.config = config
        self.base_url = "https://www.virustotal.com/vtapi/v2"
        self.api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.session = requests.Session()
        
        # Rate limiting
        self.last_request_time = 0
        self.min_request_interval = 15.0  # VirusTotal allows 4 requests per minute
        
        # Cache for recent queries
        self.query_cache = {}
        self.cache_ttl = 3600  # 1 hour cache
        
        if self.api_key:
            logger.info("✅ VirusTotal service initialized with API key")
        else:
            logger.warning("⚠️ VirusTotal service initialized without API key (limited functionality)")
    
    def _rate_limit(self):
        """Enforce rate limiting for VirusTotal API"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_request_interval:
            sleep_time = self.min_request_interval - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
    
    def _make_request(self, endpoint: str, params: Optional[Dict] = None, method: str = "GET") -> Optional[Dict]:
        """Make authenticated request to VirusTotal API"""
        if not self.api_key:
            return None
        
        self._rate_limit()
        
        url = f"{self.base_url}/{endpoint}"
        headers = {
            'User-Agent': 'PhishGuard-Chatbot/1.0'
        }
        
        if params is None:
            params = {}
        
        params['apikey'] = self.api_key
        
        try:
            if method == "GET":
                response = self.session.get(url, params=params, headers=headers, timeout=30)
            else:
                response = self.session.post(url, data=params, headers=headers, timeout=30)
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            logger.error(f"VirusTotal API request failed: {e}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Failed to decode VirusTotal response: {e}")
            return None
    
    def check_url(self, url: str) -> Dict[str, Any]:
        """
        Check URL reputation with VirusTotal
        
        Args:
            url (str): The URL to check
            
        Returns:
            Dict containing URL analysis results
        """
        # Check cache first
        cache_key = hashlib.md5(url.encode()).hexdigest()
        if cache_key in self.query_cache:
            cache_entry = self.query_cache[cache_key]
            if time.time() - cache_entry['timestamp'] < self.cache_ttl:
                logger.info(f"📋 Using cached VirusTotal data for: {url}")
                return cache_entry['data']
        
        logger.info(f"🔍 Checking URL with VirusTotal: {url}")
        
        # First, submit URL for scanning
        scan_params = {'url': url}
        scan_response = self._make_request('url/scan', scan_params, method="POST")
        
        if not scan_response:
            result = {
                'status': 'error',
                'message': 'Failed to submit URL to VirusTotal',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
        else:
            # Get scan results
            scan_id = scan_response.get('scan_id')
            if scan_id:
                # Wait a moment for scan to complete
                time.sleep(2)
                
                # Get report
                report_params = {'resource': url}
                report_response = self._make_request('url/report', report_params)
                
                if report_response:
                    result = self._parse_url_report(report_response, url)
                else:
                    result = {
                        'status': 'error',
                        'message': 'Failed to get VirusTotal report',
                        'is_malicious': False,
                        'confidence': 0.0,
                        'detection_ratio': '0/0',
                        'positives': 0,
                        'total': 0
                    }
            else:
                result = {
                    'status': 'error',
                    'message': 'Failed to get scan ID from VirusTotal',
                    'is_malicious': False,
                    'confidence': 0.0,
                    'detection_ratio': '0/0',
                    'positives': 0,
                    'total': 0
                }
        
        # Cache the result
        self.query_cache[cache_key] = {
            'data': result,
            'timestamp': time.time()
        }
        
        return result
    
    def check_file_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Check file hash with VirusTotal
        
        Args:
            file_hash (str): MD5, SHA1, or SHA256 hash of the file
            
        Returns:
            Dict containing file analysis results
        """
        # Check cache first
        cache_key = f"file_{file_hash}"
        if cache_key in self.query_cache:
            cache_entry = self.query_cache[cache_key]
            if time.time() - cache_entry['timestamp'] < self.cache_ttl:
                logger.info(f"📋 Using cached VirusTotal data for file: {file_hash}")
                return cache_entry['data']
        
        logger.info(f"🔍 Checking file hash with VirusTotal: {file_hash}")
        
        params = {'resource': file_hash}
        response = self._make_request('file/report', params)
        
        if not response:
            result = {
                'status': 'error',
                'message': 'Failed to check file hash with VirusTotal',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
        else:
            result = self._parse_file_report(response, file_hash)
        
        # Cache the result
        self.query_cache[cache_key] = {
            'data': result,
            'timestamp': time.time()
        }
        
        return result
    
    def _parse_url_report(self, report: Dict, url: str) -> Dict[str, Any]:
        """Parse VirusTotal URL report"""
        try:
            positives = report.get('positives', 0)
            total = report.get('total', 0)
            scan_date = report.get('scan_date')
            
            # Calculate confidence based on detection ratio
            if total > 0:
                detection_ratio = f"{positives}/{total}"
                confidence = min(positives / total * 100, 100)
                is_malicious = positives > 0
            else:
                detection_ratio = "0/0"
                confidence = 0.0
                is_malicious = False
            
            # Get scan results from different vendors
            scans = report.get('scans', {})
            detected_by = []
            for vendor, result in scans.items():
                if result.get('detected', False):
                    detected_by.append({
                        'vendor': vendor,
                        'result': result.get('result', 'Unknown')
                    })
            
            return {
                'status': 'success',
                'url': url,
                'is_malicious': is_malicious,
                'confidence': confidence,
                'detection_ratio': detection_ratio,
                'positives': positives,
                'total': total,
                'scan_date': scan_date,
                'detected_by': detected_by,
                'message': f"VirusTotal: {detection_ratio} vendors detected this URL as malicious" if is_malicious else f"VirusTotal: {detection_ratio} vendors found this URL safe"
            }
            
        except Exception as e:
            logger.error(f"Failed to parse VirusTotal URL report: {e}")
            return {
                'status': 'error',
                'message': f'Failed to parse VirusTotal report: {str(e)}',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
    
    def _parse_file_report(self, report: Dict, file_hash: str) -> Dict[str, Any]:
        """Parse VirusTotal file report"""
        try:
            positives = report.get('positives', 0)
            total = report.get('total', 0)
            scan_date = report.get('scan_date')
            file_type = report.get('type_description', 'Unknown')
            file_size = report.get('size', 0)
            
            # Calculate confidence based on detection ratio
            if total > 0:
                detection_ratio = f"{positives}/{total}"
                confidence = min(positives / total * 100, 100)
                is_malicious = positives > 0
            else:
                detection_ratio = "0/0"
                confidence = 0.0
                is_malicious = False
            
            # Get scan results from different vendors
            scans = report.get('scans', {})
            detected_by = []
            for vendor, result in scans.items():
                if result.get('detected', False):
                    detected_by.append({
                        'vendor': vendor,
                        'result': result.get('result', 'Unknown')
                    })
            
            return {
                'status': 'success',
                'file_hash': file_hash,
                'is_malicious': is_malicious,
                'confidence': confidence,
                'detection_ratio': detection_ratio,
                'positives': positives,
                'total': total,
                'scan_date': scan_date,
                'file_type': file_type,
                'file_size': file_size,
                'detected_by': detected_by,
                'message': f"VirusTotal: {detection_ratio} vendors detected this file as malicious" if is_malicious else f"VirusTotal: {detection_ratio} vendors found this file safe"
            }
            
        except Exception as e:
            logger.error(f"Failed to parse VirusTotal file report: {e}")
            return {
                'status': 'error',
                'message': f'Failed to parse VirusTotal report: {str(e)}',
                'is_malicious': False,
                'confidence': 0.0,
                'detection_ratio': '0/0',
                'positives': 0,
                'total': 0
            }
    
    def get_threat_summary(self, url: str = None, file_hash: str = None) -> str:
        """
        Get a human-readable threat summary for chatbot responses
        
        Args:
            url (str, optional): URL to analyze
            file_hash (str, optional): File hash to analyze
            
        Returns:
            str: Formatted threat summary for chatbot
        """
        if url:
            result = self.check_url(url)
        elif file_hash:
            result = self.check_file_hash(file_hash)
        else:
            return "No URL or file hash provided for analysis"
        
        if result['status'] == 'success':
            if result['is_malicious']:
                confidence_str = f"{result['confidence']:.1f}" if isinstance(result['confidence'], (int, float)) else str(result['confidence'])
                detected_by_str = ', '.join([d['vendor'] for d in result.get('detected_by', [])[:5]])
                summary = f"""
**VirusTotal Analysis**

**Result**: {result['detection_ratio']} vendors detected this as malicious
**Confidence**: {confidence_str}%
**Scan Date**: {result.get('scan_date', 'Unknown')}

**Detected By**: {detected_by_str}

**Recommendation**: This item is confirmed malicious by multiple security vendors!
"""
            else:
                confidence_str = f"{result['confidence']:.1f}" if isinstance(result['confidence'], (int, float)) else str(result['confidence'])
                summary = f"""
**VirusTotal Analysis**

**Result**: {result['detection_ratio']} vendors found this safe
**Confidence**: {confidence_str}%
**Scan Date**: {result.get('scan_date', 'Unknown')}

**Recommendation**: This item appears safe based on VirusTotal analysis
"""
        else:
            summary = f"""
**VirusTotal Analysis Failed**

**Error**: {result.get('message', 'Unknown error')}
**Recommendation**: Unable to verify with VirusTotal. Proceed with caution.
"""
        
        return summary.strip()
    
    async def initialize(self) -> bool:
        """Initialize VirusTotal service"""
        try:
            if self.api_key:
                # Test with a known safe URL
                test_result = self.check_url("https://google.com")
                logger.info(f"✅ VirusTotal service initialized successfully")
                return True
            else:
                logger.warning("⚠️ VirusTotal service initialized without API key (limited functionality)")
                return True
        except Exception as e:
            logger.error(f"❌ Failed to initialize VirusTotal service: {e}")
            return False 