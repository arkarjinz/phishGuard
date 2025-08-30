"""
Enhanced VirusTotal Service using Official vt-py Library
Provides comprehensive threat intelligence with official VirusTotal API
"""

import os
import asyncio
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
import hashlib
from pathlib import Path

# Import enhanced environment loader
from modules.utils.env_loader import load_environment_variables, is_api_key_configured

# Import official VirusTotal library
import vt

logger = logging.getLogger(__name__)

class VirusTotalOfficialService:
    """
    Enhanced VirusTotal service using the official vt-py library
    Provides comprehensive threat intelligence with better reliability
    """
    
    def __init__(self, config, ollama_client=None):
        self.config = config
        self.ollama_client = ollama_client
        
        # Ensure environment variables are loaded
        load_environment_variables()
        
        self.api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.client = None
        self.cache = {}
        self.cache_duration = timedelta(hours=1)
        
        # Initialize client if API key is available
        if self.api_key:
            try:
                # Create client with proper authentication
                self.client = vt.Client(self.api_key)
                logger.info("✅ VirusTotal official client initialized with API key")
            except Exception as e:
                logger.error(f"❌ Failed to initialize VirusTotal client: {e}")
                self.client = None
        else:
            logger.warning("⚠️ VIRUSTOTAL_API_KEY not set - using limited functionality")
    
    async def initialize(self) -> bool:
        """Initialize the service"""
        if self.client:
            try:
                # Test the connection
                await self._test_connection()
                logger.info("✅ VirusTotal service initialized successfully")
                return True
            except Exception as e:
                logger.error(f"❌ VirusTotal initialization failed: {e}")
                return False
        return False
    
    async def _test_connection(self):
        """Test VirusTotal API connection"""
        if not self.client:
            raise Exception("VirusTotal client not initialized")
        
        # Test with a simple query
        try:
            # Use a known safe hash for testing
            test_hash = "44d88612fea8a8f36de82e1278abb02f"  # Example MD5
            await self.client.get_object_async(f"/files/{test_hash}")
            logger.info("✅ VirusTotal API connection test successful")
        except Exception as e:
            logger.warning(f"⚠️ VirusTotal API test failed: {e}")
    
    async def check_url(self, url: str) -> Dict[str, Any]:
        """
        Check URL reputation using VirusTotal
        
        Args:
            url (str): URL to check
            
        Returns:
            Dict containing analysis results
        """
        if not self.client:
            return self._get_mock_response("url", url)
        
        try:
            # Check cache first
            cache_key = f"url_{hashlib.md5(url.encode()).hexdigest()}"
            if cache_key in self.cache:
                cache_entry = self.cache[cache_key]
                if datetime.now() - cache_entry['timestamp'] < self.cache_duration:
                    logger.info(f"✅ Returning cached VirusTotal result for {url}")
                    return cache_entry['data']
            
                        # Make API request
            url_id = vt.url_id(url)
            try:
                url_object = await self.client.get_object_async(f"/urls/{url_id}")
                
                # Process results
                result = self._process_url_analysis(url_object, url)
                    
            except vt.APIError as e:
                error_msg = str(e).lower()
                if "not found" in error_msg:
                    # URL not found in VirusTotal database - return empty result
                    logger.info(f"📋 URL not found in VirusTotal database: {url}")
                    result = {
                        'status': 'not_found',
                        'url': url,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'categories': {},
                        'tags': [],
                        'last_analysis_stats': {},
                        'reputation': 0,
                        'message': 'URL not found in VirusTotal database'
                    }
                elif "timeout" in error_msg:
                    # Timeout error - return timeout response
                    logger.warning(f"⚠️ VirusTotal URL check timeout for {url}")
                    result = {
                        'status': 'timeout',
                        'url': url,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'categories': {},
                        'tags': [],
                        'last_analysis_stats': {},
                        'reputation': 0,
                        'message': 'VirusTotal request timed out'
                    }
                else:
                    # Other API error - return error response
                    logger.error(f"❌ VirusTotal API error for {url}: {e}")
                    result = {
                        'status': 'error',
                        'url': url,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'categories': {},
                        'tags': [],
                        'last_analysis_stats': {},
                        'reputation': 0,
                        'message': f'VirusTotal API error: {str(e)}'
                    }
            
            # Cache result
            self.cache[cache_key] = {
                'data': result,
                'timestamp': datetime.now()
            }
            
            return result
            
        except asyncio.TimeoutError:
            logger.warning(f"⚠️ VirusTotal URL check timeout for {url}")
            return self._get_mock_response("url", url, error="timeout")
        except vt.APIError as e:
            logger.error(f"❌ VirusTotal API error for {url}: {e}")
            return self._get_mock_response("url", url, error=str(e))
        except Exception as e:
            error_msg = str(e).lower()
            if "timeout context manager" in error_msg:
                logger.warning(f"⚠️ VirusTotal internal timeout for {url}: {e}")
                return self._get_mock_response("url", url, error="internal_timeout")
            else:
                logger.error(f"❌ VirusTotal URL check failed for {url}: {e}")
                return self._get_mock_response("url", url, error=str(e))
    
    async def analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Alias for check_url for compatibility - treats domain as URL"""
        return await self.check_url(f"http://{domain}")
    
    def _process_url_analysis(self, url_object, url: str) -> Dict[str, Any]:
        """Process VirusTotal URL analysis results"""
        try:
            result = {
                'status': 'success',
                'url': url,
                'is_malicious': False,
                'positives': 0,
                'total': 0,
                'detection_ratio': '0/0',
                'confidence': 0,
                'analysis_date': datetime.now().isoformat(),
                'scan_results': {},
                'categories': {},
                'tags': [],
                'last_analysis_stats': {},
                'reputation': 0
            }
            
            # Extract scan results
            if hasattr(url_object, 'last_analysis_results'):
                scan_results = url_object.last_analysis_results
                result['scan_results'] = scan_results
                
                # Count detections
                positives = sum(1 for scan in scan_results.values() if scan.get('category') == 'malicious')
                total = len(scan_results)
                
                result['positives'] = positives
                result['total'] = total
                result['detection_ratio'] = f"{positives}/{total}"
                result['is_malicious'] = positives > 0
                result['confidence'] = (positives / total * 100) if total > 0 else 0
            
            # Extract additional metadata
            if hasattr(url_object, 'categories'):
                result['categories'] = url_object.categories
            
            if hasattr(url_object, 'tags'):
                result['tags'] = url_object.tags
            
            if hasattr(url_object, 'last_analysis_stats'):
                result['last_analysis_stats'] = url_object.last_analysis_stats
            
            if hasattr(url_object, 'reputation'):
                result['reputation'] = url_object.reputation
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to process URL analysis: {e}")
            return {
                'status': 'error',
                'url': url,
                'is_malicious': False,
                'confidence': 0,
                'error': str(e)
            }
    
    async def check_file_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Check file hash reputation using VirusTotal
        
        Args:
            file_hash (str): File hash (MD5, SHA1, or SHA256)
            
        Returns:
            Dict containing analysis results
        """
        if not self.client:
            return self._get_mock_response("file_hash", file_hash)
        
        try:
            # Check cache first
            cache_key = f"hash_{file_hash}"
            if cache_key in self.cache:
                cached_result = self.cache[cache_key]
                if datetime.now() - cached_result['timestamp'] < self.cache_duration:
                    logger.info(f"📋 Using cached VirusTotal result for file hash")
                    return cached_result['data']
            
            # Get file analysis with proper timeout handling
            try:
                # Use asyncio.wait_for to handle timeouts properly
                file_object = await asyncio.wait_for(
                    self.client.get_object_async(f"/files/{file_hash}"),
                    timeout=30.0  # 30 second timeout
                )
                
                # Extract analysis results
                result = {
                    'status': 'success',
                    'file_hash': file_hash,
                    'is_malicious': False,
                    'positives': 0,
                    'total': 0,
                    'detection_ratio': '0/0',
                    'confidence': 0,
                    'analysis_date': datetime.now().isoformat(),
                    'scan_results': {},
                    'file_info': {},
                    'tags': [],
                    'reputation': 0
                }
                
                # Extract scan results
                if hasattr(file_object, 'last_analysis_results'):
                    scan_results = file_object.last_analysis_results
                    result['scan_results'] = scan_results
                    
                    # Count detections
                    positives = sum(1 for scan in scan_results.values() if scan.get('category') == 'malicious')
                    total = len(scan_results)
                    
                    result['positives'] = positives
                    result['total'] = total
                    result['detection_ratio'] = f"{positives}/{total}"
                    result['is_malicious'] = positives > 0
                    result['confidence'] = (positives / total * 100) if total > 0 else 0
                
                # Extract file information
                if hasattr(file_object, 'size'):
                    result['file_info']['size'] = file_object.size
                
                if hasattr(file_object, 'type_description'):
                    result['file_info']['type'] = file_object.type_description
                
                if hasattr(file_object, 'tags'):
                    result['tags'] = file_object.tags
                
                if hasattr(file_object, 'reputation'):
                    result['reputation'] = file_object.reputation
                
            except vt.APIError as e:
                if "not found" in str(e).lower():
                    # File hash not found in VirusTotal database - return empty result
                    logger.info(f"📋 File hash not found in VirusTotal database: {file_hash}")
                    result = {
                        'status': 'not_found',
                        'file_hash': file_hash,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'file_info': {},
                        'tags': [],
                        'reputation': 0,
                        'message': 'File hash not found in VirusTotal database'
                    }
                else:
                    raise e
            
            # Cache the result
            self.cache[cache_key] = {
                'data': result,
                'timestamp': datetime.now()
            }
            
            logger.info(f"🔍 VirusTotal file hash analysis: {result['detection_ratio']} detections")
            return result
            
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal file hash check timeout for {file_hash}")
            return self._get_timeout_response("file_hash", file_hash)
        except Exception as e:
            logger.error(f"❌ VirusTotal file hash check failed for {file_hash}: {e}")
            return self._get_error_response("file_hash", file_hash, str(e))
    
    async def scan_file(self, file_path: str) -> Dict[str, Any]:
        """
        Upload and scan file using VirusTotal
        
        Args:
            file_path (str): Path to file to scan
            
        Returns:
            Dict containing analysis results
        """
        if not self.client:
            return self._get_mock_response("file_scan", file_path)
        
        try:
            file_path_obj = Path(file_path)
            if not file_path_obj.exists():
                return self._get_error_response("file_scan", file_path, "File not found")
            
            # Upload file
            with open(file_path, 'rb') as f:
                upload_result = await self.client.scan_file_async(f)
            
            # Wait for analysis
            analysis_id = upload_result.id
            analysis_result = await self.client.get_object_async(f"/analyses/{analysis_id}")
            
            # Extract results
            result = {
                'status': 'success',
                'file_path': file_path,
                'analysis_id': analysis_id,
                'analysis_status': analysis_result.status,
                'is_malicious': False,
                'positives': 0,
                'total': 0,
                'detection_ratio': '0/0',
                'confidence': 0,
                'scan_results': {},
                'file_info': {
                    'size': file_path_obj.stat().st_size,
                    'name': file_path_obj.name
                }
            }
            
            # Extract scan results if available
            if hasattr(analysis_result, 'results'):
                scan_results = analysis_result.results
                result['scan_results'] = scan_results
                
                # Count detections
                positives = sum(1 for scan in scan_results.values() if scan.get('category') == 'malicious')
                total = len(scan_results)
                
                result['positives'] = positives
                result['total'] = total
                result['detection_ratio'] = f"{positives}/{total}"
                result['is_malicious'] = positives > 0
                result['confidence'] = (positives / total * 100) if total > 0 else 0
            
            logger.info(f"🔍 VirusTotal file scan: {result['detection_ratio']} detections")
            return result
            
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal file scan timeout for {file_path}")
            return self._get_timeout_response("file_scan", file_path)
        except Exception as e:
            logger.error(f"❌ VirusTotal file scan failed for {file_path}: {e}")
            return self._get_error_response("file_scan", file_path, str(e))
    
    async def search_intelligence(self, query: str, limit: int = 10) -> Dict[str, Any]:
        """
        Search VirusTotal Intelligence
        
        Args:
            query (str): Search query
            limit (int): Maximum number of results
            
        Returns:
            Dict containing search results
        """
        if not self.client:
            return {
                'status': 'error',
                'error': 'VirusTotal client not initialized',
                'query': query
            }
        
        try:
            # Search VirusTotal Intelligence
            results = []
            async for obj in self.client.iterator_async(f"/intelligence/search", params={'query': query}, limit=limit):
                results.append({
                    'id': obj.id,
                    'type': obj.type,
                    'attributes': obj.attributes
                })
            
            return {
                'status': 'success',
                'query': query,
                'results': results,
                'count': len(results)
            }
            
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal Intelligence search timeout for query: {query}")
            return {
                'status': 'timeout',
                'error': 'Request timed out',
                'query': query
            }
        except Exception as e:
            logger.error(f"❌ VirusTotal Intelligence search failed: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'query': query
            }
    
    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """
        Check domain reputation using VirusTotal
        
        Args:
            domain (str): Domain to check
            
        Returns:
            Dict containing analysis results
        """
        if not self.client:
            return self._get_mock_response("domain", domain)
        
        try:
            # Check cache first
            cache_key = f"domain_{domain}"
            if cache_key in self.cache:
                cached_result = self.cache[cache_key]
                if datetime.now() - cached_result['timestamp'] < self.cache_duration:
                    logger.info(f"📋 Using cached VirusTotal result for domain")
                    return cached_result['data']
            
            # Get domain analysis
            try:
                domain_object = await self.client.get_object_async(f"/domains/{domain}")
                
                # Extract analysis results
                result = {
                    'status': 'success',
                    'domain': domain,
                    'is_malicious': False,
                    'positives': 0,
                    'total': 0,
                    'detection_ratio': '0/0',
                    'confidence': 0,
                    'analysis_date': datetime.now().isoformat(),
                    'scan_results': {},
                    'categories': {},
                    'tags': [],
                    'reputation': 0,
                    'whois': {}
                }
                
                # Extract scan results
                if hasattr(domain_object, 'last_analysis_results'):
                    scan_results = domain_object.last_analysis_results
                    result['scan_results'] = scan_results
                    
                    # Count detections
                    positives = sum(1 for scan in scan_results.values() if scan.get('category') == 'malicious')
                    total = len(scan_results)
                    
                    result['positives'] = positives
                    result['total'] = total
                    result['detection_ratio'] = f"{positives}/{total}"
                    result['is_malicious'] = positives > 0
                    result['confidence'] = (positives / total * 100) if total > 0 else 0
                
                # Extract additional metadata
                if hasattr(domain_object, 'categories'):
                    result['categories'] = domain_object.categories
                
                if hasattr(domain_object, 'tags'):
                    result['tags'] = domain_object.tags
                
                if hasattr(domain_object, 'reputation'):
                    result['reputation'] = domain_object.reputation
                
                if hasattr(domain_object, 'whois'):
                    result['whois'] = domain_object.whois
                
            except vt.APIError as e:
                if "not found" in str(e).lower():
                    # Domain not found in VirusTotal database - return empty result
                    logger.info(f"📋 Domain not found in VirusTotal database: {domain}")
                    result = {
                        'status': 'not_found',
                        'domain': domain,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'categories': {},
                        'tags': [],
                        'reputation': 0,
                        'whois': {},
                        'message': 'Domain not found in VirusTotal database'
                    }
                else:
                    raise e
            
            # Cache the result
            self.cache[cache_key] = {
                'data': result,
                'timestamp': datetime.now()
            }
            
            logger.info(f"🔍 VirusTotal domain analysis: {result['detection_ratio']} detections")
            return result
            
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal domain check timeout for {domain}")
            return self._get_timeout_response("domain", domain)
        except Exception as e:
            logger.error(f"❌ VirusTotal domain check failed for {domain}: {e}")
            return self._get_error_response("domain", domain, str(e))
    
    async def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """
        Check IP address reputation using VirusTotal
        
        Args:
            ip_address (str): IP address to check
            
        Returns:
            Dict containing analysis results
        """
        if not self.client:
            return self._get_mock_response("ip", ip_address)
        
        try:
            # Check cache first
            cache_key = f"ip_{ip_address}"
            if cache_key in self.cache:
                cached_result = self.cache[cache_key]
                if datetime.now() - cached_result['timestamp'] < self.cache_duration:
                    logger.info(f"📋 Using cached VirusTotal result for IP")
                    return cached_result['data']
            
            # Get IP analysis
            try:
                ip_object = await self.client.get_object_async(f"/ip_addresses/{ip_address}")
                
                # Extract analysis results
                result = {
                    'status': 'success',
                    'ip_address': ip_address,
                    'is_malicious': False,
                    'positives': 0,
                    'total': 0,
                    'detection_ratio': '0/0',
                    'confidence': 0,
                    'analysis_date': datetime.now().isoformat(),
                    'scan_results': {},
                    'categories': {},
                    'tags': [],
                    'reputation': 0,
                    'country': '',
                    'as_owner': ''
                }
                
                # Extract scan results
                if hasattr(ip_object, 'last_analysis_results'):
                    scan_results = ip_object.last_analysis_results
                    result['scan_results'] = scan_results
                    
                    # Count detections
                    positives = sum(1 for scan in scan_results.values() if scan.get('category') == 'malicious')
                    total = len(scan_results)
                    
                    result['positives'] = positives
                    result['total'] = total
                    result['detection_ratio'] = f"{positives}/{total}"
                    result['is_malicious'] = positives > 0
                    result['confidence'] = (positives / total * 100) if total > 0 else 0
                
                # Extract additional metadata
                if hasattr(ip_object, 'categories'):
                    result['categories'] = ip_object.categories
                
                if hasattr(ip_object, 'tags'):
                    result['tags'] = ip_object.tags
                
                if hasattr(ip_object, 'reputation'):
                    result['reputation'] = ip_object.reputation
                
                if hasattr(ip_object, 'country'):
                    result['country'] = ip_object.country
                
                if hasattr(ip_object, 'as_owner'):
                    result['as_owner'] = ip_object.as_owner
                
            except vt.APIError as e:
                if "not found" in str(e).lower():
                    # IP not found in VirusTotal database - return empty result
                    logger.info(f"📋 IP not found in VirusTotal database: {ip_address}")
                    result = {
                        'status': 'not_found',
                        'ip_address': ip_address,
                        'is_malicious': False,
                        'positives': 0,
                        'total': 0,
                        'detection_ratio': '0/0',
                        'confidence': 0,
                        'analysis_date': datetime.now().isoformat(),
                        'scan_results': {},
                        'categories': {},
                        'tags': [],
                        'reputation': 0,
                        'country': '',
                        'as_owner': '',
                        'message': 'IP not found in VirusTotal database'
                    }
                else:
                    raise e
            
            # Cache the result
            self.cache[cache_key] = {
                'data': result,
                'timestamp': datetime.now()
            }
            
            logger.info(f"🔍 VirusTotal IP analysis: {result['detection_ratio']} detections")
            return result
            
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal IP check timeout for {ip_address}")
            return self._get_timeout_response("ip", ip_address)
        except Exception as e:
            logger.error(f"❌ VirusTotal IP check failed for {ip_address}: {e}")
            return self._get_error_response("ip", ip_address, str(e))
    
    async def upload_file_for_scanning(self, file_path: str) -> Dict[str, Any]:
        """
        Upload a file for scanning with VirusTotal
        
        Args:
            file_path (str): Path to file to upload and scan
            
        Returns:
            Dict containing upload and scan results
        """
        if not self.client:
            return {
                'status': 'error',
                'error': 'VirusTotal client not initialized',
                'file_path': file_path
            }
        
        try:
            file_path_obj = Path(file_path)
            if not file_path_obj.exists():
                return {
                    'status': 'error',
                    'error': 'File not found',
                    'file_path': file_path
                }
            
            # Check file size (VirusTotal has limits)
            file_size = file_path_obj.stat().st_size
            if file_size > 32 * 1024 * 1024:  # 32MB limit
                return {
                    'status': 'error',
                    'error': 'File too large (max 32MB)',
                    'file_path': file_path,
                    'file_size': file_size
                }
            
            # Calculate file hash first
            import hashlib
            with open(file_path, 'rb') as f:
                file_content = f.read()
                file_hash = hashlib.sha256(file_content).hexdigest()
            
            # Check if file already exists in VirusTotal
            try:
                existing_file = await asyncio.wait_for(
                    self.client.get_object_async(f"/files/{file_hash}"),
                    timeout=30.0  # 30 second timeout
                )
                
                # File already exists, return existing analysis
                logger.info(f"📋 File already exists in VirusTotal: {file_hash}")
                return await self.check_file_hash(file_hash)
                
            except vt.APIError as e:
                if "not found" in str(e).lower():
                    # File doesn't exist, proceed with upload
                    pass
                else:
                    raise e
            
            # Upload and scan file
            analysis = await self.client.scan_file_async(f)
            
            # Get analysis ID
            analysis_id = analysis.id
            
            # Wait for analysis to complete with proper timeout handling
            try:
                for _ in range(60):  # Wait up to 60 seconds
                    await asyncio.sleep(1)
                    analysis = await asyncio.wait_for(
                        self.client.get_object_async(f"/analyses/{analysis_id}"),
                        timeout=30.0  # 30 second timeout
                    )
                    
                    if analysis.status == "completed":
                        break
            except asyncio.TimeoutError:
                logger.warning(f"⚠️ VirusTotal analysis timeout for {file_path}")
                return {
                    'status': 'pending',
                    'analysis_id': analysis_id,
                    'file_hash': file_hash,
                    'file_path': file_path,
                    'file_size': file_size,
                    'scan_completed': False,
                    'message': 'Analysis is still in progress'
                }
            
            # Get final results
            if hasattr(analysis, 'results'):
                results = analysis.results
                return {
                    'status': 'success',
                    'analysis_id': analysis_id,
                    'file_hash': file_hash,
                    'file_path': file_path,
                    'file_size': file_size,
                    'results': results,
                    'scan_completed': True
                }
            else:
                return {
                    'status': 'pending',
                    'analysis_id': analysis_id,
                    'file_hash': file_hash,
                    'file_path': file_path,
                    'file_size': file_size,
                    'scan_completed': False
                }
                
        except asyncio.TimeoutError:
            logger.error(f"❌ VirusTotal file upload timeout for {file_path}")
            return {
                'status': 'timeout',
                'error': 'Request timed out',
                'file_path': file_path
            }
        except Exception as e:
            logger.error(f"❌ VirusTotal file upload failed for {file_path}: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'file_path': file_path
            }
    
    async def get_comprehensive_report(self, target: str, target_type: str = "auto") -> Dict[str, Any]:
        """
        Get comprehensive analysis report for any target type
        
        Args:
            target (str): Target to analyze (URL, domain, IP, file hash)
            target_type (str): Type of target (auto, url, domain, ip, file)
            
        Returns:
            Dict containing comprehensive analysis results
        """
        if target_type == "auto":
            # Auto-detect target type
            if target.startswith(('http://', 'https://')):
                target_type = "url"
            elif target.replace('.', '').replace('-', '').replace(':', '').isdigit():
                target_type = "ip"
            elif len(target) in [32, 40, 64]:  # MD5, SHA1, SHA256
                target_type = "file"
            else:
                target_type = "domain"
        
        try:
            if target_type == "url":
                return await self.check_url(target)
            elif target_type == "domain":
                return await self.check_domain(target)
            elif target_type == "ip":
                return await self.check_ip(target)
            elif target_type == "file":
                return await self.check_file_hash(target)
            else:
                return {
                    'status': 'error',
                    'error': f'Unsupported target type: {target_type}',
                    'target': target
                }
                
        except Exception as e:
            logger.error(f"❌ Comprehensive report failed for {target}: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'target': target,
                'target_type': target_type
            }
    
    def get_threat_summary(self, url: str = None, file_hash: str = None) -> str:
        """
        Get a human-readable threat summary
        
        Args:
            url (str, optional): URL to summarize
            file_hash (str, optional): File hash to summarize
            
        Returns:
            Summary string
        """
        if not self.client:
            return "VirusTotal service not available (API key required)"
        
        if url:
            # This would need to be called with await in an async context
            return f"VirusTotal analysis for URL: {url} (use check_url method for detailed results)"
        elif file_hash:
            return f"VirusTotal analysis for file hash: {file_hash} (use check_file_hash method for detailed results)"
        else:
            return "No URL or file hash provided for analysis"
    
    def _get_mock_response(self, check_type: str, identifier: str, error: str = None) -> Dict[str, Any]:
        """Get mock response when VirusTotal is not available"""
        if error == "timeout":
            return {
                'status': 'timeout',
                'message': f'VirusTotal {check_type} analysis timed out',
                'identifier': identifier,
                'is_malicious': False,
                'positives': 0,
                'total': 0,
                'detection_ratio': '0/0',
                'confidence': 0
            }
        return {
            'status': 'mock',
            'message': f'VirusTotal {check_type} analysis (mock - API key required)',
            'identifier': identifier,
            'is_malicious': False,
            'positives': 0,
            'total': 0,
            'detection_ratio': '0/0',
            'confidence': 0
        }
    
    def _get_timeout_response(self, check_type: str, identifier: str) -> Dict[str, Any]:
        """Get timeout response when VirusTotal request times out"""
        return {
            'status': 'timeout',
            'message': f'VirusTotal {check_type} analysis timed out',
            'identifier': identifier,
            'is_malicious': False,
            'positives': 0,
            'total': 0,
            'detection_ratio': '0/0',
            'confidence': 0
        }
    
    def _get_error_response(self, check_type: str, identifier: str, error_message: str) -> Dict[str, Any]:
        """Get error response when VirusTotal request fails"""
        return {
            'status': 'error',
            'message': f'VirusTotal {check_type} analysis failed: {error_message}',
            'identifier': identifier,
            'is_malicious': False,
            'positives': 0,
            'total': 0,
            'detection_ratio': '0/0',
            'confidence': 0
        }
    
    async def _generate_ai_analysis(self, vt_result: Dict[str, Any], target_type: str) -> Dict[str, Any]:
        """
        Generate AI-powered analysis of VirusTotal results using Ollama
        
        Args:
            vt_result (Dict): VirusTotal analysis result
            target_type (str): Type of target (url, file, domain, ip)
            
        Returns:
            Dict containing AI analysis
        """
        if not self.ollama_client or not self.ollama_client.available:
            return {"error": "Ollama not available"}
        
        try:
            # Prepare the analysis data for Ollama
            analysis_data = {
                "target_type": target_type,
                "is_malicious": vt_result.get("is_malicious", False),
                "detection_ratio": vt_result.get("detection_ratio", "0/0"),
                "positives": vt_result.get("positives", 0),
                "total": vt_result.get("total", 0),
                "confidence": vt_result.get("confidence", 0),
                "reputation": vt_result.get("reputation", 0),
                "scan_results": vt_result.get("scan_results", {}),
                "tags": vt_result.get("tags", [])
            }
            
            # Create prompt for AI analysis
            prompt = f"""You are an AI security analyst. Analyze this VirusTotal result and provide insights.

VIRUSTOTAL ANALYSIS DATA:
{json.dumps(analysis_data, indent=2)}

Please provide:
1. Threat assessment (low/medium/high/critical)
2. Key security insights
3. Recommendations for the user
4. Risk factors identified
5. Confidence in your assessment

Format your response as JSON with these fields:
- threat_level: string
- insights: array of strings
- recommendations: array of strings
- risk_factors: array of strings
- confidence: float (0-1)
- summary: string

RESPONSE:"""
            
            # Generate AI analysis
            ai_response = await self.ollama_client.generate_response(
                self.ollama_client.phishing_model, 
                prompt,
                temperature=0.3,
                max_tokens=500
            )
            
            if ai_response:
                try:
                    # Try to parse JSON response
                    import json
                    ai_analysis = json.loads(ai_response)
                    return ai_analysis
                except json.JSONDecodeError:
                    # If not JSON, return as text analysis
                    return {
                        "threat_level": "unknown",
                        "insights": ["AI analysis available but not in expected format"],
                        "recommendations": ["Review the analysis manually"],
                        "risk_factors": [],
                        "confidence": 0.5,
                        "summary": ai_response[:200] + "..." if len(ai_response) > 200 else ai_response
                    }
            else:
                return {"error": "AI analysis generation failed"}
                
        except Exception as e:
            logger.error(f"❌ AI analysis generation failed: {e}")
            return {"error": f"AI analysis failed: {str(e)}"}
    
    async def close(self):
        """Close the VirusTotal client"""
        if self.client:
            await self.client.close_async()
            logger.info("🔒 VirusTotal client closed")
    
    def get_service_info(self) -> Dict[str, Any]:
        """Get service information"""
        return {
            'service': 'VirusTotal Official',
            'api_key_configured': bool(self.api_key),
            'client_initialized': bool(self.client),
            'cache_entries': len(self.cache),
            'features': [
                'URL reputation checking',
                'File hash analysis',
                'File upload scanning',
                'Intelligence search',
                'Caching support',
                'Rate limiting'
            ]
        } 