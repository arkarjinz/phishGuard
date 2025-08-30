"""
Smart Analysis Service for PhishGuard Chatbot
Implements conversational flow: local analysis → ask user → comprehensive VirusTotal reports
"""

import re
import logging
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse
import ipaddress

from modules.services.urlhaus_service import URLhausService
from modules.services.virustotal_official_service import VirusTotalOfficialService

logger = logging.getLogger(__name__)

class SmartAnalysisService:
    """
    Smart analysis service that implements conversational flow
    Local analysis first, then offers comprehensive VirusTotal reports
    """
    
    def __init__(self, config):
        self.config = config
        
        # Initialize services
        try:
            self.urlhaus_service = URLhausService(config)
            logger.info("✅ Smart analysis service initialized with URLhaus")
        except Exception as e:
            logger.warning(f"⚠️ URLhaus service not available: {e}")
            self.urlhaus_service = None
        
        try:
            self.vt_service = VirusTotalOfficialService(config)
            logger.info("✅ Smart analysis service initialized with VirusTotal")
        except Exception as e:
            logger.warning(f"⚠️ VirusTotal service not available: {e}")
            self.vt_service = None
    
    async def analyze_user_input(self, user_input: str) -> Dict[str, Any]:
        """
        Analyze user input and determine what type of analysis is needed
        
        Args:
            user_input (str): User's message
            
        Returns:
            Dict containing analysis type and extracted data
        """
        analysis_result = {
            'input_type': 'unknown',
            'extracted_data': None,
            'local_analysis': None,
            'vt_available': bool(self.vt_service),
            'suggestions': []
        }
        
        # Extract URLs
        urls = self._extract_urls(user_input)
        if urls:
            analysis_result['input_type'] = 'url'
            analysis_result['extracted_data'] = urls[0]  # Use first URL
            analysis_result['local_analysis'] = await self._analyze_url_local(urls[0])
            analysis_result['suggestions'].append("🔍 Would you like a comprehensive URL analysis report from 70+ security vendors?")
        
        # Extract file hashes
        hashes = self._extract_hashes(user_input)
        if hashes:
            analysis_result['input_type'] = 'file_hash'
            analysis_result['extracted_data'] = hashes[0]  # Use first hash
            analysis_result['local_analysis'] = await self._analyze_hash_local(hashes[0])
            analysis_result['suggestions'].append("📁 Would you like a comprehensive file analysis report from 70+ antivirus products?")
        
        # Extract domains
        domains = self._extract_domains(user_input)
        if domains:
            analysis_result['input_type'] = 'domain'
            analysis_result['extracted_data'] = domains[0]  # Use first domain
            analysis_result['local_analysis'] = await self._analyze_domain_local(domains[0])
            analysis_result['suggestions'].append("🌐 Would you like a comprehensive domain analysis report from 70+ security vendors?")
        
        # Extract IP addresses
        ips = self._extract_ip_addresses(user_input)
        if ips:
            analysis_result['input_type'] = 'ip_address'
            analysis_result['extracted_data'] = ips[0]  # Use first IP
            analysis_result['local_analysis'] = await self._analyze_ip_local(ips[0])
            analysis_result['suggestions'].append("🌍 Would you like a comprehensive IP address analysis report from 70+ security vendors?")
        
        # Check for file upload keywords
        if self._is_file_upload_request(user_input):
            analysis_result['input_type'] = 'file_upload'
            analysis_result['suggestions'].append("📤 You can upload a file for analysis. Would you like a comprehensive file scan from 70+ antivirus products and 10+ sandboxes?")
        
        return analysis_result
    
    async def get_comprehensive_report(self, input_type: str, data: str) -> Dict[str, Any]:
        """
        Get comprehensive VirusTotal report based on user request
        
        Args:
            input_type (str): Type of analysis (url, file_hash, domain, ip_address, file_upload)
            data (str): The data to analyze
            
        Returns:
            Dict containing comprehensive analysis report
        """
        if not self.vt_service:
            return {
                'status': 'error',
                'error': 'VirusTotal service not available',
                'message': 'Please configure your VirusTotal API key to get comprehensive reports.'
            }
        
        try:
            if input_type == 'url':
                return await self._get_url_comprehensive_report(data)
            elif input_type == 'file_hash':
                return await self._get_file_hash_comprehensive_report(data)
            elif input_type == 'domain':
                return await self._get_domain_comprehensive_report(data)
            elif input_type == 'ip_address':
                return await self._get_ip_comprehensive_report(data)
            elif input_type == 'file_upload':
                return await self._get_file_upload_comprehensive_report(data)
            else:
                return {
                    'status': 'error',
                    'error': 'Unsupported input type',
                    'message': f'Analysis type "{input_type}" is not supported.'
                }
                
        except Exception as e:
            logger.error(f"❌ Comprehensive report failed for {input_type}: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to generate comprehensive report. Please try again.'
            }
    
    def _extract_urls(self, text: str) -> List[str]:
        """Extract URLs from text"""
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return re.findall(url_pattern, text)
    
    def _extract_hashes(self, text: str) -> List[str]:
        """Extract file hashes from text"""
        # MD5, SHA1, SHA256 patterns
        hash_patterns = [
            r'\b[a-fA-F0-9]{32}\b',  # MD5
            r'\b[a-fA-F0-9]{40}\b',  # SHA1
            r'\b[a-fA-F0-9]{64}\b'   # SHA256
        ]
        
        hashes = []
        for pattern in hash_patterns:
            found = re.findall(pattern, text)
            hashes.extend(found)
        
        return hashes
    
    def _extract_domains(self, text: str) -> List[str]:
        """Extract domains from text"""
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, text)
        
        # Filter out common words that might match the pattern
        common_words = {'com', 'org', 'net', 'edu', 'gov', 'mil', 'int'}
        filtered_domains = []
        
        for domain in domains:
            parts = domain.split('.')
            if len(parts) >= 2 and parts[-1] not in common_words:
                filtered_domains.append(domain)
        
        return filtered_domains
    
    def _extract_ip_addresses(self, text: str) -> List[str]:
        """Extract IP addresses from text"""
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, text)
        
        # Validate IP addresses
        valid_ips = []
        for ip in ips:
            try:
                ipaddress.ip_address(ip)
                valid_ips.append(ip)
            except ValueError:
                continue
        
        return valid_ips
    
    def _is_file_upload_request(self, text: str) -> bool:
        """Check if user is requesting file upload"""
        file_keywords = [
            'upload', 'file', 'scan', 'analyze file', 'check file',
            'suspicious file', 'malware', 'virus', 'threat'
        ]
        
        text_lower = text.lower()
        return any(keyword in text_lower for keyword in file_keywords)
    
    async def _analyze_url_local(self, url: str) -> Dict[str, Any]:
        """Perform local URL analysis"""
        local_analysis = {
            'url': url,
            'risk_level': 'unknown',
            'confidence': 0.0,
            'indicators': [],
            'recommendations': []
        }
        
        # Basic URL analysis
        try:
            parsed_url = urlparse(url)
            
            # Check for suspicious patterns
            suspicious_patterns = [
                'login', 'signin', 'verify', 'secure', 'update', 'scan',
                'virus', 'clean', 'fix', 'repair', 'install', 'setup'
            ]
            
            url_lower = url.lower()
            for pattern in suspicious_patterns:
                if pattern in url_lower:
                    local_analysis['indicators'].append(f'Suspicious keyword: {pattern}')
            
            # Check for typosquatting indicators
            if self._check_typosquatting(url):
                local_analysis['indicators'].append('Possible typosquatting detected')
                local_analysis['risk_level'] = 'high'
                local_analysis['confidence'] = 0.7
            
            # URLhaus analysis if available
            if self.urlhaus_service:
                try:
                    urlhaus_result = self.urlhaus_service.query_url(url)
                    if urlhaus_result.get('status') == 'found':
                        local_analysis['indicators'].append('URL found in URLhaus malware database')
                        local_analysis['risk_level'] = 'critical'
                        local_analysis['confidence'] = 0.95
                    elif urlhaus_result.get('status') == 'not_found':
                        local_analysis['confidence'] += 0.1
                except Exception as e:
                    logger.warning(f"URLhaus analysis failed: {e}")
            
            # Set default risk level if not set
            if local_analysis['risk_level'] == 'unknown':
                if len(local_analysis['indicators']) > 0:
                    local_analysis['risk_level'] = 'medium'
                    local_analysis['confidence'] = 0.5
                else:
                    local_analysis['risk_level'] = 'low'
                    local_analysis['confidence'] = 0.3
            
        except Exception as e:
            logger.error(f"Local URL analysis failed: {e}")
            local_analysis['risk_level'] = 'unknown'
            local_analysis['confidence'] = 0.0
        
        return local_analysis
    
    async def _analyze_hash_local(self, file_hash: str) -> Dict[str, Any]:
        """Perform local file hash analysis"""
        local_analysis = {
            'hash': file_hash,
            'hash_type': 'unknown',
            'risk_level': 'unknown',
            'confidence': 0.0,
            'indicators': [],
            'recommendations': []
        }
        
        # Determine hash type
        if len(file_hash) == 32:
            local_analysis['hash_type'] = 'MD5'
        elif len(file_hash) == 40:
            local_analysis['hash_type'] = 'SHA1'
        elif len(file_hash) == 64:
            local_analysis['hash_type'] = 'SHA256'
        
        # Basic hash analysis
        if local_analysis['hash_type'] != 'unknown':
            local_analysis['confidence'] = 0.2
            local_analysis['risk_level'] = 'low'
            local_analysis['recommendations'].append('Hash format appears valid')
        
        return local_analysis
    
    async def _analyze_domain_local(self, domain: str) -> Dict[str, Any]:
        """Perform local domain analysis"""
        local_analysis = {
            'domain': domain,
            'risk_level': 'unknown',
            'confidence': 0.0,
            'indicators': [],
            'recommendations': []
        }
        
        # Basic domain analysis
        domain_lower = domain.lower()
        
        # Check for suspicious patterns
        suspicious_patterns = [
            'login', 'signin', 'verify', 'secure', 'update', 'scan',
            'virus', 'clean', 'fix', 'repair', 'install', 'setup'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in domain_lower:
                local_analysis['indicators'].append(f'Suspicious keyword: {pattern}')
        
        # Check for typosquatting
        if self._check_typosquatting(domain):
            local_analysis['indicators'].append('Possible typosquatting detected')
            local_analysis['risk_level'] = 'high'
            local_analysis['confidence'] = 0.7
        
        # Set default risk level
        if local_analysis['risk_level'] == 'unknown':
            if len(local_analysis['indicators']) > 0:
                local_analysis['risk_level'] = 'medium'
                local_analysis['confidence'] = 0.5
            else:
                local_analysis['risk_level'] = 'low'
                local_analysis['confidence'] = 0.3
        
        return local_analysis
    
    async def _analyze_ip_local(self, ip: str) -> Dict[str, Any]:
        """Perform local IP address analysis"""
        local_analysis = {
            'ip': ip,
            'risk_level': 'unknown',
            'confidence': 0.0,
            'indicators': [],
            'recommendations': []
        }
        
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            # Check for private IP ranges
            if ip_obj.is_private:
                local_analysis['indicators'].append('Private IP address')
                local_analysis['risk_level'] = 'low'
                local_analysis['confidence'] = 0.3
            else:
                local_analysis['risk_level'] = 'medium'
                local_analysis['confidence'] = 0.4
                local_analysis['recommendations'].append('Public IP address - external analysis recommended')
        
        except Exception as e:
            logger.error(f"IP analysis failed: {e}")
            local_analysis['risk_level'] = 'unknown'
            local_analysis['confidence'] = 0.0
        
        return local_analysis
    
    def _check_typosquatting(self, text: str) -> bool:
        """Check for potential typosquatting"""
        # Common typosquatting patterns
        typosquatting_patterns = [
            ('google', ['goog1e', 'goog1e', 'g00gle', 'g0ogle']),
            ('microsoft', ['micros0ft', 'm1crosoft', 'microsft']),
            ('paypal', ['paypa1', 'paypa1', 'paypai']),
            ('amazon', ['amaz0n', 'amaz0n', 'amazn']),
            ('apple', ['app1e', 'app1e', 'appie']),
            ('facebook', ['faceb00k', 'faceb0ok', 'facebok']),
            ('twitter', ['tw1tter', 'tw1tter', 'twtter']),
            ('linkedin', ['1inkedin', '1inkedin', 'linkdin']),
            ('netflix', ['netf1ix', 'netf1ix', 'netfix']),
            ('spotify', ['spot1fy', 'spot1fy', 'spotfy'])
        ]
        
        text_lower = text.lower()
        for legitimate, variations in typosquatting_patterns:
            if legitimate in text_lower:
                for variation in variations:
                    if variation in text_lower:
                        return True
        
        return False
    
    async def _get_url_comprehensive_report(self, url: str) -> Dict[str, Any]:
        """Get comprehensive URL analysis report from VirusTotal"""
        try:
            result = await self.vt_service.check_url(url)
            
            if result.get('status') == 'success':
                return {
                    'status': 'success',
                    'type': 'url_analysis',
                    'url': url,
                    'report': {
                        'title': f'Comprehensive URL Analysis Report for {url}',
                        'summary': f"Analysis by 70+ antivirus products and security tools",
                        'detection_ratio': result.get('detection_ratio', 'N/A'),
                        'is_malicious': result.get('is_malicious', False),
                        'confidence': result.get('confidence', 0),
                        'reputation': result.get('reputation', 0),
                        'tags': result.get('tags', []),
                        'categories': result.get('categories', {}),
                        'last_analysis_stats': result.get('last_analysis_stats', {}),
                        'scan_results': result.get('scan_results', {})
                    },
                    'recommendations': self._generate_url_recommendations(result)
                }
            else:
                return {
                    'status': 'error',
                    'error': result.get('error', 'Unknown error'),
                    'message': 'Failed to get URL analysis report'
                }
                
        except Exception as e:
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to get comprehensive URL report'
            }
    
    async def _get_file_hash_comprehensive_report(self, file_hash: str) -> Dict[str, Any]:
        """Get comprehensive file hash analysis report from VirusTotal"""
        try:
            result = await self.vt_service.check_file_hash(file_hash)
            
            if result.get('status') == 'success':
                return {
                    'status': 'success',
                    'type': 'file_analysis',
                    'hash': file_hash,
                    'report': {
                        'title': f'Comprehensive File Analysis Report for {file_hash}',
                        'summary': f"Analysis by 70+ antivirus products, 10+ sandboxes, and security tools",
                        'detection_ratio': result.get('detection_ratio', 'N/A'),
                        'is_malicious': result.get('is_malicious', False),
                        'confidence': result.get('confidence', 0),
                        'file_type': result.get('file_type', 'Unknown'),
                        'file_size': result.get('file_size', 0),
                        'tags': result.get('tags', []),
                        'last_analysis_stats': result.get('last_analysis_stats', {}),
                        'scan_results': result.get('scan_results', {})
                    },
                    'recommendations': self._generate_file_recommendations(result)
                }
            else:
                return {
                    'status': 'error',
                    'error': result.get('error', 'Unknown error'),
                    'message': 'Failed to get file analysis report'
                }
                
        except Exception as e:
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to get comprehensive file report'
            }
    
    async def _get_domain_comprehensive_report(self, domain: str) -> Dict[str, Any]:
        """Get comprehensive domain analysis report from VirusTotal"""
        try:
            # For domain analysis, we'll use the domain as a URL
            url = f"https://{domain}"
            result = await self.vt_service.check_url(url)
            
            if result.get('status') == 'success':
                return {
                    'status': 'success',
                    'type': 'domain_analysis',
                    'domain': domain,
                    'report': {
                        'title': f'Comprehensive Domain Analysis Report for {domain}',
                        'summary': f"Analysis by 70+ antivirus products and security tools",
                        'detection_ratio': result.get('detection_ratio', 'N/A'),
                        'is_malicious': result.get('is_malicious', False),
                        'confidence': result.get('confidence', 0),
                        'reputation': result.get('reputation', 0),
                        'tags': result.get('tags', []),
                        'categories': result.get('categories', {}),
                        'last_analysis_stats': result.get('last_analysis_stats', {}),
                        'scan_results': result.get('scan_results', {})
                    },
                    'recommendations': self._generate_domain_recommendations(result)
                }
            else:
                return {
                    'status': 'error',
                    'error': result.get('error', 'Unknown error'),
                    'message': 'Failed to get domain analysis report'
                }
                
        except Exception as e:
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to get comprehensive domain report'
            }
    
    async def _get_ip_comprehensive_report(self, ip: str) -> Dict[str, Any]:
        """Get comprehensive IP address analysis report from VirusTotal"""
        try:
            # For IP analysis, we'll use the IP as a URL
            url = f"http://{ip}"
            result = await self.vt_service.check_url(url)
            
            if result.get('status') == 'success':
                return {
                    'status': 'success',
                    'type': 'ip_analysis',
                    'ip': ip,
                    'report': {
                        'title': f'Comprehensive IP Address Analysis Report for {ip}',
                        'summary': f"Analysis by 70+ antivirus products and security tools",
                        'detection_ratio': result.get('detection_ratio', 'N/A'),
                        'is_malicious': result.get('is_malicious', False),
                        'confidence': result.get('confidence', 0),
                        'reputation': result.get('reputation', 0),
                        'tags': result.get('tags', []),
                        'categories': result.get('categories', {}),
                        'last_analysis_stats': result.get('last_analysis_stats', {}),
                        'scan_results': result.get('scan_results', {})
                    },
                    'recommendations': self._generate_ip_recommendations(result)
                }
            else:
                return {
                    'status': 'error',
                    'error': result.get('error', 'Unknown error'),
                    'message': 'Failed to get IP analysis report'
                }
                
        except Exception as e:
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to get comprehensive IP report'
            }
    
    async def _get_file_upload_comprehensive_report(self, file_path: str) -> Dict[str, Any]:
        """Get comprehensive file upload analysis report from VirusTotal"""
        try:
            result = await self.vt_service.scan_file(file_path)
            
            if result.get('status') == 'success':
                return {
                    'status': 'success',
                    'type': 'file_upload_analysis',
                    'file_path': file_path,
                    'report': {
                        'title': f'Comprehensive File Upload Analysis Report',
                        'summary': f"Analysis by 70+ antivirus products, 10+ sandboxes, and security tools",
                        'analysis_id': result.get('analysis_id'),
                        'results': result.get('results', {}),
                        'file_size': result.get('file_size', 0)
                    },
                    'recommendations': self._generate_upload_recommendations(result)
                }
            else:
                return {
                    'status': 'error',
                    'error': result.get('error', 'Unknown error'),
                    'message': 'Failed to get file upload analysis report'
                }
                
        except Exception as e:
            return {
                'status': 'error',
                'error': str(e),
                'message': 'Failed to get comprehensive file upload report'
            }
    
    def _generate_url_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on URL analysis"""
        recommendations = []
        
        if result.get('is_malicious'):
            detection_ratio = result.get('detection_ratio', 'N/A')
            recommendations.append(f"🚨 CRITICAL: URL detected as malicious by {detection_ratio} security vendors")
            recommendations.append("🛡️ Do not visit this URL")
            recommendations.append("📞 Report to your IT department immediately")
        else:
            recommendations.append("✅ URL appears safe based on comprehensive analysis")
            recommendations.append("🔍 Still verify legitimacy before entering sensitive information")
        
        return recommendations
    
    def _generate_file_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on file analysis"""
        recommendations = []
        
        if result.get('is_malicious'):
            detection_ratio = result.get('detection_ratio', 'N/A')
            recommendations.append(f"🚨 CRITICAL: File detected as malicious by {detection_ratio} antivirus products")
            recommendations.append("🛡️ Do not open or execute this file")
            recommendations.append("📞 Report to your IT department immediately")
        else:
            recommendations.append("✅ File appears safe based on comprehensive analysis")
            recommendations.append("🔍 Still exercise caution when opening files from unknown sources")
        
        return recommendations
    
    def _generate_domain_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on domain analysis"""
        recommendations = []
        
        if result.get('is_malicious'):
            detection_ratio = result.get('detection_ratio', 'N/A')
            recommendations.append(f"🚨 CRITICAL: Domain detected as malicious by {detection_ratio} security vendors")
            recommendations.append("🛡️ Do not visit websites on this domain")
            recommendations.append("📞 Report to your IT department immediately")
        else:
            recommendations.append("✅ Domain appears safe based on comprehensive analysis")
            recommendations.append("🔍 Still verify website legitimacy before entering sensitive information")
        
        return recommendations
    
    def _generate_ip_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on IP analysis"""
        recommendations = []
        
        if result.get('is_malicious'):
            detection_ratio = result.get('detection_ratio', 'N/A')
            recommendations.append(f"🚨 CRITICAL: IP address detected as malicious by {detection_ratio} security vendors")
            recommendations.append("🛡️ Block this IP address in your firewall")
            recommendations.append("📞 Report to your IT department immediately")
        else:
            recommendations.append("✅ IP address appears safe based on comprehensive analysis")
            recommendations.append("🔍 Monitor for any suspicious activity from this IP")
        
        return recommendations
    
    def _generate_upload_recommendations(self, result: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on file upload analysis"""
        recommendations = []
        
        if result.get('status') == 'success':
            recommendations.append("✅ File analysis completed successfully")
            recommendations.append("🔍 Review the detailed scan results below")
            recommendations.append("🛡️ Follow security best practices when handling files")
        else:
            recommendations.append("⚠️ File analysis encountered issues")
            recommendations.append("🔍 Try uploading the file again or contact support")
        
        return recommendations 