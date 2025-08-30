"""
Firewall Service for PhishGuard
Provides input validation, threat detection, and request filtering
"""

import re
import ipaddress
import logging
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timedelta
import hashlib
import json
from urllib.parse import urlparse
import time
import os

logger = logging.getLogger(__name__)

class FirewallService:
    """
    Advanced firewall service for PhishGuard
    Provides input validation, threat detection, and request filtering
    """
    
    def __init__(self, config):
        self.config = config
        
        # Threat patterns
        self.suspicious_patterns = {
            'sql_injection': [
                r"(\b(union|select|insert|update|delete|drop|create|alter)\b)",
                r"(--|\/\*|\*\/)",
                r"(\b(exec|execute|xp_|sp_)\b)",
                r"(\b(script|javascript|vbscript|onload|onerror)\b)",
                r"(\b(union|select|insert|update|delete|drop|create|alter)\b)",
            ],
            'xss_attack': [
                r"<script[^>]*>.*?</script>",
                r"javascript:",
                r"on\w+\s*=",
                r"<iframe[^>]*>",
                r"<object[^>]*>",
                r"<embed[^>]*>",
            ],
            'path_traversal': [
                r"\.\.\/",
                r"\.\.\\",
                r"\/etc\/passwd",
                r"\/windows\/system32",
                r"c:\\windows",
            ],
            'command_injection': [
                r"(\b(cmd|command|exec|system|eval|subprocess)\b)",
                r"(\||&|;|\$\(|`.*`|>|<)",
                r"(\b(ping|nslookup|whois|traceroute)\b)",
            ],
            'file_inclusion': [
                r"(\b(include|require|include_once|require_once)\b)",
                r"(\b(file_get_contents|file_put_contents|fopen|fwrite)\b)",
            ]
        }
        
        # IP blacklist/whitelist
        self.ip_blacklist = set()
        self.ip_whitelist = set()
        
        # Request tracking for rate limiting and threat detection
        self.request_history = {}
        self.threat_history = {}
        
        # Threat thresholds
        self.threat_thresholds = {
            'max_requests_per_minute': 100,
            'max_failed_attempts': 10,
            'max_suspicious_patterns': 5,
            'max_file_size_mb': 50,
            'max_url_length': 2048,
            'max_parameter_length': 1024
        }
        
        # Load IP lists
        self._load_ip_lists()
        
        logger.info("🛡️ Firewall service initialized")
    
    def _load_ip_lists(self):
        """Load IP blacklist and whitelist from configuration"""
        try:
            # Load from environment variables
            blacklist_ips = os.getenv('FIREWALL_BLACKLIST_IPS', '').split(',')
            whitelist_ips = os.getenv('FIREWALL_WHITELIST_IPS', '').split(',')
            
            for ip in blacklist_ips:
                if ip.strip():
                    self.ip_blacklist.add(ip.strip())
            
            for ip in whitelist_ips:
                if ip.strip():
                    self.ip_whitelist.add(ip.strip())
            
            logger.info(f"📋 Loaded {len(self.ip_blacklist)} blacklisted IPs")
            logger.info(f"📋 Loaded {len(self.ip_whitelist)} whitelisted IPs")
            
        except Exception as e:
            logger.error(f"❌ Failed to load IP lists: {e}")
    
    def validate_request(self, request_data: Dict[str, Any], client_ip: str) -> Tuple[bool, Dict[str, Any]]:
        """
        Validate incoming request for security threats
        
        Args:
            request_data: Request data to validate
            client_ip: Client IP address
            
        Returns:
            Tuple of (is_valid, validation_result)
        """
        try:
            validation_result = {
                'is_valid': True,
                'threats_detected': [],
                'warnings': [],
                'risk_score': 0,
                'recommendations': []
            }
            
            # Check IP address
            ip_check = self._check_ip_address(client_ip)
            if not ip_check['is_allowed']:
                validation_result['is_valid'] = False
                validation_result['threats_detected'].append(f"IP blocked: {ip_check['reason']}")
                validation_result['risk_score'] += 100
            
            # Check rate limiting
            rate_check = self._check_rate_limit(client_ip)
            if not rate_check['is_allowed']:
                validation_result['is_valid'] = False
                validation_result['threats_detected'].append(f"Rate limit exceeded: {rate_check['reason']}")
                validation_result['risk_score'] += 50
            
            # Validate input data
            input_validation = self._validate_input_data(request_data)
            validation_result['threats_detected'].extend(input_validation['threats'])
            validation_result['warnings'].extend(input_validation['warnings'])
            validation_result['risk_score'] += input_validation['risk_score']
            
            if input_validation['threats']:
                validation_result['is_valid'] = False
            
            # Check for suspicious patterns
            pattern_check = self._check_suspicious_patterns(request_data)
            validation_result['threats_detected'].extend(pattern_check['threats'])
            validation_result['risk_score'] += pattern_check['risk_score']
            
            if pattern_check['threats']:
                validation_result['is_valid'] = False
            
            # Generate recommendations
            validation_result['recommendations'] = self._generate_security_recommendations(validation_result)
            
            # Log threat if detected
            if validation_result['threats_detected']:
                self._log_threat(client_ip, validation_result)
            
            return validation_result['is_valid'], validation_result
            
        except Exception as e:
            logger.error(f"❌ Request validation failed: {e}")
            return False, {
                'is_valid': False,
                'threats_detected': ['Validation error'],
                'warnings': [],
                'risk_score': 100,
                'recommendations': ['Contact administrator']
            }
    
    def _check_ip_address(self, client_ip: str) -> Dict[str, Any]:
        """Check if IP address is allowed"""
        try:
            # Check whitelist first
            if self.ip_whitelist and client_ip in self.ip_whitelist:
                return {'is_allowed': True, 'reason': 'IP whitelisted'}
            
            # Check blacklist
            if client_ip in self.ip_blacklist:
                return {'is_allowed': False, 'reason': 'IP blacklisted'}
            
            # Check if it's a private IP (allow by default)
            try:
                ip = ipaddress.ip_address(client_ip)
                if ip.is_private:
                    return {'is_allowed': True, 'reason': 'Private IP'}
            except:
                pass
            
            # Check for suspicious IP patterns
            if self._is_suspicious_ip(client_ip):
                return {'is_allowed': False, 'reason': 'Suspicious IP pattern'}
            
            return {'is_allowed': True, 'reason': 'IP allowed'}
            
        except Exception as e:
            logger.error(f"❌ IP check failed: {e}")
            return {'is_allowed': False, 'reason': 'IP check error'}
    
    def _check_rate_limit(self, client_ip: str) -> Dict[str, Any]:
        """Check rate limiting for client IP"""
        try:
            current_time = time.time()
            minute_ago = current_time - 60
            
            # Initialize request history for IP
            if client_ip not in self.request_history:
                self.request_history[client_ip] = []
            
            # Remove old requests
            self.request_history[client_ip] = [
                req_time for req_time in self.request_history[client_ip]
                if req_time > minute_ago
            ]
            
            # Check current request count
            request_count = len(self.request_history[client_ip])
            
            if request_count >= self.threat_thresholds['max_requests_per_minute']:
                return {
                    'is_allowed': False,
                    'reason': f'Rate limit exceeded ({request_count} requests/min)'
                }
            
            # Add current request
            self.request_history[client_ip].append(current_time)
            
            return {'is_allowed': True, 'reason': f'{request_count} requests/min'}
            
        except Exception as e:
            logger.error(f"❌ Rate limit check failed: {e}")
            return {'is_allowed': True, 'reason': 'Rate limit check error'}
    
    def _validate_input_data(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Validate input data for security issues"""
        try:
            threats = []
            warnings = []
            risk_score = 0
            
            # Convert request data to string for pattern matching
            data_str = json.dumps(request_data, default=str)
            
            # Check data size
            data_size = len(data_str.encode('utf-8'))
            if data_size > self.threat_thresholds['max_parameter_length'] * 1024:
                threats.append(f"Data too large: {data_size} bytes")
                risk_score += 30
            
            # Check for null bytes
            if '\x00' in data_str:
                threats.append("Null bytes detected")
                risk_score += 50
            
            # Check for control characters
            control_chars = re.findall(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', data_str)
            if control_chars:
                warnings.append(f"Control characters detected: {len(control_chars)}")
                risk_score += 10
            
            # Check for overly long strings
            for key, value in request_data.items():
                if isinstance(value, str) and len(value) > 1000:
                    warnings.append(f"Long string in field '{key}': {len(value)} chars")
                    risk_score += 5
            
            return {
                'threats': threats,
                'warnings': warnings,
                'risk_score': risk_score
            }
            
        except Exception as e:
            logger.error(f"❌ Input validation failed: {e}")
            return {
                'threats': ['Input validation error'],
                'warnings': [],
                'risk_score': 20
            }
    
    def _check_suspicious_patterns(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Check for suspicious patterns in request data"""
        try:
            threats = []
            risk_score = 0
            
            # Convert request data to string for pattern matching
            data_str = json.dumps(request_data, default=str).lower()
            
            # Check each threat pattern category
            for category, patterns in self.suspicious_patterns.items():
                for pattern in patterns:
                    matches = re.findall(pattern, data_str, re.IGNORECASE)
                    if matches:
                        threats.append(f"{category.replace('_', ' ').title()}: {len(matches)} matches")
                        risk_score += 20 * len(matches)
            
            # Check for URL-based threats
            url_threats = self._check_url_threats(request_data)
            threats.extend(url_threats['threats'])
            risk_score += url_threats['risk_score']
            
            return {
                'threats': threats,
                'risk_score': risk_score
            }
            
        except Exception as e:
            logger.error(f"❌ Pattern check failed: {e}")
            return {
                'threats': ['Pattern check error'],
                'risk_score': 10
            }
    
    def _check_url_threats(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Check for URL-based threats"""
        try:
            threats = []
            risk_score = 0
            
            # Extract URLs from request data
            urls = self._extract_urls(request_data)
            
            for url in urls:
                # Check URL length
                if len(url) > self.threat_thresholds['max_url_length']:
                    threats.append(f"URL too long: {len(url)} chars")
                    risk_score += 15
                
                # Check for suspicious URL patterns
                parsed_url = urlparse(url)
                
                # Check for suspicious domains
                if self._is_suspicious_domain(parsed_url.netloc):
                    threats.append(f"Suspicious domain: {parsed_url.netloc}")
                    risk_score += 25
                
                # Check for suspicious paths
                if self._is_suspicious_path(parsed_url.path):
                    threats.append(f"Suspicious path: {parsed_url.path}")
                    risk_score += 20
                
                # Check for suspicious query parameters
                if self._is_suspicious_query(parsed_url.query):
                    threats.append(f"Suspicious query: {parsed_url.query}")
                    risk_score += 15
            
            return {
                'threats': threats,
                'risk_score': risk_score
            }
            
        except Exception as e:
            logger.error(f"❌ URL threat check failed: {e}")
            return {
                'threats': ['URL threat check error'],
                'risk_score': 5
            }
    
    def _extract_urls(self, data: Any) -> List[str]:
        """Extract URLs from data structure"""
        urls = []
        
        if isinstance(data, str):
            # Simple URL extraction from string
            url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
            urls.extend(re.findall(url_pattern, data))
        elif isinstance(data, dict):
            for key, value in data.items():
                urls.extend(self._extract_urls(value))
        elif isinstance(data, list):
            for item in data:
                urls.extend(self._extract_urls(item))
        
        return urls
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check if domain is suspicious"""
        suspicious_domains = [
            'malware.com', 'phishing.com', 'scam.com', 'fake.com',
            'suspicious.com', 'malicious.com', 'evil.com', 'bad.com'
        ]
        
        domain_lower = domain.lower()
        return any(susp in domain_lower for susp in suspicious_domains)
    
    def _is_suspicious_path(self, path: str) -> bool:
        """Check if URL path is suspicious"""
        suspicious_paths = [
            '/admin', '/wp-admin', '/phpmyadmin', '/config',
            '/backup', '/db', '/database', '/shell', '/cmd'
        ]
        
        path_lower = path.lower()
        return any(susp in path_lower for susp in suspicious_paths)
    
    def _is_suspicious_query(self, query: str) -> bool:
        """Check if URL query is suspicious"""
        suspicious_params = [
            'cmd', 'exec', 'system', 'eval', 'script',
            'javascript', 'vbscript', 'onload', 'onerror'
        ]
        
        query_lower = query.lower()
        return any(param in query_lower for param in suspicious_params)
    
    def _is_suspicious_ip(self, ip: str) -> bool:
        """Check if IP address is suspicious"""
        # Check for known malicious IP ranges
        suspicious_ranges = [
            '192.168.1.100',  # Example suspicious IP
            '10.0.0.1',       # Example suspicious IP
        ]
        
        return ip in suspicious_ranges
    
    def _generate_security_recommendations(self, validation_result: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on validation results"""
        recommendations = []
        
        if validation_result['risk_score'] > 50:
            recommendations.append("High risk detected - consider blocking request")
        
        if validation_result['threats_detected']:
            recommendations.append("Review and sanitize input data")
        
        if validation_result['warnings']:
            recommendations.append("Monitor for suspicious activity")
        
        if validation_result['risk_score'] > 20:
            recommendations.append("Enable additional logging for this client")
        
        return recommendations
    
    def _log_threat(self, client_ip: str, validation_result: Dict[str, Any]):
        """Log security threat"""
        try:
            threat_entry = {
                'timestamp': datetime.now().isoformat(),
                'client_ip': client_ip,
                'threats': validation_result['threats_detected'],
                'risk_score': validation_result['risk_score'],
                'warnings': validation_result['warnings']
            }
            
            # Store in threat history
            if client_ip not in self.threat_history:
                self.threat_history[client_ip] = []
            
            self.threat_history[client_ip].append(threat_entry)
            
            # Keep only last 100 threats per IP
            if len(self.threat_history[client_ip]) > 100:
                self.threat_history[client_ip] = self.threat_history[client_ip][-100:]
            
            logger.warning(f"🚨 Security threat from {client_ip}: {validation_result['threats_detected']}")
            
        except Exception as e:
            logger.error(f"❌ Failed to log threat: {e}")
    
    def add_ip_to_blacklist(self, ip: str) -> bool:
        """Add IP to blacklist"""
        try:
            self.ip_blacklist.add(ip)
            logger.info(f"🚫 Added {ip} to blacklist")
            return True
        except Exception as e:
            logger.error(f"❌ Failed to add IP to blacklist: {e}")
            return False
    
    def add_ip_to_whitelist(self, ip: str) -> bool:
        """Add IP to whitelist"""
        try:
            self.ip_whitelist.add(ip)
            logger.info(f"✅ Added {ip} to whitelist")
            return True
        except Exception as e:
            logger.error(f"❌ Failed to add IP to whitelist: {e}")
            return False
    
    def get_threat_statistics(self) -> Dict[str, Any]:
        """Get threat statistics"""
        try:
            total_threats = sum(len(threats) for threats in self.threat_history.values())
            unique_ips = len(self.threat_history)
            
            return {
                'total_threats': total_threats,
                'unique_ips': unique_ips,
                'blacklisted_ips': len(self.ip_blacklist),
                'whitelisted_ips': len(self.ip_whitelist),
                'active_connections': len(self.request_history)
            }
        except Exception as e:
            logger.error(f"❌ Failed to get threat statistics: {e}")
            return {} 