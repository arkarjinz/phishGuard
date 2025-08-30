"""
Enhanced Email Analyzer with Ollama Integration
Combines traditional email analysis with AI-powered insights
"""

import re
import dns.resolver
import logging
from typing import Dict, Any, List, Optional
from email.parser import Parser
from email import policy
import hashlib
import time
import asyncio

logger = logging.getLogger(__name__)

class EnhancedEmailAnalyzer:
    """Enhanced email analysis with Ollama AI integration"""
    
    def __init__(self, ollama_integration=None):
        self.ollama_integration = ollama_integration
        self.suspicious_headers = [
            'x-priority', 'x-msmail-priority', 'x-mailer', 'x-sender',
            'x-authentication-warning', 'x-originating-ip'
        ]
        
        self.suspicious_patterns = [
            r'urgent.*action.*required',
            r'account.*suspended',
            r'verify.*account',
            r'password.*expired',
            r'security.*alert',
            r'login.*attempt',
            r'payment.*overdue',
            r'free.*gift',
            r'claim.*prize',
            r'lottery.*winner'
        ]
        
        self.trusted_domains = [
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'paypal.com', 'ebay.com', 'facebook.com', 'twitter.com'
        ]
    
    async def analyze_email_comprehensive(self, email_content: str, email_headers: str = None) -> Dict[str, Any]:
        """Comprehensive email analysis with AI integration"""
        try:
            # Traditional analysis
            traditional_analysis = await self._perform_traditional_analysis(email_content, email_headers)
            
            # AI-powered analysis (if Ollama is available)
            ai_analysis = {}
            if self.ollama_integration and self.ollama_integration.available:
                try:
                    ai_analysis = await self.ollama_integration.analyze_email_with_ai(email_content, email_headers)
                    logger.info("✅ AI email analysis completed")
                except Exception as e:
                    logger.warning(f"⚠️ AI analysis failed: {e}")
            
            # Combine results
            combined_result = self._combine_analysis_results(traditional_analysis, ai_analysis)
            
            return combined_result
            
        except Exception as e:
            logger.error(f"Comprehensive email analysis failed: {e}")
            return {
                "is_suspicious": True,
                "threat_level": "unknown",
                "confidence": 0.0,
                "warnings": ["Analysis error"],
                "detection_methods": ["error_fallback"],
                "analysis_time": time.time()
            }
    
    async def analyze_email(self, email_content: str, email_headers: str = None) -> Dict[str, Any]:
        """Alias for analyze_email_comprehensive for compatibility"""
        return await self.analyze_email_comprehensive(email_content, email_headers)
    
    async def _perform_traditional_analysis(self, email_content: str, email_headers: str = None) -> Dict[str, Any]:
        """Perform traditional email analysis"""
        analysis_result = {
            "is_suspicious": False,
            "threat_level": "low",
            "confidence": 0.0,
            "warnings": [],
            "detection_methods": [],
            "header_analysis": {},
            "sender_verification": {},
            "content_analysis": {},
            "analysis_time": time.time()
        }
        
        # Parse email headers
        if email_headers:
            header_analysis = self._analyze_headers(email_headers)
            analysis_result["header_analysis"] = header_analysis
            
            if header_analysis.get("suspicious_indicators"):
                analysis_result["is_suspicious"] = True
                analysis_result["threat_level"] = "medium"
                analysis_result["warnings"].extend(header_analysis["suspicious_indicators"])
                analysis_result["detection_methods"].append("header_analysis")
        
        # Analyze email content
        content_analysis = self._analyze_content(email_content)
        analysis_result["content_analysis"] = content_analysis
        
        if content_analysis.get("suspicious_patterns"):
            analysis_result["is_suspicious"] = True
            analysis_result["threat_level"] = max(analysis_result["threat_level"], "medium")
            analysis_result["warnings"].extend(content_analysis["suspicious_patterns"])
            analysis_result["detection_methods"].append("content_analysis")
        
        # Verify sender
        sender_info = self._extract_sender_info(email_headers or email_content)
        if sender_info:
            sender_verification = await self._verify_sender(sender_info)
            analysis_result["sender_verification"] = sender_verification
            
            if sender_verification.get("verification_failed"):
                analysis_result["is_suspicious"] = True
                analysis_result["threat_level"] = "high"
                analysis_result["warnings"].append("Sender verification failed")
                analysis_result["detection_methods"].append("sender_verification")
        
        # Calculate confidence
        analysis_result["confidence"] = self._calculate_confidence(analysis_result)
        
        return analysis_result
    
    def _combine_analysis_results(self, traditional: Dict[str, Any], ai: Dict[str, Any]) -> Dict[str, Any]:
        """Combine traditional and AI analysis results"""
        combined = traditional.copy()
        
        # Add AI analysis if available
        if ai and not ai.get("error"):
            combined["ai_analysis"] = ai.get("ai_analysis", {})
            combined["ai_confidence"] = ai.get("ai_confidence", 0.0)
            combined["ai_recommendations"] = ai.get("ai_recommendations", [])
            combined["ai_explanation"] = ai.get("ai_explanation", "")
            
            # Enhance confidence with AI insights
            if ai.get("ai_confidence", 0) > 0.7:
                combined["confidence"] = min(combined["confidence"] + 0.1, 0.95)
            
            # Add AI warnings
            ai_analysis = ai.get("ai_analysis", {})
            if ai_analysis.get("indicators"):
                combined["warnings"].extend(ai_analysis["indicators"])
            
            # Update threat level based on AI analysis
            ai_threat_level = ai_analysis.get("threat_level", "low")
            combined["threat_level"] = self._get_higher_threat_level(
                combined["threat_level"], ai_threat_level
            )
            
            combined["detection_methods"].append("ai_analysis")
        
        return combined
    
    def _get_higher_threat_level(self, level1: str, level2: str) -> str:
        """Get the higher threat level between two levels"""
        threat_hierarchy = ["low", "medium", "high", "critical"]
        try:
            index1 = threat_hierarchy.index(level1.lower())
            index2 = threat_hierarchy.index(level2.lower())
            return threat_hierarchy[max(index1, index2)]
        except ValueError:
            return "unknown"
    
    def _analyze_headers(self, headers: str) -> Dict[str, Any]:
        """Analyze email headers for suspicious indicators"""
        result = {
            "suspicious_indicators": [],
            "header_anomalies": [],
            "spf_status": "unknown",
            "dkim_status": "unknown",
            "dmarc_status": "unknown"
        }
        
        try:
            # Parse headers
            email_message = Parser(policy=policy.default).parsestr(headers)
            
            # Check for suspicious headers
            for header_name in self.suspicious_headers:
                if header_name in email_message:
                    result["suspicious_indicators"].append(f"Suspicious header: {header_name}")
            
            # Check SPF, DKIM, DMARC
            if 'received-spf' in email_message:
                spf_result = email_message['received-spf']
                if 'pass' in spf_result.lower():
                    result["spf_status"] = "pass"
                elif 'fail' in spf_result.lower():
                    result["spf_status"] = "fail"
                    result["suspicious_indicators"].append("SPF check failed")
            
            if 'dkim-signature' in email_message:
                result["dkim_status"] = "present"
            
            if 'authentication-results' in email_message:
                auth_results = email_message['authentication-results']
                if 'dmarc=pass' in auth_results.lower():
                    result["dmarc_status"] = "pass"
                elif 'dmarc=fail' in auth_results.lower():
                    result["dmarc_status"] = "fail"
                    result["suspicious_indicators"].append("DMARC check failed")
            
            # Check for header anomalies
            if 'from' in email_message and 'reply-to' in email_message:
                if email_message['from'] != email_message['reply-to']:
                    result["header_anomalies"].append("From and Reply-To mismatch")
            
            return result
            
        except Exception as e:
            logger.error(f"Header analysis failed: {e}")
            result["suspicious_indicators"].append("Header parsing error")
            return result
    
    def _analyze_content(self, content: str) -> Dict[str, Any]:
        """Analyze email content for suspicious patterns"""
        result = {
            "suspicious_patterns": [],
            "urgency_indicators": [],
            "financial_pressure": [],
            "grammar_errors": 0,
            "suspicious_links": []
        }
        
        content_lower = content.lower()
        
        # Check for suspicious patterns
        for pattern in self.suspicious_patterns:
            if re.search(pattern, content_lower):
                result["suspicious_patterns"].append(f"Suspicious pattern: {pattern}")
        
        # Check for urgency indicators
        urgency_words = ['urgent', 'immediate', 'now', 'quick', 'fast', 'hurry', 'limited time']
        urgency_count = sum(1 for word in urgency_words if word in content_lower)
        if urgency_count > 2:
            result["urgency_indicators"].append(f"High urgency language ({urgency_count} instances)")
        
        # Check for financial pressure
        financial_words = ['account suspended', 'payment required', 'overdue', 'charge', 'bill']
        financial_count = sum(1 for word in financial_words if word in content_lower)
        if financial_count > 1:
            result["financial_pressure"].append("Financial pressure language detected")
        
        # Extract and analyze links
        links = re.findall(r'https?://[^\s<>"]+', content)
        for link in links:
            if self._is_suspicious_link(link):
                result["suspicious_links"].append(link)
        
        return result
    
    def _is_suspicious_link(self, url: str) -> bool:
        """Check if a link is suspicious"""
        suspicious_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'v.gd'
        ]
        
        for domain in suspicious_domains:
            if domain in url:
                return True
        
        # Check for IP addresses in URLs
        if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url):
            return True
        
        return False
    
    def _extract_sender_info(self, headers: str) -> Optional[Dict[str, str]]:
        """Extract sender information from headers"""
        try:
            email_message = Parser(policy=policy.default).parsestr(headers)
            
            sender_info = {}
            
            if 'from' in email_message:
                from_header = email_message['from']
                # Extract email address
                email_match = re.search(r'<(.+?)>', from_header)
                if email_match:
                    sender_info['email'] = email_match.group(1)
                else:
                    # Try to extract email without brackets
                    email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', from_header)
                    if email_match:
                        sender_info['email'] = email_match.group(0)
            
            if 'return-path' in email_message:
                sender_info['return_path'] = email_message['return-path']
            
            return sender_info if sender_info else None
            
        except Exception as e:
            logger.error(f"Sender info extraction failed: {e}")
            return None
    
    async def _verify_sender(self, sender_info: Dict[str, str]) -> Dict[str, Any]:
        """Verify sender authenticity"""
        result = {
            "verification_failed": False,
            "domain_reputation": "unknown",
            "spf_check": "unknown",
            "dkim_check": "unknown",
            "dmarc_check": "unknown"
        }
        
        try:
            email = sender_info.get('email')
            if not email:
                result["verification_failed"] = True
                return result
            
            domain = email.split('@')[1] if '@' in email else None
            if not domain:
                result["verification_failed"] = True
                return result
            
            # Check domain reputation
            if domain in self.trusted_domains:
                result["domain_reputation"] = "trusted"
            else:
                result["domain_reputation"] = "unknown"
            
            # Check SPF record
            try:
                spf_records = dns.resolver.resolve(domain, 'TXT')
                for record in spf_records:
                    if 'v=spf1' in str(record):
                        result["spf_check"] = "present"
                        break
                else:
                    result["spf_check"] = "missing"
                    result["verification_failed"] = True
            except:
                result["spf_check"] = "error"
            
            # Check DMARC record
            try:
                dmarc_domain = f"_dmarc.{domain}"
                dmarc_records = dns.resolver.resolve(dmarc_domain, 'TXT')
                for record in dmarc_records:
                    if 'v=DMARC1' in str(record):
                        result["dmarc_check"] = "present"
                        break
                else:
                    result["dmarc_check"] = "missing"
            except:
                result["dmarc_check"] = "missing"
            
            return result
            
        except Exception as e:
            logger.error(f"Sender verification failed: {e}")
            result["verification_failed"] = True
            return result
    
    def _calculate_confidence(self, analysis_result: Dict[str, Any]) -> float:
        """Calculate confidence based on analysis results"""
        confidence = 0.6  # Higher base confidence
        
        # Increase confidence based on detection methods
        detection_methods = analysis_result.get("detection_methods", [])
        confidence += len(detection_methods) * 0.1
        
        # Increase confidence for suspicious findings
        if analysis_result.get("is_suspicious"):
            confidence += 0.2
        else:
            # Higher confidence for safe emails
            confidence += 0.15
        
        # Increase confidence for verification failures
        sender_verification = analysis_result.get("sender_verification", {})
        if sender_verification.get("verification_failed"):
            confidence += 0.3
        
        # Increase confidence for successful verifications
        if sender_verification.get("domain_reputation") == "trusted":
            confidence += 0.1
        
        return min(confidence, 0.95) 