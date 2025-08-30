"""
Enhanced Email Analyzer with Ollama Integration
Comprehensive email analysis using AI for phishing detection
"""

import logging
import re
import time
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import dns.resolver
import dkim

logger = logging.getLogger(__name__)

class EnhancedEmailAnalyzer:
    """Enhanced email analysis using Ollama AI and URLhaus threat intelligence"""
    
    def __init__(self, ollama_client=None, urlhaus_service=None):
        self.ollama_client = ollama_client
        self.urlhaus_service = urlhaus_service
        self.suspicious_keywords = [
            'urgent', 'account suspended', 'verify', 'login', 'password',
            'security alert', 'unauthorized access', 'immediate action',
            'account locked', 'suspicious activity', 'verify identity',
            'click here', 'update now', 'confirm details', 'secure link'
        ]
        
        self.phishing_indicators = [
            'paypal', 'bank', 'amazon', 'microsoft', 'apple', 'google',
            'netflix', 'spotify', 'facebook', 'twitter', 'instagram'
        ]
        
        self.urgency_indicators = [
            'immediately', 'urgent', 'asap', 'now', 'quickly',
            'time sensitive', 'limited time', 'expires soon'
        ]
    
    async def analyze_email_comprehensive(self, email_content: str, email_headers: Optional[str] = None) -> Dict[str, Any]:
        """Comprehensive email analysis using Ollama AI"""
        start_time = time.time()
        
        try:
            logger.info("🔍 Starting comprehensive email analysis")
            
            # Basic analysis
            basic_analysis = self._perform_basic_analysis(email_content, email_headers)
            
            # AI-powered analysis using Ollama
            ai_analysis = {}
            if self.ollama_client and self.ollama_client.available:
                try:
                    ai_analysis = await self._perform_ai_analysis(email_content, email_headers, basic_analysis)
                    logger.info("✅ AI analysis completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ AI analysis failed: {e}")
            
            # URLhaus threat intelligence analysis
            urlhaus_analysis = {}
            if self.urlhaus_service:
                try:
                    urlhaus_analysis = await self._perform_urlhaus_analysis(email_content, basic_analysis)
                    logger.info("✅ URLhaus analysis completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus analysis failed: {e}")
            
            # Combine results
            combined_analysis = self._combine_analysis_results(basic_analysis, ai_analysis, urlhaus_analysis)
            
            # Calculate final threat assessment
            final_assessment = self._calculate_threat_assessment(combined_analysis)
            
            analysis_time = time.time() - start_time
            
            return {
                "is_suspicious": final_assessment["is_suspicious"],
                "threat_level": final_assessment["threat_level"],
                "confidence": final_assessment["confidence"],
                "warnings": final_assessment["warnings"],
                "analysis_details": {
                    "basic_analysis": basic_analysis,
                    "ai_analysis": ai_analysis,
                    "combined_analysis": combined_analysis,
                    "final_assessment": final_assessment
                },
                "analysis_method": "enhanced_email_analysis",
                "using_ollama": bool(ai_analysis),
                "analysis_time": analysis_time
            }
            
        except Exception as e:
            logger.error(f"❌ Comprehensive email analysis failed: {e}")
            return {
                "is_suspicious": True,
                "threat_level": "unknown",
                "confidence": 0.0,
                "warnings": [f"Analysis failed: {str(e)}"],
                "analysis_details": {"error": str(e)},
                "analysis_method": "error_fallback",
                "using_ollama": False,
                "analysis_time": time.time() - start_time
            }
    
    def _perform_basic_analysis(self, email_content: str, email_headers: Optional[str] = None) -> Dict[str, Any]:
        """Perform basic email analysis"""
        analysis = {
            "suspicious_keywords_found": [],
            "phishing_indicators_found": [],
            "urgency_indicators_found": [],
            "suspicious_urls": [],
            "sender_analysis": {},
            "content_analysis": {},
            "header_analysis": {}
        }
        
        # Analyze content for suspicious keywords
        content_lower = email_content.lower()
        for keyword in self.suspicious_keywords:
            if keyword in content_lower:
                analysis["suspicious_keywords_found"].append(keyword)
        
        # Check for phishing indicators
        for indicator in self.phishing_indicators:
            if indicator in content_lower:
                analysis["phishing_indicators_found"].append(indicator)
        
        # Check for urgency indicators
        for indicator in self.urgency_indicators:
            if indicator in content_lower:
                analysis["urgency_indicators_found"].append(indicator)
        
        # Extract and analyze URLs
        urls = self._extract_urls(email_content)
        for url in urls:
            url_analysis = self._analyze_url(url)
            if url_analysis["is_suspicious"]:
                analysis["suspicious_urls"].append(url_analysis)
        
        # Analyze sender information
        if email_headers:
            analysis["sender_analysis"] = self._analyze_sender(email_headers)
        
        # Content structure analysis
        analysis["content_analysis"] = self._analyze_content_structure(email_content)
        
        return analysis
    
    async def _perform_ai_analysis(self, email_content: str, email_headers: Optional[str] = None, basic_analysis: Dict[str, Any] = None) -> Dict[str, Any]:
        """Perform AI-powered email analysis using Ollama"""
        try:
            # Create comprehensive prompt for AI analysis
            prompt = self._create_ai_analysis_prompt(email_content, email_headers, basic_analysis)
            
            # Generate AI analysis
            messages = [
                {
                    "role": "user",
                    "content": prompt
                }
            ]
            ai_response = await self.ollama_client.generate_chat_response(self.ollama_client.default_model, messages)
            
            if ai_response:
                # Parse AI response
                ai_analysis = self._parse_ai_response(ai_response)
                return ai_analysis
            else:
                logger.warning("⚠️ No AI response generated")
                return {}
                
        except Exception as e:
            logger.error(f"❌ AI analysis failed: {e}")
            return {}
    
    def _create_ai_analysis_prompt(self, email_content: str, email_headers: Optional[str] = None, basic_analysis: Dict[str, Any] = None) -> str:
        """Create prompt for AI email analysis"""
        prompt = f"""You are an expert cybersecurity analyst specializing in email phishing detection. Analyze this email for security threats and provide a detailed assessment.

EMAIL CONTENT:
{email_content}

EMAIL HEADERS:
{email_headers or "No headers provided"}

BASIC ANALYSIS RESULTS:
{basic_analysis or "No basic analysis available"}

IMPORTANT: Respond ONLY with valid JSON. Do not include any text before or after the JSON.

Please provide a comprehensive analysis in this exact JSON format:
{{
    "threat_assessment": {{
        "overall_risk": "low",
        "is_phishing": false,
        "confidence": 0.5,
        "risk_factors": []
    }},
    "content_analysis": {{
        "suspicious_elements": [],
        "social_engineering_techniques": [],
        "urgency_pressure": false,
        "authority_impersonation": false,
        "fear_appeals": false
    }},
    "technical_analysis": {{
        "suspicious_links": [],
        "attachment_risks": [],
        "sender_verification": "unknown",
        "domain_analysis": "unknown"
    }},
    "recommendations": [],
    "explanation": ""
}}

JSON RULES:
- Use ONLY double quotes (")
- Use true/false for booleans (not "true"/"false")
- Use numbers for confidence (0.0 to 1.0)
- Use arrays [] for lists
- No trailing commas
- No comments in JSON

Focus on:
1. Phishing indicators and social engineering techniques
2. Suspicious URLs and attachments
3. Sender impersonation and domain spoofing
4. Urgency and pressure tactics
5. Request for sensitive information
6. Brand impersonation attempts

Provide a thorough analysis that would help identify sophisticated phishing attempts."""

        return prompt
    
    async def _perform_urlhaus_analysis(self, email_content: str, basic_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Perform URLhaus threat intelligence analysis on URLs found in email"""
        urlhaus_results = {
            "urls_checked": 0,
            "malicious_urls": 0,
            "threat_details": [],
            "overall_threat_score": 0
        }
        
        try:
            # Extract URLs from email content
            urls = self._extract_urls(email_content)
            urlhaus_results["urls_checked"] = len(urls)
            
            if not urls:
                return urlhaus_results
            
            # Check each URL with URLhaus
            for url in urls:
                try:
                    urlhaus_result = self.urlhaus_service.query_url(url)
                    
                    if urlhaus_result.get("is_malicious", False):
                        urlhaus_results["malicious_urls"] += 1
                        urlhaus_results["threat_details"].append({
                            "url": url,
                            "threat_type": urlhaus_result.get("threat_type", "unknown"),
                            "confidence": urlhaus_result.get("confidence", 0.0),
                            "tags": urlhaus_result.get("tags", []),
                            "details": urlhaus_result.get("details", {})
                        })
                        
                        # Increase overall threat score
                        urlhaus_results["overall_threat_score"] += urlhaus_result.get("confidence", 0.0)
                        
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus check failed for {url}: {e}")
            
            # Normalize threat score
            if urlhaus_results["urls_checked"] > 0:
                urlhaus_results["overall_threat_score"] /= urlhaus_results["urls_checked"]
            
            return urlhaus_results
            
        except Exception as e:
            logger.error(f"❌ URLhaus analysis failed: {e}")
            return urlhaus_results
    
    def _parse_ai_response(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI response into structured data"""
        try:
            # Try to extract JSON from response
            import json
            import re
            
            # Look for JSON in the response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end > json_start:
                json_str = ai_response[json_start:json_end]
                
                # Try to fix common JSON issues
                try:
                    # First attempt: direct parsing
                    parsed = json.loads(json_str)
                    return parsed
                except json.JSONDecodeError as e:
                    logger.warning(f"⚠️ Initial JSON parsing failed: {e}")
                    
                    # Second attempt: fix common issues
                    try:
                        # Fix trailing commas
                        json_str = re.sub(r',(\s*[}\]])', r'\1', json_str)
                        
                        # Fix missing quotes around keys
                        json_str = re.sub(r'(\w+):', r'"\1":', json_str)
                        
                        # Fix single quotes to double quotes
                        json_str = json_str.replace("'", '"')
                        
                        # Fix boolean values
                        json_str = re.sub(r':\s*true\s*([,}])', r': true\1', json_str)
                        json_str = re.sub(r':\s*false\s*([,}])', r': false\1', json_str)
                        
                        parsed = json.loads(json_str)
                        logger.info("✅ JSON parsing succeeded after fixes")
                        return parsed
                        
                    except json.JSONDecodeError as e2:
                        logger.warning(f"⚠️ JSON parsing failed even after fixes: {e2}")
                        # Log the problematic JSON for debugging
                        logger.debug(f"🔍 Problematic JSON: {json_str[:500]}...")
                        
                        # Fallback to text analysis
                        return self._create_fallback_analysis(ai_response)
            else:
                # No JSON found, fallback to text analysis
                return self._create_fallback_analysis(ai_response)
                
        except Exception as e:
            logger.error(f"❌ Failed to parse AI response: {e}")
            return self._create_fallback_analysis(ai_response)
    
    def _create_fallback_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Create fallback analysis when JSON parsing fails"""
        try:
            # Analyze the text response for key indicators
            response_lower = ai_response.lower()
            
            # Determine threat level from text
            if any(word in response_lower for word in ["critical", "high risk", "dangerous", "malicious"]):
                risk_level = "high"
                is_phishing = True
                confidence = 0.8
            elif any(word in response_lower for word in ["suspicious", "medium risk", "concerning"]):
                risk_level = "medium"
                is_phishing = True
                confidence = 0.6
            elif any(word in response_lower for word in ["safe", "legitimate", "low risk"]):
                risk_level = "low"
                is_phishing = False
                confidence = 0.7
            else:
                risk_level = "unknown"
                is_phishing = "suspicious" in response_lower or "phishing" in response_lower
                confidence = 0.5
            
            # Extract risk factors from text
            risk_factors = []
            if "urgent" in response_lower:
                risk_factors.append("urgency pressure")
            if "password" in response_lower or "login" in response_lower:
                risk_factors.append("credential request")
            if "link" in response_lower or "url" in response_lower:
                risk_factors.append("suspicious links")
            if "attachment" in response_lower:
                risk_factors.append("suspicious attachments")
            if "bank" in response_lower or "paypal" in response_lower:
                risk_factors.append("brand impersonation")
            
            return {
                "threat_assessment": {
                    "overall_risk": risk_level,
                    "is_phishing": is_phishing,
                    "confidence": confidence,
                    "risk_factors": risk_factors if risk_factors else ["AI analysis completed but parsing failed"]
                },
                "content_analysis": {
                    "suspicious_elements": [],
                    "social_engineering_techniques": [],
                    "urgency_pressure": "urgent" in response_lower,
                    "authority_impersonation": "authority" in response_lower or "official" in response_lower,
                    "fear_appeals": "fear" in response_lower or "scare" in response_lower
                },
                "technical_analysis": {
                    "suspicious_links": [],
                    "attachment_risks": [],
                    "sender_verification": "unknown",
                    "domain_analysis": "unknown"
                },
                "recommendations": ["Review the email carefully before taking any action"],
                "explanation": ai_response[:500] + "..." if len(ai_response) > 500 else ai_response
            }
            
        except Exception as e:
            logger.error(f"❌ Fallback analysis failed: {e}")
            return {
                "threat_assessment": {
                    "overall_risk": "unknown",
                    "is_phishing": False,
                    "confidence": 0.0,
                    "risk_factors": ["Analysis failed"]
                },
                "content_analysis": {
                    "suspicious_elements": [],
                    "social_engineering_techniques": [],
                    "urgency_pressure": False,
                    "authority_impersonation": False,
                    "fear_appeals": False
                },
                "technical_analysis": {
                    "suspicious_links": [],
                    "attachment_risks": [],
                    "sender_verification": "unknown",
                    "domain_analysis": "unknown"
                },
                "recommendations": ["Unable to analyze email - proceed with caution"],
                "explanation": "Analysis failed due to technical issues"
            }
    
    def _combine_analysis_results(self, basic_analysis: Dict[str, Any], ai_analysis: Dict[str, Any], urlhaus_analysis: Dict[str, Any] = None) -> Dict[str, Any]:
        """Combine basic, AI, and URLhaus analysis results"""
        combined = {
            "basic_indicators": len(basic_analysis.get("suspicious_keywords_found", [])),
            "phishing_indicators": len(basic_analysis.get("phishing_indicators_found", [])),
            "urgency_indicators": len(basic_analysis.get("urgency_indicators_found", [])),
            "suspicious_urls": len(basic_analysis.get("suspicious_urls", [])),
            "ai_confidence": ai_analysis.get("threat_assessment", {}).get("confidence", 0.0),
            "ai_risk_level": ai_analysis.get("threat_assessment", {}).get("overall_risk", "unknown"),
            "ai_is_phishing": ai_analysis.get("threat_assessment", {}).get("is_phishing", False)
        }
        
        # Add URLhaus data if available
        if urlhaus_analysis:
            combined.update({
                "urlhaus_malicious_urls": urlhaus_analysis.get("malicious_urls", 0),
                "urlhaus_threat_score": urlhaus_analysis.get("overall_threat_score", 0.0),
                "urlhaus_threat_details": urlhaus_analysis.get("threat_details", [])
            })
        
        return combined
    
    def _calculate_threat_assessment(self, combined_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate final threat assessment"""
        # Calculate threat score
        threat_score = 0
        
        # Basic indicators
        threat_score += combined_analysis.get("basic_indicators", 0) * 10
        threat_score += combined_analysis.get("phishing_indicators", 0) * 15
        threat_score += combined_analysis.get("urgency_indicators", 0) * 20
        threat_score += combined_analysis.get("suspicious_urls", 0) * 25
        
        # AI assessment
        ai_confidence = combined_analysis.get("ai_confidence", 0.0)
        ai_is_phishing = combined_analysis.get("ai_is_phishing", False)
        
        if ai_is_phishing:
            threat_score += int(ai_confidence * 50)
        
        # URLhaus threat intelligence assessment
        urlhaus_malicious_urls = combined_analysis.get("urlhaus_malicious_urls", 0)
        urlhaus_threat_score = combined_analysis.get("urlhaus_threat_score", 0.0)
        
        if urlhaus_malicious_urls > 0:
            threat_score += urlhaus_malicious_urls * 40  # High weight for confirmed malicious URLs
            threat_score += int(urlhaus_threat_score * 30)  # Additional weight based on threat score
        
        # Determine threat level
        if threat_score >= 80:
            threat_level = "critical"
            is_suspicious = True
        elif threat_score >= 60:
            threat_level = "high"
            is_suspicious = True
        elif threat_score >= 40:
            threat_level = "medium"
            is_suspicious = True
        elif threat_score >= 20:
            threat_level = "low"
            is_suspicious = False
        else:
            threat_level = "safe"
            is_suspicious = False
        
        # Generate warnings
        warnings = []
        if combined_analysis.get("basic_indicators", 0) > 0:
            warnings.append("Suspicious keywords detected")
        if combined_analysis.get("phishing_indicators", 0) > 0:
            warnings.append("Potential brand impersonation detected")
        if combined_analysis.get("urgency_indicators", 0) > 0:
            warnings.append("Urgency pressure tactics detected")
        if combined_analysis.get("suspicious_urls", 0) > 0:
            warnings.append("Suspicious URLs detected")
        if ai_is_phishing:
            warnings.append("AI analysis indicates phishing attempt")
        if combined_analysis.get("urlhaus_malicious_urls", 0) > 0:
            warnings.append(f"URLhaus detected {combined_analysis['urlhaus_malicious_urls']} malicious URLs")
            # Add specific threat details
            threat_details = combined_analysis.get("urlhaus_threat_details", [])
            for detail in threat_details:
                warnings.append(f"Malicious URL: {detail.get('url', 'unknown')} - {detail.get('threat_type', 'unknown')}")
        
        # Calculate confidence with better logic for safe emails
        if threat_level == "safe":
            # High confidence for safe emails with good AI analysis
            base_confidence = 0.7
            if ai_confidence > 0.5:
                confidence = min(0.95, base_confidence + (ai_confidence * 0.25))
            else:
                confidence = min(0.95, base_confidence + (ai_confidence * 0.15))
        elif threat_level == "low":
            # Moderate confidence for low threat emails
            confidence = min(0.85, 0.6 + (threat_score / 100) + (ai_confidence * 0.25))
        else:
            # Higher confidence for suspicious emails
            confidence = min(0.95, (threat_score / 100) + (ai_confidence * 0.3))
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "confidence": confidence,
            "warnings": warnings,
            "threat_score": threat_score
        }
    
    def _extract_urls(self, text: str) -> List[str]:
        """Extract URLs from text"""
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        return re.findall(url_pattern, text)
    
    def _analyze_url(self, url: str) -> Dict[str, Any]:
        """Analyze URL for suspicious indicators"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            suspicious_indicators = []
            
            # Check for suspicious domains
            suspicious_domains = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co']
            if any(susp in domain for susp in suspicious_domains):
                suspicious_indicators.append("URL shortener detected")
            
            # Check for IP addresses
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain):
                suspicious_indicators.append("IP address instead of domain")
            
            # Check for suspicious patterns
            if 'login' in domain or 'verify' in domain or 'secure' in domain:
                suspicious_indicators.append("Suspicious domain keywords")
            
            return {
                "url": url,
                "domain": domain,
                "is_suspicious": len(suspicious_indicators) > 0,
                "indicators": suspicious_indicators
            }
            
        except Exception as e:
            return {
                "url": url,
                "domain": "unknown",
                "is_suspicious": True,
                "indicators": [f"URL parsing error: {str(e)}"]
            }
    
    def _analyze_sender(self, headers: str) -> Dict[str, Any]:
        """Analyze sender information from headers"""
        analysis = {
            "from_address": "unknown",
            "reply_to": "unknown",
            "return_path": "unknown",
            "spf_result": "unknown",
            "dkim_result": "unknown",
            "dmarc_result": "unknown"
        }
        
        # Extract basic header information
        lines = headers.split('\n')
        for line in lines:
            if line.lower().startswith('from:'):
                analysis["from_address"] = line.split(':', 1)[1].strip()
            elif line.lower().startswith('reply-to:'):
                analysis["reply_to"] = line.split(':', 1)[1].strip()
            elif line.lower().startswith('return-path:'):
                analysis["return_path"] = line.split(':', 1)[1].strip()
        
        return analysis
    
    def _analyze_content_structure(self, content: str) -> Dict[str, Any]:
        """Analyze email content structure"""
        analysis = {
            "has_links": False,
            "has_attachments": False,
            "has_forms": False,
            "has_images": False,
            "content_length": len(content),
            "line_count": len(content.split('\n'))
        }
        
        # Check for links
        if 'http' in content.lower():
            analysis["has_links"] = True
        
        # Check for attachments
        if 'attachment' in content.lower() or 'filename=' in content.lower():
            analysis["has_attachments"] = True
        
        # Check for forms
        if '<form' in content.lower() or 'input' in content.lower():
            analysis["has_forms"] = True
        
        # Check for images
        if '<img' in content.lower() or 'image' in content.lower():
            analysis["has_images"] = True
        
        return analysis 