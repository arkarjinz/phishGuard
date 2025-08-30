"""
Enhanced Predictive Analytics with Ollama Integration
Comprehensive threat prediction using AI
"""

import logging
import time
import re
from typing import Dict, Any, Optional, List
from urllib.parse import urlparse
import hashlib

logger = logging.getLogger(__name__)

class EnhancedPredictiveAnalytics:
    """Enhanced predictive analytics using Ollama AI and URLhaus threat intelligence"""
    
    def __init__(self, ollama_client=None, urlhaus_service=None):
        self.ollama_client = ollama_client
        self.urlhaus_service = urlhaus_service
        self.threat_patterns = {
            'phishing': [
                r'login', r'verify', r'secure', r'account', r'password',
                r'update', r'confirm', r'urgent', r'immediate', r'action'
            ],
            'malware': [
                r'download', r'install', r'update', r'security', r'patch',
                r'virus', r'malware', r'clean', r'scan', r'protect'
            ],
            'scam': [
                r'lottery', r'winner', r'prize', r'money', r'bank',
                r'inheritance', r'charity', r'donation', r'help', r'urgent'
            ]
        }
        
        self.suspicious_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd',
            'v.gd', 'ow.ly', 'su.pr', 'twurl.nl', 'snipurl.com'
        ]
        
        self.high_risk_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club'
        ]
    
    async def predict_threat_level(self, target: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Predict threat level using comprehensive analysis and AI"""
        start_time = time.time()
        
        try:
            logger.info(f"🔮 Starting predictive threat analysis for: {target}")
            
            # Basic predictive analysis
            basic_analysis = self._perform_basic_analysis(target, context)
            
            # AI-powered prediction using Ollama
            ai_prediction = {}
            if self.ollama_client and self.ollama_client.available:
                try:
                    ai_prediction = await self._perform_ai_prediction(target, context, basic_analysis)
                    logger.info("✅ AI prediction completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ AI prediction failed: {e}")
            
            # URLhaus threat intelligence analysis
            urlhaus_analysis = {}
            if self.urlhaus_service:
                try:
                    urlhaus_analysis = await self._perform_urlhaus_analysis(target, basic_analysis)
                    logger.info("✅ URLhaus analysis completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus analysis failed: {e}")
            
            # Combine results
            combined_analysis = self._combine_prediction_results(basic_analysis, ai_prediction, urlhaus_analysis)
            
            # Calculate final prediction
            final_prediction = self._calculate_final_prediction(combined_analysis)
            
            analysis_time = time.time() - start_time
            
            return {
                "predicted_threat_level": final_prediction["threat_level"],
                "prediction_confidence": final_prediction["confidence"],
                "prediction_factors": final_prediction["factors"],
                "risk_indicators": final_prediction["risk_indicators"],
                "analysis_details": {
                    "basic_analysis": basic_analysis,
                    "ai_prediction": ai_prediction,
                    "combined_analysis": combined_analysis,
                    "final_prediction": final_prediction
                },
                "analysis_method": "enhanced_predictive_analytics",
                "using_ollama": bool(ai_prediction),
                "analysis_time": analysis_time
            }
            
        except Exception as e:
            logger.error(f"❌ Predictive analysis failed: {e}")
            return {
                "predicted_threat_level": "unknown",
                "prediction_confidence": 0.0,
                "prediction_factors": [f"Analysis failed: {str(e)}"],
                "risk_indicators": [],
                "analysis_details": {"error": str(e)},
                "analysis_method": "error_fallback",
                "using_ollama": False,
                "analysis_time": time.time() - start_time
            }
    
    def _perform_basic_analysis(self, target: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Perform basic predictive analysis"""
        analysis = {
            "target": target,
            "target_type": self._determine_target_type(target),
            "threat_patterns_found": [],
            "suspicious_indicators": [],
            "domain_analysis": {},
            "url_analysis": {},
            "content_analysis": {},
            "risk_score": 0
        }
        
        # Analyze target based on type
        if analysis["target_type"] == "url":
            url_analysis = self._analyze_url(target)
            analysis["url_analysis"] = url_analysis
            analysis["domain_analysis"] = self._analyze_domain(url_analysis.get("domain", ""))
        elif analysis["target_type"] == "domain":
            analysis["domain_analysis"] = self._analyze_domain(target)
        elif analysis["target_type"] == "ip":
            analysis["ip_analysis"] = self._analyze_ip(target)
        else:
            analysis["content_analysis"] = self._analyze_content(target)
        
        # Find threat patterns
        analysis["threat_patterns_found"] = self._find_threat_patterns(target)
        
        # Calculate risk indicators
        analysis["suspicious_indicators"] = self._calculate_suspicious_indicators(analysis)
        
        # Calculate risk score
        analysis["risk_score"] = self._calculate_risk_score(analysis)
        
        return analysis
    
    def _determine_target_type(self, target: str) -> str:
        """Determine the type of target"""
        if target.startswith(('http://', 'https://')):
            return "url"
        elif re.match(r'^\d+\.\d+\.\d+\.\d+$', target):
            return "ip"
        elif '.' in target and not target.startswith('http'):
            return "domain"
        else:
            return "content"
    
    def _analyze_url(self, url: str) -> Dict[str, Any]:
        """Analyze URL for suspicious patterns"""
        analysis = {
            "domain": "",
            "path": "",
            "query": "",
            "suspicious_indicators": [],
            "risk_score": 0
        }
        
        try:
            parsed = urlparse(url)
            analysis["domain"] = parsed.netloc.lower()
            analysis["path"] = parsed.path
            analysis["query"] = parsed.query
            
            # Check for suspicious patterns
            indicators = []
            
            # Check for URL shorteners
            if any(shortener in analysis["domain"] for shortener in self.suspicious_domains):
                indicators.append("URL shortener detected")
            
            # Check for suspicious path patterns
            suspicious_paths = ['login', 'verify', 'secure', 'account', 'password']
            if any(pattern in analysis["path"].lower() for pattern in suspicious_paths):
                indicators.append("Suspicious path patterns")
            
            # Check for suspicious query parameters
            suspicious_params = ['login', 'verify', 'secure', 'account', 'password', 'token']
            if any(param in analysis["query"].lower() for param in suspicious_params):
                indicators.append("Suspicious query parameters")
            
            # Check for high-risk TLDs
            if any(tld in analysis["domain"] for tld in self.high_risk_tlds):
                indicators.append("High-risk TLD")
            
            analysis["suspicious_indicators"] = indicators
            analysis["risk_score"] = len(indicators) * 15
            
        except Exception as e:
            logger.error(f"❌ URL analysis failed: {e}")
        
        return analysis
    
    def _analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Analyze domain for suspicious patterns"""
        analysis = {
            "suspicious_indicators": [],
            "risk_score": 0
        }
        
        try:
            indicators = []
            
            # Check for suspicious patterns
            suspicious_patterns = [
                'bitcoin', 'wallet', 'secure', 'verify', 'login',
                'bank', 'paypal', 'amazon', 'microsoft', 'apple'
            ]
            
            if any(pattern in domain.lower() for pattern in suspicious_patterns):
                indicators.append("Suspicious domain keywords")
            
            # Check for high-risk TLDs
            if any(tld in domain for tld in self.high_risk_tlds):
                indicators.append("High-risk TLD")
            
            # Check for excessive subdomains
            if domain.count('.') > 2:
                indicators.append("Excessive subdomains")
            
            # Check for random-looking domains
            if self._is_random_domain(domain):
                indicators.append("Random-looking domain")
            
            analysis["suspicious_indicators"] = indicators
            analysis["risk_score"] = len(indicators) * 10
            
        except Exception as e:
            logger.error(f"❌ Domain analysis failed: {e}")
        
        return analysis
    
    def _analyze_ip(self, ip_address: str) -> Dict[str, Any]:
        """Analyze IP address for suspicious patterns"""
        analysis = {
            "suspicious_indicators": [],
            "risk_score": 0
        }
        
        try:
            indicators = []
            
            # Check for private IPs
            if ip_address.startswith(('10.', '172.16.', '192.168.')):
                indicators.append("Private IP address")
            
            # Check for reserved IPs
            if ip_address.startswith(('127.', '169.254.')):
                indicators.append("Reserved IP address")
            
            # Check for suspicious ranges
            suspicious_ranges = [
                ('185.220.101.', '185.220.103.'),
                ('91.219.29.', '91.219.31.')
            ]
            
            for start, end in suspicious_ranges:
                if start <= ip_address <= end:
                    indicators.append("Suspicious IP range")
                    break
            
            analysis["suspicious_indicators"] = indicators
            analysis["risk_score"] = len(indicators) * 20
            
        except Exception as e:
            logger.error(f"❌ IP analysis failed: {e}")
        
        return analysis
    
    def _analyze_content(self, content: str) -> Dict[str, Any]:
        """Analyze content for suspicious patterns"""
        analysis = {
            "suspicious_indicators": [],
            "risk_score": 0
        }
        
        try:
            indicators = []
            content_lower = content.lower()
            
            # Check for threat patterns
            for threat_type, patterns in self.threat_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, content_lower):
                        indicators.append(f"{threat_type.capitalize()} pattern detected")
            
            # Check for urgency indicators
            urgency_words = ['urgent', 'immediate', 'asap', 'now', 'quickly']
            if any(word in content_lower for word in urgency_words):
                indicators.append("Urgency indicators")
            
            # Check for financial indicators
            financial_words = ['money', 'bank', 'account', 'credit', 'card', 'payment']
            if any(word in content_lower for word in financial_words):
                indicators.append("Financial indicators")
            
            analysis["suspicious_indicators"] = indicators
            analysis["risk_score"] = len(indicators) * 5
            
        except Exception as e:
            logger.error(f"❌ Content analysis failed: {e}")
        
        return analysis
    
    def _find_threat_patterns(self, target: str) -> List[str]:
        """Find threat patterns in target"""
        patterns_found = []
        target_lower = target.lower()
        
        for threat_type, patterns in self.threat_patterns.items():
            for pattern in patterns:
                if re.search(pattern, target_lower):
                    patterns_found.append(f"{threat_type}: {pattern}")
        
        return patterns_found
    
    def _calculate_suspicious_indicators(self, analysis: Dict[str, Any]) -> List[str]:
        """Calculate suspicious indicators from analysis"""
        indicators = []
        
        # Add threat patterns
        indicators.extend(analysis.get("threat_patterns_found", []))
        
        # Add domain analysis indicators
        if "domain_analysis" in analysis:
            indicators.extend(analysis["domain_analysis"].get("suspicious_indicators", []))
        
        # Add URL analysis indicators
        if "url_analysis" in analysis:
            indicators.extend(analysis["url_analysis"].get("suspicious_indicators", []))
        
        # Add IP analysis indicators
        if "ip_analysis" in analysis:
            indicators.extend(analysis["ip_analysis"].get("suspicious_indicators", []))
        
        # Add content analysis indicators
        if "content_analysis" in analysis:
            indicators.extend(analysis["content_analysis"].get("suspicious_indicators", []))
        
        return list(set(indicators))  # Remove duplicates
    
    def _calculate_risk_score(self, analysis: Dict[str, Any]) -> int:
        """Calculate risk score from analysis"""
        risk_score = 0
        
        # Base score from threat patterns
        risk_score += len(analysis.get("threat_patterns_found", [])) * 10
        
        # Add scores from specific analyses
        if "domain_analysis" in analysis:
            risk_score += analysis["domain_analysis"].get("risk_score", 0)
        
        if "url_analysis" in analysis:
            risk_score += analysis["url_analysis"].get("risk_score", 0)
        
        if "ip_analysis" in analysis:
            risk_score += analysis["ip_analysis"].get("risk_score", 0)
        
        if "content_analysis" in analysis:
            risk_score += analysis["content_analysis"].get("risk_score", 0)
        
        return min(100, risk_score)  # Cap at 100
    
    async def _perform_ai_prediction(self, target: str, context: Dict[str, Any], basic_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Perform AI-powered threat prediction using Ollama"""
        try:
            # Create comprehensive prompt for AI prediction
            prompt = self._create_ai_prediction_prompt(target, context, basic_analysis)
            
            # Generate AI prediction
            messages = [
                {
                    "role": "user",
                    "content": prompt
                }
            ]
            ai_response = await self.ollama_client.generate_chat_response(self.ollama_client.default_model, messages)
            
            if ai_response:
                # Parse AI response
                ai_prediction = self._parse_ai_response(ai_response)
                return ai_prediction
            else:
                logger.warning("⚠️ No AI prediction generated")
                return {}
                
        except Exception as e:
            logger.error(f"❌ AI prediction failed: {e}")
            return {}
    
    def _create_ai_prediction_prompt(self, target: str, context: Dict[str, Any], basic_analysis: Dict[str, Any]) -> str:
        """Create prompt for AI threat prediction"""
        prompt = f"""You are an expert cybersecurity analyst specializing in threat prediction and risk assessment. Analyze this target and predict the likelihood of it being a security threat.

TARGET:
{target}

CONTEXT:
{context or "No additional context provided"}

BASIC ANALYSIS RESULTS:
{basic_analysis}

Please provide a comprehensive prediction in JSON format with the following structure:
{{
    "threat_prediction": {{
        "predicted_threat_level": "safe|low|medium|high|critical",
        "prediction_confidence": 0.0-1.0,
        "threat_probability": 0.0-1.0,
        "prediction_factors": ["list of factors influencing prediction"]
    }},
    "risk_assessment": {{
        "immediate_risk": "low|medium|high|critical",
        "long_term_risk": "low|medium|high|critical",
        "risk_factors": ["list of specific risk factors"],
        "mitigation_priority": "low|medium|high|critical"
    }},
    "threat_analysis": {{
        "threat_type": "phishing|malware|scam|unknown",
        "attack_vector": "email|web|social|unknown",
        "target_audience": "general|specific|unknown",
        "sophistication_level": "low|medium|high|unknown"
    }},
    "recommendations": [
        "list of specific security recommendations"
    ],
    "explanation": "detailed explanation of prediction and reasoning"
}}

Focus on:
1. Pattern recognition and threat indicators
2. Historical threat intelligence patterns
3. Attack vector analysis
4. Target sophistication assessment
5. Risk probability calculation
6. Mitigation strategy recommendations

Provide a thorough prediction that would help identify and prevent security threats."""

        return prompt
    
    async def _perform_urlhaus_analysis(self, target: str, basic_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Perform URLhaus threat intelligence analysis on target"""
        urlhaus_results = {
            "is_malicious": False,
            "threat_type": "unknown",
            "confidence": 0.0,
            "tags": [],
            "details": {}
        }
        
        try:
            # Check if target is a URL
            if target.startswith(('http://', 'https://')):
                urlhaus_result = self.urlhaus_service.query_url(target)
                
                if urlhaus_result.get("is_malicious", False):
                    urlhaus_results.update({
                        "is_malicious": True,
                        "threat_type": urlhaus_result.get("threat_type", "unknown"),
                        "confidence": urlhaus_result.get("confidence", 0.0),
                        "tags": urlhaus_result.get("tags", []),
                        "details": urlhaus_result.get("details", {})
                    })
            
            return urlhaus_results
            
        except Exception as e:
            logger.error(f"❌ URLhaus analysis failed: {e}")
            return urlhaus_results
    
    def _parse_ai_response(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI response into structured data"""
        try:
            # Try to extract JSON from response
            import json
            
            # Look for JSON in the response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end > json_start:
                json_str = ai_response[json_start:json_end]
                parsed = json.loads(json_str)
                return parsed
            else:
                # Fallback: create structured response from text
                return {
                    "threat_prediction": {
                        "predicted_threat_level": "unknown",
                        "prediction_confidence": 0.5,
                        "threat_probability": 0.5,
                        "prediction_factors": ["AI prediction completed but parsing failed"]
                    },
                    "risk_assessment": {
                        "immediate_risk": "unknown",
                        "long_term_risk": "unknown",
                        "risk_factors": [],
                        "mitigation_priority": "low"
                    },
                    "threat_analysis": {
                        "threat_type": "unknown",
                        "attack_vector": "unknown",
                        "target_audience": "unknown",
                        "sophistication_level": "unknown"
                    },
                    "recommendations": ["Review prediction carefully"],
                    "explanation": ai_response
                }
                
        except Exception as e:
            logger.error(f"❌ Failed to parse AI response: {e}")
            return {
                "error": f"Failed to parse AI response: {str(e)}",
                "raw_response": ai_response
            }
    
    def _combine_prediction_results(self, basic_analysis: Dict[str, Any], ai_prediction: Dict[str, Any], urlhaus_analysis: Dict[str, Any] = None) -> Dict[str, Any]:
        """Combine basic analysis, AI prediction, and URLhaus results"""
        combined = {
            "basic_risk_score": basic_analysis.get("risk_score", 0),
            "basic_indicators": len(basic_analysis.get("suspicious_indicators", [])),
            "ai_confidence": ai_prediction.get("threat_prediction", {}).get("prediction_confidence", 0.0),
            "ai_threat_level": ai_prediction.get("threat_prediction", {}).get("predicted_threat_level", "unknown"),
            "ai_threat_probability": ai_prediction.get("threat_prediction", {}).get("threat_probability", 0.0)
        }
        
        # Add URLhaus data if available
        if urlhaus_analysis:
            combined.update({
                "urlhaus_is_malicious": urlhaus_analysis.get("is_malicious", False),
                "urlhaus_threat_type": urlhaus_analysis.get("threat_type", "unknown"),
                "urlhaus_confidence": urlhaus_analysis.get("confidence", 0.0),
                "urlhaus_tags": urlhaus_analysis.get("tags", [])
            })
        
        return combined
    
    def _calculate_final_prediction(self, combined_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate final prediction from combined analysis"""
        # Calculate combined risk score
        basic_score = combined_analysis.get("basic_risk_score", 0)
        ai_confidence = combined_analysis.get("ai_confidence", 0.0)
        ai_probability = combined_analysis.get("ai_threat_probability", 0.0)
        
        # URLhaus threat intelligence
        urlhaus_is_malicious = combined_analysis.get("urlhaus_is_malicious", False)
        urlhaus_confidence = combined_analysis.get("urlhaus_confidence", 0.0)
        
        # Weight the scores
        weighted_score = (basic_score * 0.3) + (ai_probability * 100 * 0.4)
        
        # Add URLhaus weight if malicious
        if urlhaus_is_malicious:
            weighted_score += 30 + (urlhaus_confidence * 20)  # High weight for confirmed malicious URLs
        
        # Determine threat level
        if weighted_score >= 80:
            threat_level = "critical"
        elif weighted_score >= 60:
            threat_level = "high"
        elif weighted_score >= 40:
            threat_level = "medium"
        elif weighted_score >= 20:
            threat_level = "low"
        else:
            threat_level = "safe"
        
        # Calculate confidence with better logic for safe predictions
        if threat_level == "safe":
            # High confidence for safe predictions
            base_confidence = 0.75
            confidence = min(0.95, base_confidence + (ai_confidence * 0.2))
        elif threat_level == "low":
            # Moderate confidence for low threat predictions
            confidence = min(0.85, 0.65 + (weighted_score / 100) + (ai_confidence * 0.2))
        else:
            # Higher confidence for suspicious predictions
            confidence = min(0.95, (weighted_score / 100) + (ai_confidence * 0.3))
        
        # Generate factors
        factors = []
        if combined_analysis.get("basic_indicators", 0) > 0:
            factors.append(f"{combined_analysis['basic_indicators']} suspicious indicators detected")
        
        if ai_confidence > 0.7:
            factors.append("High AI confidence in prediction")
        
        if ai_probability > 0.7:
            factors.append("High threat probability predicted")
        
        if urlhaus_is_malicious:
            factors.append(f"URLhaus confirmed malicious URL - {combined_analysis.get('urlhaus_threat_type', 'unknown')} threat")
            urlhaus_tags = combined_analysis.get("urlhaus_tags", [])
            if urlhaus_tags:
                factors.append(f"URLhaus tags: {', '.join(urlhaus_tags)}")
        
        return {
            "threat_level": threat_level,
            "confidence": confidence,
            "factors": factors,
            "risk_indicators": combined_analysis.get("basic_indicators", 0)
        }
    
    def _is_random_domain(self, domain: str) -> bool:
        """Check if domain looks random"""
        # Remove TLD
        domain_part = domain.split('.')[0]
        
        # Check for excessive numbers
        if sum(c.isdigit() for c in domain_part) > len(domain_part) * 0.5:
            return True
        
        # Check for excessive special characters
        if sum(not c.isalnum() for c in domain_part) > len(domain_part) * 0.3:
            return True
        
        # Check for very short or very long domains
        if len(domain_part) < 3 or len(domain_part) > 20:
            return True
        
        return False 