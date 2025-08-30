"""
Enhanced Geographic Intelligence with Ollama Integration
Comprehensive geographic threat analysis using AI
"""

import logging
import time
import socket
import requests
from typing import Dict, Any, Optional, List
import dns.resolver
import whois
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

class EnhancedGeographicIntelligence:
    """Enhanced geographic intelligence using Ollama AI and URLhaus threat intelligence"""
    
    def __init__(self, ollama_client=None, urlhaus_service=None):
        self.ollama_client = ollama_client
        self.urlhaus_service = urlhaus_service
        self.high_risk_countries = [
            'ru', 'cn', 'kp', 'ir', 'sy', 've', 'cu', 'by', 'kz', 'uz'
        ]
        
        self.suspicious_asns = [
            'AS16276', 'AS16509', 'AS14618', 'AS14061', 'AS4134',
            'AS4808', 'AS4837', 'AS4847', 'AS17621', 'AS17622'
        ]
        
        self.known_malware_networks = [
            '185.220.101.0/24', '185.220.102.0/24', '185.220.103.0/24',
            '91.219.29.0/24', '91.219.30.0/24', '91.219.31.0/24'
        ]
    
    async def analyze_geographic_threat_comprehensive(self, ip_address: str = "", domain: str = "", geo_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """Comprehensive geographic threat analysis using Ollama AI"""
        start_time = time.time()
        
        try:
            logger.info(f"🌍 Starting comprehensive geographic analysis for IP: {ip_address}, Domain: {domain}")
            
            # Basic geographic analysis
            basic_analysis = await self._perform_basic_analysis(ip_address, domain, geo_data)
            
            # AI-powered analysis using Ollama
            ai_analysis = {}
            if self.ollama_client and self.ollama_client.available:
                try:
                    ai_analysis = await self._perform_ai_analysis(ip_address, domain, basic_analysis)
                    logger.info("✅ AI geographic analysis completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ AI geographic analysis failed: {e}")
            
            # URLhaus threat intelligence analysis
            urlhaus_analysis = {}
            if self.urlhaus_service:
                try:
                    urlhaus_analysis = await self._perform_urlhaus_analysis(ip_address, domain, basic_analysis)
                    logger.info("✅ URLhaus analysis completed successfully")
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus analysis failed: {e}")
            
            # Combine results
            combined_analysis = self._combine_analysis_results(basic_analysis, ai_analysis, urlhaus_analysis)
            
            # Calculate final risk assessment
            final_assessment = self._calculate_risk_assessment(combined_analysis)
            
            analysis_time = time.time() - start_time
            
            return {
                "risk_level": final_assessment["risk_level"],
                "country": basic_analysis.get("country", "unknown"),
                "region": basic_analysis.get("region", "unknown"),
                "city": basic_analysis.get("city", "unknown"),
                "isp": basic_analysis.get("isp", "unknown"),
                "asn": basic_analysis.get("asn", "unknown"),
                "analysis_details": {
                    "basic_analysis": basic_analysis,
                    "ai_analysis": ai_analysis,
                    "combined_analysis": combined_analysis,
                    "final_assessment": final_assessment
                },
                "analysis_method": "enhanced_geographic_analysis",
                "using_ollama": bool(ai_analysis),
                "analysis_time": analysis_time
            }
            
        except Exception as e:
            logger.error(f"❌ Comprehensive geographic analysis failed: {e}")
            return {
                "risk_level": "unknown",
                "country": "unknown",
                "region": "unknown",
                "city": "unknown",
                "isp": "unknown",
                "asn": "unknown",
                "analysis_details": {"error": str(e)},
                "analysis_method": "error_fallback",
                "using_ollama": False,
                "analysis_time": 0.0
            }
    
    async def analyze_domain_geography(self, domain: str) -> Dict[str, Any]:
        """
        Analyze domain geography (alias for comprehensive analysis)
        
        Args:
            domain (str): Domain to analyze
            
        Returns:
            Dict containing geographic analysis results
        """
        try:
            logger.info(f"🌍 Analyzing domain geography for: {domain}")
            
            # Use the comprehensive analysis method
            result = await self.analyze_geographic_threat_comprehensive(domain=domain)
            
            return result
            
        except Exception as e:
            logger.error(f"❌ Domain geography analysis failed: {e}")
            return {
                "risk_level": "unknown",
                "country": "unknown",
                "region": "unknown",
                "city": "unknown",
                "isp": "unknown",
                "asn": "unknown",
                "analysis_details": {"error": str(e)},
                "analysis_method": "error_fallback",
                "using_ollama": False,
                "analysis_time": time.time() - start_time
            }
    
    async def _perform_basic_analysis(self, ip_address: str, domain: str, geo_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """Perform basic geographic analysis"""
        analysis = {
            "ip_address": ip_address,
            "domain": domain,
            "country": "unknown",
            "region": "unknown",
            "city": "unknown",
            "isp": "unknown",
            "asn": "unknown",
            "timezone": "unknown",
            "risk_indicators": [],
            "threat_intelligence": {}
        }
        
        # If we have geo_data, use it
        if geo_data:
            analysis.update({
                "country": geo_data.get("country", "unknown"),
                "region": geo_data.get("region", "unknown"),
                "city": geo_data.get("city", "unknown"),
                "isp": geo_data.get("isp", "unknown"),
                "asn": geo_data.get("asn", "unknown"),
                "timezone": geo_data.get("timezone", "unknown")
            })
        
        # If we have an IP address, perform IP analysis
        if ip_address:
            ip_analysis = await self._analyze_ip_address(ip_address)
            analysis.update(ip_analysis)
        
        # If we have a domain, perform domain analysis
        if domain:
            domain_analysis = await self._analyze_domain(domain)
            analysis.update(domain_analysis)
        
        # Calculate risk indicators
        analysis["risk_indicators"] = self._calculate_risk_indicators(analysis)
        
        return analysis
    
    async def _analyze_ip_address(self, ip_address: str) -> Dict[str, Any]:
        """Analyze IP address for geographic and threat intelligence"""
        analysis = {
            "ip_analysis": {
                "is_valid": False,
                "is_private": False,
                "is_reserved": False,
                "geolocation": {},
                "threat_intelligence": {}
            }
        }
        
        try:
            # Basic IP validation
            socket.inet_aton(ip_address)
            analysis["ip_analysis"]["is_valid"] = True
            
            # Check if private IP
            if ip_address.startswith(('10.', '172.16.', '192.168.')):
                analysis["ip_analysis"]["is_private"] = True
            
            # Get geolocation data
            try:
                geo_response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
                if geo_response.status_code == 200:
                    geo_data = geo_response.json()
                    analysis["ip_analysis"]["geolocation"] = geo_data
                    
                    # Update main analysis
                    analysis["country"] = geo_data.get("country", "unknown")
                    analysis["region"] = geo_data.get("regionName", "unknown")
                    analysis["city"] = geo_data.get("city", "unknown")
                    analysis["isp"] = geo_data.get("isp", "unknown")
                    analysis["asn"] = geo_data.get("as", "unknown")
                    analysis["timezone"] = geo_data.get("timezone", "unknown")
                    
            except Exception as e:
                logger.warning(f"⚠️ IP geolocation lookup failed: {e}")
            
            # Check threat intelligence
            threat_indicators = []
            
            # Check for high-risk countries
            if analysis.get("country", "").lower() in self.high_risk_countries:
                threat_indicators.append("High-risk country")
            
            # Check for suspicious ASNs
            if analysis.get("asn", "") in self.suspicious_asns:
                threat_indicators.append("Suspicious ASN")
            
            # Check for known malware networks
            if self._is_in_malware_network(ip_address):
                threat_indicators.append("Known malware network")
            
            analysis["ip_analysis"]["threat_intelligence"] = {
                "indicators": threat_indicators,
                "risk_score": len(threat_indicators) * 25
            }
            
        except Exception as e:
            logger.error(f"❌ IP analysis failed: {e}")
        
        return analysis
    
    async def _analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Analyze domain for geographic and threat intelligence"""
        analysis = {
            "domain_analysis": {
                "is_valid": False,
                "registration_info": {},
                "dns_records": {},
                "threat_intelligence": {}
            }
        }
        
        try:
            # Basic domain validation
            parsed = urlparse(f"http://{domain}")
            if parsed.netloc:
                analysis["domain_analysis"]["is_valid"] = True
                
                # Get WHOIS information
                try:
                    w = whois.whois(domain)
                    analysis["domain_analysis"]["registration_info"] = {
                        "registrar": w.registrar,
                        "creation_date": str(w.creation_date),
                        "expiration_date": str(w.expiration_date),
                        "country": w.country
                    }
                    
                    # Update main analysis if we have country info
                    if w.country:
                        analysis["country"] = w.country
                        
                except Exception as e:
                    logger.warning(f"⚠️ WHOIS lookup failed: {e}")
                
                # Get DNS records
                try:
                    dns_analysis = self._analyze_dns_records(domain)
                    analysis["domain_analysis"]["dns_records"] = dns_analysis
                    
                except Exception as e:
                    logger.warning(f"⚠️ DNS analysis failed: {e}")
                
                # Check threat intelligence
                threat_indicators = []
                
                # Check for high-risk countries
                if analysis.get("country", "").lower() in self.high_risk_countries:
                    threat_indicators.append("High-risk country registration")
                
                # Check for suspicious domain patterns
                if self._is_suspicious_domain(domain):
                    threat_indicators.append("Suspicious domain pattern")
                
                analysis["domain_analysis"]["threat_intelligence"] = {
                    "indicators": threat_indicators,
                    "risk_score": len(threat_indicators) * 20
                }
                
        except Exception as e:
            logger.error(f"❌ Domain analysis failed: {e}")
        
        return analysis
    
    def _analyze_dns_records(self, domain: str) -> Dict[str, Any]:
        """Analyze DNS records for suspicious patterns"""
        analysis = {
            "a_records": [],
            "mx_records": [],
            "txt_records": [],
            "ns_records": [],
            "suspicious_patterns": []
        }
        
        try:
            # A records
            try:
                a_records = dns.resolver.resolve(domain, 'A')
                analysis["a_records"] = [str(record) for record in a_records]
            except:
                pass
            
            # MX records
            try:
                mx_records = dns.resolver.resolve(domain, 'MX')
                analysis["mx_records"] = [str(record.exchange) for record in mx_records]
            except:
                pass
            
            # TXT records
            try:
                txt_records = dns.resolver.resolve(domain, 'TXT')
                analysis["txt_records"] = [str(record) for record in txt_records]
            except:
                pass
            
            # NS records
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                analysis["ns_records"] = [str(record) for record in ns_records]
            except:
                pass
            
            # Check for suspicious patterns
            suspicious_patterns = []
            
            # Check for dynamic DNS providers
            dynamic_dns = ['dyndns', 'no-ip', 'dynu', 'freedns', 'duckdns']
            for record in analysis["ns_records"]:
                if any(provider in record.lower() for provider in dynamic_dns):
                    suspicious_patterns.append("Dynamic DNS provider detected")
            
            # Check for suspicious IP ranges
            for ip in analysis["a_records"]:
                if self._is_suspicious_ip(ip):
                    suspicious_patterns.append("Suspicious IP range")
            
            analysis["suspicious_patterns"] = suspicious_patterns
            
        except Exception as e:
            logger.warning(f"⚠️ DNS analysis failed: {e}")
        
        return analysis
    
    async def _perform_ai_analysis(self, ip_address: str, domain: str, basic_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Perform AI-powered geographic analysis using Ollama"""
        try:
            # Create comprehensive prompt for AI analysis
            prompt = self._create_ai_analysis_prompt(ip_address, domain, basic_analysis)
            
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
            logger.error(f"❌ AI geographic analysis failed: {e}")
            return {}
    
    def _create_ai_analysis_prompt(self, ip_address: str, domain: str, basic_analysis: Dict[str, Any]) -> str:
        """Create prompt for AI geographic analysis"""
        prompt = f"""You are an expert cybersecurity analyst specializing in geographic threat intelligence. Analyze this target for geographic-based security threats and provide a detailed assessment.

TARGET INFORMATION:
- IP Address: {ip_address or "Not provided"}
- Domain: {domain or "Not provided"}

BASIC ANALYSIS RESULTS:
{basic_analysis}

Please provide a comprehensive analysis in JSON format with the following structure:
{{
    "geographic_threat_assessment": {{
        "overall_risk": "low|medium|high|critical",
        "geographic_risk_factors": ["list of geographic risk factors"],
        "confidence": 0.0-1.0,
        "threat_indicators": ["list of specific threat indicators"]
    }},
    "intelligence_analysis": {{
        "country_risk": "low|medium|high|critical",
        "isp_analysis": "legitimate|suspicious|unknown",
        "asn_analysis": "legitimate|suspicious|unknown",
        "infrastructure_analysis": "legitimate|suspicious|unknown"
    }},
    "threat_attribution": {{
        "attribution_confidence": "low|medium|high",
        "potential_actors": ["list of potential threat actors"],
        "motivation": "financial|criminal|state-sponsored|hacktivist|unknown"
    }},
    "recommendations": [
        "list of specific security recommendations"
    ],
    "explanation": "detailed explanation of findings and reasoning"
}}

Focus on:
1. Geographic risk factors and country-based threats
2. ISP and ASN reputation analysis
3. Infrastructure and hosting analysis
4. Threat actor attribution and motivation
5. Regional cyber threat patterns
6. Infrastructure security implications

Provide a thorough analysis that would help identify geographic-based security threats."""

        return prompt
    
    async def _perform_urlhaus_analysis(self, ip_address: str, domain: str, basic_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Perform URLhaus threat intelligence analysis on IP and domain"""
        urlhaus_results = {
            "ip_malicious": False,
            "domain_malicious": False,
            "threat_details": [],
            "overall_threat_score": 0
        }
        
        try:
            # Check domain if available
            if domain and domain != "unknown":
                try:
                    # Create a test URL with the domain
                    test_url = f"http://{domain}"
                    urlhaus_result = self.urlhaus_service.query_url(test_url)
                    
                    if urlhaus_result.get("is_malicious", False):
                        urlhaus_results["domain_malicious"] = True
                        urlhaus_results["threat_details"].append({
                            "target": domain,
                            "type": "domain",
                            "threat_type": urlhaus_result.get("threat_type", "unknown"),
                            "confidence": urlhaus_result.get("confidence", 0.0),
                            "tags": urlhaus_result.get("tags", [])
                        })
                        urlhaus_results["overall_threat_score"] += urlhaus_result.get("confidence", 0.0)
                        
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus domain check failed for {domain}: {e}")
            
            # Check IP if available (create a test URL with IP)
            if ip_address and ip_address != "unknown":
                try:
                    test_url = f"http://{ip_address}"
                    urlhaus_result = self.urlhaus_service.query_url(test_url)
                    
                    if urlhaus_result.get("is_malicious", False):
                        urlhaus_results["ip_malicious"] = True
                        urlhaus_results["threat_details"].append({
                            "target": ip_address,
                            "type": "ip",
                            "threat_type": urlhaus_result.get("threat_type", "unknown"),
                            "confidence": urlhaus_result.get("confidence", 0.0),
                            "tags": urlhaus_result.get("tags", [])
                        })
                        urlhaus_results["overall_threat_score"] += urlhaus_result.get("confidence", 0.0)
                        
                except Exception as e:
                    logger.warning(f"⚠️ URLhaus IP check failed for {ip_address}: {e}")
            
            # Normalize threat score
            if urlhaus_results["threat_details"]:
                urlhaus_results["overall_threat_score"] /= len(urlhaus_results["threat_details"])
            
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
                    "geographic_threat_assessment": {
                        "overall_risk": "unknown",
                        "geographic_risk_factors": ["AI analysis completed but parsing failed"],
                        "confidence": 0.5,
                        "threat_indicators": []
                    },
                    "intelligence_analysis": {
                        "country_risk": "unknown",
                        "isp_analysis": "unknown",
                        "asn_analysis": "unknown",
                        "infrastructure_analysis": "unknown"
                    },
                    "threat_attribution": {
                        "attribution_confidence": "low",
                        "potential_actors": [],
                        "motivation": "unknown"
                    },
                    "recommendations": ["Review geographic intelligence carefully"],
                    "explanation": ai_response
                }
                
        except Exception as e:
            logger.error(f"❌ Failed to parse AI response: {e}")
            return {
                "error": f"Failed to parse AI response: {str(e)}",
                "raw_response": ai_response
            }
    
    def _combine_analysis_results(self, basic_analysis: Dict[str, Any], ai_analysis: Dict[str, Any], urlhaus_analysis: Dict[str, Any] = None) -> Dict[str, Any]:
        """Combine basic, AI, and URLhaus analysis results"""
        combined = {
            "basic_risk_score": len(basic_analysis.get("risk_indicators", [])),
            "country_risk": basic_analysis.get("country", "unknown") in self.high_risk_countries,
            "ai_confidence": ai_analysis.get("geographic_threat_assessment", {}).get("confidence", 0.0),
            "ai_risk_level": ai_analysis.get("geographic_threat_assessment", {}).get("overall_risk", "unknown"),
            "threat_indicators": basic_analysis.get("risk_indicators", [])
        }
        
        # Add URLhaus data if available
        if urlhaus_analysis:
            combined.update({
                "urlhaus_ip_malicious": urlhaus_analysis.get("ip_malicious", False),
                "urlhaus_domain_malicious": urlhaus_analysis.get("domain_malicious", False),
                "urlhaus_threat_score": urlhaus_analysis.get("overall_threat_score", 0.0),
                "urlhaus_threat_details": urlhaus_analysis.get("threat_details", [])
            })
        
        return combined
    
    def _calculate_risk_assessment(self, combined_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate final risk assessment"""
        # Calculate risk score
        risk_score = 0
        
        # Basic risk indicators
        risk_score += combined_analysis.get("basic_risk_score", 0) * 20
        
        # Country risk
        if combined_analysis.get("country_risk", False):
            risk_score += 40
        
        # AI assessment
        ai_confidence = combined_analysis.get("ai_confidence", 0.0)
        ai_risk_level = combined_analysis.get("ai_risk_level", "unknown")
        
        if ai_risk_level == "critical":
            risk_score += int(ai_confidence * 60)
        elif ai_risk_level == "high":
            risk_score += int(ai_confidence * 40)
        elif ai_risk_level == "medium":
            risk_score += int(ai_confidence * 20)
        
        # URLhaus threat intelligence assessment
        urlhaus_ip_malicious = combined_analysis.get("urlhaus_ip_malicious", False)
        urlhaus_domain_malicious = combined_analysis.get("urlhaus_domain_malicious", False)
        urlhaus_threat_score = combined_analysis.get("urlhaus_threat_score", 0.0)
        
        if urlhaus_ip_malicious or urlhaus_domain_malicious:
            risk_score += 50  # High weight for confirmed malicious IP/domain
            risk_score += int(urlhaus_threat_score * 30)  # Additional weight based on threat score
        
        # Determine risk level
        if risk_score >= 80:
            risk_level = "critical"
        elif risk_score >= 60:
            risk_level = "high"
        elif risk_score >= 40:
            risk_level = "medium"
        elif risk_score >= 20:
            risk_level = "low"
        else:
            risk_level = "safe"
        
        return {
            "risk_level": risk_level,
            "risk_score": risk_score,
            "confidence": min(0.95, (risk_score / 100) + (ai_confidence * 0.3))
        }
    
    def _calculate_risk_indicators(self, analysis: Dict[str, Any]) -> List[str]:
        """Calculate risk indicators from analysis"""
        indicators = []
        
        # Country-based risks
        if analysis.get("country", "").lower() in self.high_risk_countries:
            indicators.append("High-risk country")
        
        # ASN-based risks
        if analysis.get("asn", "") in self.suspicious_asns:
            indicators.append("Suspicious ASN")
        
        # ISP-based risks
        if "dynamic" in analysis.get("isp", "").lower():
            indicators.append("Dynamic ISP")
        
        # Domain-based risks
        if analysis.get("domain_analysis", {}).get("threat_intelligence", {}).get("indicators"):
            indicators.extend(analysis["domain_analysis"]["threat_intelligence"]["indicators"])
        
        # IP-based risks
        if analysis.get("ip_analysis", {}).get("threat_intelligence", {}).get("indicators"):
            indicators.extend(analysis["ip_analysis"]["threat_intelligence"]["indicators"])
        
        return indicators
    
    def _is_in_malware_network(self, ip_address: str) -> bool:
        """Check if IP is in known malware network"""
        # Simple implementation - in production, use proper IP range checking
        for network in self.known_malware_networks:
            if network.split('/')[0] in ip_address:
                return True
        return False
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check if domain has suspicious patterns"""
        suspicious_patterns = [
            'bitcoin', 'wallet', 'secure', 'verify', 'login',
            'bank', 'paypal', 'amazon', 'microsoft', 'apple'
        ]
        
        domain_lower = domain.lower()
        return any(pattern in domain_lower for pattern in suspicious_patterns)
    
    def _is_suspicious_ip(self, ip_address: str) -> bool:
        """Check if IP is suspicious"""
        # Check for private IPs
        if ip_address.startswith(('10.', '172.16.', '192.168.')):
            return True
        
        # Check for reserved IPs
        if ip_address.startswith(('127.', '169.254.')):
            return True
        
        return False 