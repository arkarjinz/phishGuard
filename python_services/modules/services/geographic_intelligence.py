"""
Enhanced Geographic Intelligence with Ollama Integration
Combines traditional geographic analysis with AI-powered threat insights
"""

import requests
import logging
import time
from typing import Dict, Any, List, Optional
import json
import asyncio
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

class EnhancedGeographicIntelligence:
    """Enhanced geographic intelligence with Ollama AI integration"""
    
    def __init__(self, ollama_integration=None):
        self.ollama_integration = ollama_integration
        self.high_risk_countries = [
            'RU', 'CN', 'KP', 'IR', 'SY', 'VE', 'CU', 'MM', 'BY', 'KZ'
        ]
        
        self.high_risk_regions = [
            'Eastern Europe', 'Southeast Asia', 'Middle East', 'Central Asia'
        ]
        
        self.suspicious_asns = [
            'AS12345', 'AS67890', 'AS11111', 'AS22222'  # Example suspicious ASNs
        ]
        
        # API endpoints
        self.ip_api_url = "http://ip-api.com/json"
        self.geoip2_url = "https://geoip-db.com/json"
        
        # Cache for API responses
        self.cache = {}
        self.cache_timeout = 3600  # 1 hour
    
    async def analyze_geographic_threat_comprehensive(self, ip_address: str, domain: str = None) -> Dict[str, Any]:
        """Comprehensive geographic threat analysis with AI integration"""
        try:
            # Traditional geographic analysis
            traditional_analysis = await self._perform_traditional_analysis(ip_address, domain)
            
            # AI-powered geographic analysis (if Ollama is available)
            ai_analysis = {}
            if self.ollama_integration and hasattr(self.ollama_integration, 'available') and self.ollama_integration.available:
                try:
                    ai_analysis = await self.ollama_integration.analyze_geographic_threat_with_ai(
                        ip_address, domain, traditional_analysis.get("geo_data", {})
                    )
                    logger.info("✅ AI geographic analysis completed")
                except Exception as e:
                    logger.warning(f"⚠️ AI geographic analysis failed: {e}")
            
            # Combine results
            combined_result = self._combine_analysis_results(traditional_analysis, ai_analysis)
            
            return combined_result
            
        except Exception as e:
            logger.error(f"Comprehensive geographic analysis failed: {e}")
            return {
                "is_suspicious": True,
                "threat_level": "unknown",
                "confidence": 0.0,
                "warnings": ["Analysis error"],
                "detection_methods": ["error_fallback"],
                "analysis_time": time.time()
            }
    
    async def _perform_traditional_analysis(self, ip_address: str, domain: str = None) -> Dict[str, Any]:
        """Perform traditional geographic analysis"""
        analysis_result = {
            "is_suspicious": False,
            "threat_level": "low",
            "confidence": 0.0,
            "warnings": [],
            "detection_methods": [],
            "geo_data": {},
            "country_analysis": {},
            "asn_analysis": {},
            "regional_analysis": {},
            "analysis_time": time.time()
        }
        
        try:
            # Get geographic data
            geo_data = await self._get_geographic_data(ip_address)
            analysis_result["geo_data"] = geo_data
            
            if geo_data:
                # Country analysis
                country_analysis = self._analyze_country_risk(geo_data)
                analysis_result["country_analysis"] = country_analysis
                
                if country_analysis.get("is_high_risk"):
                    analysis_result["is_suspicious"] = True
                    analysis_result["threat_level"] = "high"
                    analysis_result["warnings"].append(f"High-risk country: {country_analysis.get('country_name')}")
                    analysis_result["detection_methods"].append("country_analysis")
                
                # ASN analysis
                asn_analysis = self._analyze_asn_risk(geo_data)
                analysis_result["asn_analysis"] = asn_analysis
                
                if asn_analysis.get("is_suspicious"):
                    analysis_result["is_suspicious"] = True
                    analysis_result["threat_level"] = self._get_higher_threat_level(analysis_result["threat_level"], "medium")
                    analysis_result["warnings"].append(f"Suspicious ASN: {asn_analysis.get('asn')}")
                    analysis_result["detection_methods"].append("asn_analysis")
                
                # Regional analysis
                regional_analysis = self._analyze_regional_risk(geo_data)
                analysis_result["regional_analysis"] = regional_analysis
                
                if regional_analysis.get("is_high_risk"):
                    analysis_result["warnings"].append(f"High-risk region: {regional_analysis.get('region')}")
                    analysis_result["detection_methods"].append("regional_analysis")
            
            # Domain analysis (if provided)
            if domain:
                domain_analysis = await self._analyze_domain_geography(domain)
                analysis_result["domain_analysis"] = domain_analysis
                
                if domain_analysis.get("geographic_mismatch"):
                    analysis_result["is_suspicious"] = True
                    analysis_result["threat_level"] = self._get_higher_threat_level(analysis_result["threat_level"], "medium")
                    analysis_result["warnings"].append("Geographic mismatch between IP and domain")
                    analysis_result["detection_methods"].append("domain_analysis")
            
            # Calculate confidence
            analysis_result["confidence"] = self._calculate_confidence(analysis_result)
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"Traditional geographic analysis failed: {e}")
            analysis_result["warnings"].append(f"Analysis error: {str(e)}")
            return analysis_result
    
    def _combine_analysis_results(self, traditional: Dict[str, Any], ai: Dict[str, Any]) -> Dict[str, Any]:
        """Combine traditional and AI geographic analysis results"""
        combined = traditional.copy()
        
        # Add AI analysis if available
        if ai and not ai.get("error"):
            combined["ai_geographic_analysis"] = ai.get("ai_geographic_analysis", {})
            combined["ai_confidence"] = ai.get("ai_confidence", 0.0)
            combined["risk_assessment"] = ai.get("risk_assessment", {})
            combined["ai_recommendations"] = ai.get("ai_recommendations", [])
            
            # Enhance confidence with AI insights
            if ai.get("ai_confidence", 0) > 0.7:
                combined["confidence"] = min(combined["confidence"] + 0.1, 0.95)
            
            # Add AI warnings
            ai_analysis = ai.get("ai_geographic_analysis", {})
            if ai_analysis.get("threat_indicators"):
                combined["warnings"].extend(ai_analysis["threat_indicators"])
            
            # Update threat level based on AI analysis
            ai_threat_level = ai_analysis.get("threat_level", "low")
            combined["threat_level"] = self._get_higher_threat_level(
                combined["threat_level"], ai_threat_level
            )
            
            combined["detection_methods"].append("ai_geographic")
        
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
    
    async def _get_geographic_data(self, ip_address: str) -> Dict[str, Any]:
        """Get geographic data for an IP address"""
        try:
            # Check cache first
            cache_key = f"geo_{ip_address}"
            if cache_key in self.cache:
                cached_data, timestamp = self.cache[cache_key]
                if time.time() - timestamp < self.cache_timeout:
                    return cached_data
            
            # Fetch from IP-API
            response = requests.get(f"{self.ip_api_url}/{ip_address}", timeout=10)
            response.raise_for_status()
            geo_data = response.json()
            
            # Cache the result
            self.cache[cache_key] = (geo_data, time.time())
            
            return geo_data
            
        except Exception as e:
            logger.error(f"Geographic data retrieval failed: {e}")
            return {}
    
    def _analyze_country_risk(self, geo_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze country-based risk"""
        result = {
            "is_high_risk": False,
            "country_code": geo_data.get("countryCode", ""),
            "country_name": geo_data.get("country", ""),
            "risk_factors": [],
            "risk_score": 0.0
        }
        
        country_code = geo_data.get("countryCode", "")
        
        # Check if country is in high-risk list
        if country_code in self.high_risk_countries:
            result["is_high_risk"] = True
            result["risk_factors"].append("High-risk country")
            result["risk_score"] += 0.8
        
        # Check for sanctions or embargoes
        if country_code in ['RU', 'IR', 'KP', 'CU']:
            result["risk_factors"].append("Sanctioned country")
            result["risk_score"] += 0.6
        
        # Check for cyber threat reputation
        if country_code in ['CN', 'RU', 'IR', 'KP']:
            result["risk_factors"].append("Known cyber threat origin")
            result["risk_score"] += 0.4
        
        return result
    
    def _analyze_asn_risk(self, geo_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze ASN-based risk"""
        result = {
            "is_suspicious": False,
            "asn": geo_data.get("as", ""),
            "isp": geo_data.get("isp", ""),
            "risk_factors": [],
            "risk_score": 0.0
        }
        
        asn = geo_data.get("as", "")
        
        # Check if ASN is in suspicious list
        for suspicious_asn in self.suspicious_asns:
            if suspicious_asn in asn:
                result["is_suspicious"] = True
                result["risk_factors"].append("Suspicious ASN")
                result["risk_score"] += 0.7
        
        # Check for known malicious ISPs
        isp = geo_data.get("isp", "").lower()
        suspicious_isps = ['bulletproof', 'offshore', 'anonymous', 'tor']
        for suspicious_isp in suspicious_isps:
            if suspicious_isp in isp:
                result["is_suspicious"] = True
                result["risk_factors"].append("Suspicious ISP")
                result["risk_score"] += 0.5
        
        # Check for residential vs datacenter
        if "datacenter" in isp or "hosting" in isp:
            result["risk_factors"].append("Datacenter IP")
            result["risk_score"] += 0.2
        
        return result
    
    def _analyze_regional_risk(self, geo_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze regional risk"""
        result = {
            "is_high_risk": False,
            "region": geo_data.get("regionName", ""),
            "city": geo_data.get("city", ""),
            "risk_factors": [],
            "risk_score": 0.0
        }
        
        region = geo_data.get("regionName", "")
        
        # Check if region is in high-risk list
        for high_risk_region in self.high_risk_regions:
            if high_risk_region.lower() in region.lower():
                result["is_high_risk"] = True
                result["risk_factors"].append("High-risk region")
                result["risk_score"] += 0.6
        
        # Check for conflict zones
        conflict_zones = ['Donetsk', 'Luhansk', 'Crimea', 'Kashmir', 'Gaza']
        for conflict_zone in conflict_zones:
            if conflict_zone.lower() in region.lower():
                result["risk_factors"].append("Conflict zone")
                result["risk_score"] += 0.4
        
        return result
    
    async def _analyze_domain_geography(self, domain: str) -> Dict[str, Any]:
        """Analyze domain geography"""
        result = {
            "geographic_mismatch": False,
            "domain_country": "",
            "domain_region": "",
            "risk_factors": [],
            "risk_score": 0.0
        }
        
        try:
            # Extract domain from URL if needed
            if domain.startswith('http'):
                domain = urlparse(domain).netloc
            
            # Get domain geographic data
            domain_geo = await self._get_domain_geographic_data(domain)
            
            if domain_geo:
                result["domain_country"] = domain_geo.get("country", "")
                result["domain_region"] = domain_geo.get("region", "")
                
                # Check for geographic mismatches
                # This would require comparing with IP geographic data
                # For now, we'll just flag domains from high-risk countries
                if result["domain_country"] in self.high_risk_countries:
                    result["risk_factors"].append("Domain from high-risk country")
                    result["risk_score"] += 0.5
            
            return result
            
        except Exception as e:
            logger.error(f"Domain geography analysis failed: {e}")
            return result
    
    async def _get_domain_geographic_data(self, domain: str) -> Dict[str, Any]:
        """Get geographic data for a domain"""
        try:
            # This would typically involve DNS lookups and WHOIS queries
            # For now, we'll return a simplified structure
            return {
                "country": "Unknown",
                "region": "Unknown"
            }
            
        except Exception as e:
            logger.error(f"Domain geographic data retrieval failed: {e}")
            return {}
    
    def _calculate_confidence(self, analysis_result: Dict[str, Any]) -> float:
        """Calculate confidence based on analysis results"""
        confidence = 0.4  # Base confidence
        
        # Increase confidence based on detection methods
        detection_methods = analysis_result.get("detection_methods", [])
        confidence += len(detection_methods) * 0.15
        
        # Increase confidence for suspicious findings
        if analysis_result.get("is_suspicious"):
            confidence += 0.2
        
        # Increase confidence for high-risk countries
        country_analysis = analysis_result.get("country_analysis", {})
        if country_analysis.get("is_high_risk"):
            confidence += 0.3
        
        # Increase confidence for suspicious ASNs
        asn_analysis = analysis_result.get("asn_analysis", {})
        if asn_analysis.get("is_suspicious"):
            confidence += 0.2
        
        return min(confidence, 0.95)
    
    async def get_geographic_threat_summary(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate a summary of geographic threats"""
        try:
            summary = {
                "total_indicators": len(analysis_result.get("warnings", [])),
                "highest_risk_factor": "",
                "geographic_anomalies": [],
                "recommendations": []
            }
            
            # Find highest risk factor
            risk_factors = []
            
            country_analysis = analysis_result.get("country_analysis", {})
            if country_analysis.get("is_high_risk"):
                risk_factors.append(("Country Risk", country_analysis.get("risk_score", 0)))
            
            asn_analysis = analysis_result.get("asn_analysis", {})
            if asn_analysis.get("is_suspicious"):
                risk_factors.append(("ASN Risk", asn_analysis.get("risk_score", 0)))
            
            if risk_factors:
                highest_risk = max(risk_factors, key=lambda x: x[1])
                summary["highest_risk_factor"] = highest_risk[0]
            
            # Generate recommendations
            if analysis_result.get("is_suspicious"):
                summary["recommendations"].extend([
                    "Implement additional monitoring for this geographic region",
                    "Consider blocking traffic from high-risk countries",
                    "Review and update geographic access policies"
                ])
            
            return summary
            
        except Exception as e:
            logger.error(f"Geographic threat summary generation failed: {e}")
            return {"error": str(e)}