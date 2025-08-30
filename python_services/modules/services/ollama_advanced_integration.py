"""
Advanced Ollama Integration Service
Combines all advanced features with Ollama AI capabilities
"""

import logging
import requests
import base64
import json
import time
from typing import Dict, Any, List, Optional, Union
from pathlib import Path
import asyncio

logger = logging.getLogger(__name__)

class OllamaAdvancedIntegration:
    """Advanced Ollama integration for all PhishGuard features"""
    
    def __init__(self, base_url: str = "http://localhost:11434"):
        self.base_url = base_url
        self.session = requests.Session()
        self.session.timeout = 60  # Increased timeout for complex operations
        
        # Available models
        self.models = {
            "vision": "gemma3:4b",  # Vision model for image analysis
            "text": "gemma3:4b",    # Text model for general responses
            "code": "gemma3:4b",    # Code model for technical analysis
            "security": "gemma3:4b" # Security model for threat analysis
        }
        
        # Check availability and load models
        self.available = self._check_availability()
        if self.available:
            self._load_models()
    
    def _check_availability(self) -> bool:
        """Check if Ollama is available"""
        try:
            response = self.session.get(f"{self.base_url}/api/tags", timeout=5)
            response.raise_for_status()
            logger.info("✅ Ollama is available for advanced features")
            return True
        except Exception as e:
            logger.warning(f"⚠️ Ollama not available: {e}")
            return False
    
    def _load_models(self):
        """Load and verify available models"""
        try:
            response = self.session.get(f"{self.base_url}/api/tags")
            response.raise_for_status()
            available_models = [model['name'] for model in response.json().get('models', [])]
            
            # Check which models are available
            for model_type, model_name in self.models.items():
                if model_name in available_models:
                    logger.info(f"✅ {model_type} model available: {model_name}")
                else:
                    logger.warning(f"⚠️ {model_type} model not found: {model_name}")
            
        except Exception as e:
            logger.error(f"❌ Failed to load models: {e}")
    
    async def analyze_email_with_ai(self, email_content: str, email_headers: str = None) -> Dict[str, Any]:
        """Analyze email using Ollama AI"""
        try:
            # Create comprehensive prompt for email analysis
            prompt = self._create_email_analysis_prompt(email_content, email_headers)
            
            # Get AI analysis
            ai_analysis = await self._generate_ai_response(prompt, self.models["security"])
            
            # Parse AI response
            analysis_result = self._parse_email_analysis(ai_analysis)
            
            return {
                "ai_analysis": analysis_result,
                "ai_confidence": analysis_result.get("confidence", 0.0),
                "ai_recommendations": analysis_result.get("recommendations", []),
                "ai_explanation": analysis_result.get("explanation", ""),
                "analysis_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"AI email analysis failed: {e}")
            return {"error": str(e)}
    
    def _create_email_analysis_prompt(self, email_content: str, email_headers: str = None) -> str:
        """Create comprehensive email analysis prompt"""
        prompt = """You are an expert cybersecurity analyst specializing in email threat detection. Analyze the following email for phishing indicators and security threats.

EMAIL CONTENT:
{email_content}

EMAIL HEADERS:
{email_headers}

Please provide a detailed analysis in JSON format with the following structure:
{{
    "threat_level": "low|medium|high|critical",
    "is_phishing": true/false,
    "confidence": 0.0-1.0,
    "indicators": [
        "list of specific threat indicators found"
    ],
    "suspicious_patterns": [
        "list of suspicious patterns detected"
    ],
    "sender_analysis": {{
        "authenticity": "legitimate|suspicious|malicious",
        "domain_reputation": "good|neutral|poor",
        "authentication_status": "pass|fail|unknown"
    }},
    "content_analysis": {{
        "urgency_level": "low|medium|high",
        "financial_pressure": true/false,
        "grammar_quality": "good|poor|suspicious",
        "link_analysis": "safe|suspicious|malicious"
    }},
    "recommendations": [
        "list of specific recommendations"
    ],
    "explanation": "detailed explanation of findings"
}}

Focus on:
1. Email authentication (SPF, DKIM, DMARC)
2. Suspicious sender patterns
3. Urgency and pressure tactics
4. Suspicious links and domains
5. Grammar and spelling errors
6. Brand impersonation attempts
7. Financial or personal information requests

Provide a thorough analysis that would help a security analyst make an informed decision."""

        return prompt.format(
            email_content=email_content,
            email_headers=email_headers or "No headers provided"
        )
    
    async def analyze_image_with_vision(self, image_path: str, context: str = "") -> Dict[str, Any]:
        """Analyze image using Ollama vision model via chat API"""
        try:
            # Encode image to base64
            image_base64 = self._encode_image_to_base64(image_path)
            
            # Create vision analysis prompt
            prompt = self._create_image_analysis_prompt(context)
            
            # Use Ollama chat API with images
            vision_analysis = await self._generate_vision_chat_response(prompt, image_base64)
            
            # Parse vision response
            analysis_result = self._parse_vision_analysis(vision_analysis)
            
            return {
                "vision_analysis": analysis_result,
                "ai_confidence": analysis_result.get("confidence", 0.0),
                "detected_elements": analysis_result.get("detected_elements", []),
                "threat_indicators": analysis_result.get("threat_indicators", []),
                "ai_recommendations": analysis_result.get("recommendations", []),
                "analysis_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"Vision analysis failed: {e}")
            return {"error": str(e)}
    
    def _encode_image_to_base64(self, image_path: str) -> str:
        """Encode image to base64 for Ollama vision model"""
        try:
            with open(image_path, "rb") as image_file:
                encoded_string = base64.b64encode(image_file.read()).decode('utf-8')
            return encoded_string
        except Exception as e:
            logger.error(f"Image encoding failed: {e}")
            raise
    
    def _create_image_analysis_prompt(self, context: str = "") -> str:
        """Create image analysis prompt for vision model"""
        prompt = f"""You are an expert cybersecurity analyst with advanced image analysis capabilities. Analyze this image for security threats, phishing indicators, and suspicious content.

CONTEXT: {context if context else "General security analysis"}

Please provide a detailed analysis in JSON format with the following structure:
{{
    "threat_level": "low|medium|high|critical",
    "is_suspicious": true/false,
    "confidence": 0.0-1.0,
    "detected_elements": [
        "list of all elements detected in the image"
    ],
    "text_content": [
        "all text found in the image"
    ],
    "threat_indicators": [
        "specific security threats or suspicious elements"
    ],
    "visual_analysis": {{
        "forms_detected": true/false,
        "logos_detected": true/false,
        "suspicious_patterns": [
            "list of suspicious visual patterns"
        ],
        "color_analysis": "description of color patterns"
    }},
    "brand_impersonation": {{
        "detected": true/false,
        "brands": ["list of brands being impersonated"]
    }},
    "recommendations": [
        "specific security recommendations"
    ],
    "explanation": "detailed explanation of findings"
}}

Focus on:
1. Login forms and input fields
2. Brand logos and impersonation
3. Suspicious text content
4. Urgency indicators
5. Financial or personal information requests
6. Suspicious visual patterns
7. Malicious links or QR codes

Provide a comprehensive analysis that would help identify phishing attempts and security threats. Respond only with the JSON analysis."""

        return prompt
    
    async def analyze_geographic_threat_with_ai(self, ip_address: str, domain: str = None, 
                                              geo_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """Analyze geographic threat using AI"""
        try:
            # Create geographic analysis prompt
            prompt = self._create_geographic_analysis_prompt(ip_address, domain, geo_data)
            
            # Get AI analysis
            ai_analysis = await self._generate_ai_response(prompt, self.models["security"])
            
            # Parse AI response
            analysis_result = self._parse_geographic_analysis(ai_analysis)
            
            return {
                "ai_geographic_analysis": analysis_result,
                "ai_confidence": analysis_result.get("confidence", 0.0),
                "risk_assessment": analysis_result.get("risk_assessment", {}),
                "ai_recommendations": analysis_result.get("recommendations", []),
                "analysis_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"AI geographic analysis failed: {e}")
            return {"error": str(e)}
    
    def _create_geographic_analysis_prompt(self, ip_address: str, domain: str = None, 
                                         geo_data: Dict[str, Any] = None) -> str:
        """Create geographic analysis prompt"""
        prompt = f"""You are an expert cybersecurity analyst specializing in geographic threat intelligence. Analyze the following geographic data for security threats.

IP ADDRESS: {ip_address}
DOMAIN: {domain or "Not provided"}
GEOGRAPHIC DATA: {json.dumps(geo_data, indent=2) if geo_data else "No geographic data available"}

Please provide a detailed analysis in JSON format with the following structure:
{{
    "threat_level": "low|medium|high|critical",
    "geographic_risk": "low|medium|high",
    "confidence": 0.0-1.0,
    "risk_assessment": {{
        "country_risk": "low|medium|high",
        "region_risk": "low|medium|high",
        "asn_risk": "low|medium|high",
        "isp_risk": "low|medium|high"
    }},
    "threat_indicators": [
        "list of geographic threat indicators"
    ],
    "suspicious_patterns": [
        "list of suspicious geographic patterns"
    ],
    "recommendations": [
        "specific recommendations based on geographic analysis"
    ],
    "explanation": "detailed explanation of geographic threat assessment"
}}

Focus on:
1. High-risk countries and regions
2. Suspicious ASN patterns
3. Known malicious infrastructure locations
4. Geographic anomalies
5. ISP reputation
6. Historical threat data by location

Provide a thorough geographic threat assessment."""

        return prompt
    
    async def generate_predictive_insights(self, historical_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate predictive insights using AI"""
        try:
            # Create predictive analysis prompt
            prompt = self._create_predictive_analysis_prompt(historical_data)
            
            # Get AI analysis
            ai_analysis = await self._generate_ai_response(prompt, self.models["security"])
            
            # Parse AI response
            analysis_result = self._parse_predictive_analysis(ai_analysis)
            
            return {
                "ai_predictive_insights": analysis_result,
                "trend_analysis": analysis_result.get("trends", {}),
                "threat_predictions": analysis_result.get("predictions", []),
                "ai_recommendations": analysis_result.get("recommendations", []),
                "analysis_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"AI predictive analysis failed: {e}")
            return {"error": str(e)}
    
    def _create_predictive_analysis_prompt(self, historical_data: List[Dict[str, Any]]) -> str:
        """Create predictive analysis prompt"""
        # Summarize historical data
        data_summary = {
            "total_incidents": len(historical_data),
            "threat_types": {},
            "geographic_distribution": {},
            "time_patterns": {}
        }
        
        for incident in historical_data:
            threat_type = incident.get("threat_type", "unknown")
            data_summary["threat_types"][threat_type] = data_summary["threat_types"].get(threat_type, 0) + 1
        
        prompt = f"""You are an expert cybersecurity analyst specializing in threat prediction and trend analysis. Analyze the following historical threat data to predict future threats and trends.

HISTORICAL DATA SUMMARY:
{json.dumps(data_summary, indent=2)}

Please provide a detailed predictive analysis in JSON format with the following structure:
{{
    "prediction_confidence": 0.0-1.0,
    "trends": {{
        "threat_evolution": "description of how threats are evolving",
        "emerging_patterns": ["list of emerging threat patterns"],
        "seasonal_variations": "description of seasonal patterns"
    }},
    "predictions": [
        {{
            "threat_type": "type of predicted threat",
            "probability": 0.0-1.0,
            "timeframe": "predicted timeframe",
            "description": "detailed description"
        }}
    ],
    "risk_factors": [
        "list of key risk factors"
    ],
    "recommendations": [
        "specific recommendations for threat mitigation"
    ],
    "explanation": "detailed explanation of predictions and trends"
}}

Focus on:
1. Threat evolution patterns
2. Emerging attack vectors
3. Seasonal variations
4. Geographic threat shifts
5. Technology-based threats
6. Social engineering trends

Provide actionable insights for threat prediction and prevention."""

        return prompt
    
    async def _generate_ai_response(self, prompt: str, model: str) -> str:
        """Generate AI response from Ollama"""
        try:
            response = self.session.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": 0.3,  # Lower temperature for more consistent analysis
                        "top_p": 0.9,
                        "top_k": 40
                    }
                }
            )
            response.raise_for_status()
            return response.json().get('response', '')
            
        except Exception as e:
            logger.error(f"AI response generation failed: {e}")
            raise
    
    async def _generate_vision_chat_response(self, prompt: str, image_base64: str) -> str:
        """Generate vision analysis using Ollama chat API with images"""
        try:
            # Prepare the chat request with image
            payload = {
                "model": "llava",  # Use llava model for vision
                "messages": [
                    {
                        "role": "user",
                        "content": prompt,
                        "images": [image_base64]
                    }
                ],
                "stream": False,
                "options": {
                    "temperature": 0.3,
                    "top_p": 0.9,
                    "num_predict": 500
                }
            }
            
            logger.info("🤖 Generating vision analysis with Ollama chat API...")
            start_time = time.time()
            
            # Make request to Ollama chat API
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/api/chat", json=payload) as response:
                    response.raise_for_status()
                    result = await response.json()
                    generated_response = result.get('message', {}).get('content', '').strip()
            
            elapsed_time = time.time() - start_time
            logger.info(f"✅ Generated vision analysis in {elapsed_time:.2f}s")
            
            return generated_response
            
        except Exception as e:
            logger.error(f"Vision chat response generation failed: {e}")
            raise
    
    def _parse_email_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI email analysis response"""
        try:
            # Try to extract JSON from response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end != 0:
                json_str = ai_response[json_start:json_end]
                return json.loads(json_str)
            else:
                # Fallback parsing
                return self._fallback_parse_analysis(ai_response)
                
        except Exception as e:
            logger.error(f"Email analysis parsing failed: {e}")
            return self._fallback_parse_analysis(ai_response)
    
    def _parse_vision_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI vision analysis response"""
        try:
            # Try to extract JSON from response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end != 0:
                json_str = ai_response[json_start:json_end]
                return json.loads(json_str)
            else:
                # Fallback parsing
                return self._fallback_parse_analysis(ai_response)
                
        except Exception as e:
            logger.error(f"Vision analysis parsing failed: {e}")
            return self._fallback_parse_analysis(ai_response)
    
    def _parse_geographic_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI geographic analysis response"""
        try:
            # Try to extract JSON from response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end != 0:
                json_str = ai_response[json_start:json_end]
                return json.loads(json_str)
            else:
                # Fallback parsing
                return self._fallback_parse_analysis(ai_response)
                
        except Exception as e:
            logger.error(f"Geographic analysis parsing failed: {e}")
            return self._fallback_parse_analysis(ai_response)
    
    def _parse_predictive_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Parse AI predictive analysis response"""
        try:
            # Try to extract JSON from response
            json_start = ai_response.find('{')
            json_end = ai_response.rfind('}') + 1
            
            if json_start != -1 and json_end != 0:
                json_str = ai_response[json_start:json_end]
                return json.loads(json_str)
            else:
                # Fallback parsing
                return self._fallback_parse_analysis(ai_response)
                
        except Exception as e:
            logger.error(f"Predictive analysis parsing failed: {e}")
            return self._fallback_parse_analysis(ai_response)
    
    def _fallback_parse_analysis(self, ai_response: str) -> Dict[str, Any]:
        """Fallback parsing for AI responses"""
        # Simple keyword-based parsing
        response_lower = ai_response.lower()
        
        # Determine threat level
        if "critical" in response_lower:
            threat_level = "critical"
        elif "high" in response_lower:
            threat_level = "high"
        elif "medium" in response_lower:
            threat_level = "medium"
        else:
            threat_level = "low"
        
        # Determine confidence
        confidence = 0.5  # Default confidence
        
        return {
            "threat_level": threat_level,
            "confidence": confidence,
            "explanation": ai_response[:500] + "..." if len(ai_response) > 500 else ai_response,
            "recommendations": ["Review the analysis manually", "Check for additional indicators"]
        }
    
    async def generate_comprehensive_report(self, analysis_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive AI-powered security report"""
        try:
            # Create comprehensive report prompt
            prompt = self._create_comprehensive_report_prompt(analysis_data)
            
            # Get AI report
            ai_report = await self._generate_ai_response(prompt, self.models["security"])
            
            return {
                "ai_comprehensive_report": ai_report,
                "report_summary": self._extract_report_summary(ai_report),
                "generation_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"Comprehensive report generation failed: {e}")
            return {"error": str(e)}
    
    def _create_comprehensive_report_prompt(self, analysis_data: Dict[str, Any]) -> str:
        """Create comprehensive report prompt"""
        prompt = f"""You are an expert cybersecurity analyst. Generate a comprehensive security report based on the following analysis data.

ANALYSIS DATA:
{json.dumps(analysis_data, indent=2)}

Please provide a comprehensive security report in the following format:

# Security Analysis Report

## Executive Summary
[Brief overview of findings and recommendations]

## Threat Assessment
[Detailed threat analysis]

## Technical Analysis
[Technical details of findings]

## Recommendations
[Specific actionable recommendations]

## Risk Mitigation
[Steps to mitigate identified risks]

## Conclusion
[Summary and next steps]

Make the report professional, actionable, and suitable for both technical and non-technical audiences."""

        return prompt
    
    def _extract_report_summary(self, report: str) -> str:
        """Extract summary from comprehensive report"""
        # Extract executive summary section
        if "## Executive Summary" in report:
            start = report.find("## Executive Summary") + len("## Executive Summary")
            end = report.find("##", start)
            if end == -1:
                end = len(report)
            return report[start:end].strip()
        else:
            return report[:200] + "..." if len(report) > 200 else report 