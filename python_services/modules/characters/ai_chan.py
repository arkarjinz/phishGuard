"""
Ai Character for PhishGuard
Enhanced phishing detection with comprehensive local and external analysis
"""
import time
import logging
import re
from typing import Dict, Any, Optional, List
from urllib.parse import urlparse
import os
import base64
import tempfile
from datetime import datetime, timezone
import hashlib
import json
import uuid

logger = logging.getLogger(__name__)

class AIChan:
    """Ai character with enhanced phishing detection capabilities"""
    
    def __init__(self, rag_service, ollama_client=None, config=None):
        self.rag_service = rag_service
        self.config = config
        
        # Ensure Ollama client is properly initialized
        if ollama_client is None:
            from modules.services.ollama_client import OllamaClient
            self.ollama_client = OllamaClient(config=config)
        else:
            self.ollama_client = ollama_client
        
        # Initialize Ollama client to populate available models
        if self.ollama_client and self.ollama_client.available:
            try:
                # Don't try to initialize here - it will be done when needed
                logger.info(f"✅ Ollama client available, will initialize when needed")
            except Exception as e:
                logger.warning(f"⚠️ Ollama client initialization failed: {e}")
        
        # Verify Ollama client is available
        if not self.ollama_client.available:
            logger.warning("⚠️ Ollama client not available, some features may be limited")
        
        self.character_config = {
            "name": "Ai",
            "personality": "cheerful and enthusiastic",
            "style": "warm and encouraging"
        }
        
        # Initialize enhanced services for context memory, personality adaptation, and proactive detection
        self._initialize_enhanced_services()
        
        # Initialize topic detector for cross-referrals
        try:
            from modules.services.topic_detector import TopicDetector
            self.topic_detector = TopicDetector()
            logger.info("✅ Ai initialized with topic detection for cross-referrals")
        except Exception as e:
            logger.warning(f"⚠️ Ai topic detector initialization failed: {e}")
            self.topic_detector = None
        
        # Initialize enhanced analysis services
        try:
            from modules.services.ollama_advanced_integration import OllamaAdvancedIntegration
            from modules.services.email_analyzer import EnhancedEmailAnalyzer
            from modules.services.image_analyzer import EnhancedImageAnalyzer
            from modules.services.geographic_intelligence import EnhancedGeographicIntelligence
            from modules.services.predictive_analytics import PredictiveAnalytics
            from modules.services.urlhaus_service import URLhausService
            from modules.services.virustotal_official_service import VirusTotalOfficialService
            
            self.ollama_integration = OllamaAdvancedIntegration()
            self.enhanced_email_analyzer = EnhancedEmailAnalyzer(self.ollama_integration)
            self.enhanced_image_analyzer = EnhancedImageAnalyzer(self.ollama_integration)
            self.enhanced_geo_intelligence = EnhancedGeographicIntelligence(self.ollama_integration)
            self.predictive_analytics = PredictiveAnalytics(self.ollama_integration)
            
            # Initialize external services
            if not self.config:
                from modules.utils.config import Config
                self.config = Config()
            
            # Initialize URLhaus service
            try:
                self.urlhaus_service = URLhausService(self.config)
                logger.info("✅ URLhaus service initialized")
            except Exception as e:
                logger.warning(f"⚠️ URLhaus service initialization failed: {e}")
                self.urlhaus_service = None
            
            # Initialize VirusTotal service
            try:
                self.virustotal_service = VirusTotalOfficialService(self.config, self.ollama_client)
                logger.info("✅ VirusTotal service initialized")
            except Exception as e:
                logger.warning(f"⚠️ VirusTotal service initialization failed: {e}")
                self.virustotal_service = None
            
            logger.info("✅ Ai enhanced with advanced analysis features")
        except Exception as e:
            logger.warning(f"⚠️ Ai enhanced features initialization failed: {e}")
            self.ollama_integration = None
            self.enhanced_email_analyzer = None
            self.enhanced_image_analyzer = None
            self.enhanced_geo_intelligence = None
            self.predictive_analytics = None
            self.urlhaus_service = None
            self.virustotal_service = None
        
        # Initialize enhanced services
        try:
            from modules.services.enhanced_email_analyzer import EnhancedEmailAnalyzer
            self.enhanced_email_analyzer = EnhancedEmailAnalyzer(self.ollama_client, self.urlhaus_service)
            logger.info("✅ Enhanced email analyzer initialized with URLhaus")
        except Exception as e:
            logger.warning(f"⚠️ Enhanced email analyzer not available: {e}")
            self.enhanced_email_analyzer = None
        
        try:
            from modules.services.enhanced_predictive_analytics import EnhancedPredictiveAnalytics
            self.predictive_analytics = EnhancedPredictiveAnalytics(self.ollama_client, self.urlhaus_service)
            logger.info("✅ Enhanced predictive analytics initialized with URLhaus")
        except Exception as e:
            logger.warning(f"⚠️ Enhanced predictive analytics not available: {e}")
            self.predictive_analytics = None
        
        try:
            from modules.services.enhanced_geo_intelligence import EnhancedGeographicIntelligence
            self.enhanced_geo_intelligence = EnhancedGeographicIntelligence(self.ollama_client, self.urlhaus_service)
            logger.info("✅ Enhanced geographic intelligence initialized with URLhaus")
        except Exception as e:
            logger.warning(f"⚠️ Enhanced geographic intelligence not available: {e}")
            self.enhanced_geo_intelligence = None
        
        # Enhanced suspicious keywords for comprehensive analysis
        self.suspicious_keywords = [
            'login', 'signin', 'password', 'account', 'verify', 'secure',
            'update', 'upgrade', 'install', 'download', 'free', 'gift',
            'claim', 'prize', 'winner', 'lottery', 'urgent', 'immediate',
            'suspended', 'overdue', 'payment', 'charge', 'bill', 'debit',
            'credit', 'card', 'bank', 'paypal', 'amazon', 'ebay', 'apple',
            'microsoft', 'google', 'facebook', 'twitter', 'instagram'
        ]
        
        # Safe domains whitelist
        self.safe_domains = [
            'google.com', 'facebook.com', 'twitter.com', 'instagram.com',
            'linkedin.com', 'youtube.com', 'github.com', 'stackoverflow.com', 
            'microsoft.com', 'apple.com'
        ]
    
    def _initialize_enhanced_services(self):
        """Initialize enhanced services for context memory, personality adaptation, and proactive detection"""
        try:
            # Enhanced RAG service
            from modules.services.rag_service import RAGService
            self.enhanced_rag = RAGService(self.ollama_client, self.config)
            
            # Conversation manager
            from modules.services.conversation_manager import ConversationManager
            self.conversation_manager = ConversationManager(self.config)
            
            # Only initialize Ollama-dependent services if Ollama is available
            if self.ollama_client and self.ollama_client.available:
                # Personality adaptation
                from modules.services.personality_adaptation import PersonalityAdaptationService
                self.personality_adaptation = PersonalityAdaptationService(self.ollama_client)
                
                # Proactive threat detection
                from modules.services.proactive_threat_detection import ProactiveThreatDetectionService
                self.threat_detection = ProactiveThreatDetectionService(self.ollama_client)
                
                logger.info("✅ Ai enhanced services initialized with Ollama")
            else:
                logger.warning("⚠️ Ollama not available, enhanced services disabled")
                self.personality_adaptation = None
                self.threat_detection = None
            
        except Exception as e:
            logger.warning(f"⚠️ Ai enhanced services initialization failed: {e}")
            self.enhanced_rag = None
            self.conversation_manager = None
            self.personality_adaptation = None
            self.threat_detection = None
    
    async def analyze_url(self, url: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Analyze URL for phishing indicators with comprehensive local and external analysis"""
        try:
            # Parse URL
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            query = parsed.query.lower()
            logger.info(f"AI-chan analyzing domain: {domain}")
            
            # Get enhanced knowledge with threat intelligence integration
            enhanced_knowledge = await self.rag_service.get_enhanced_knowledge_with_threat_intelligence(
                f"analyze URL {url} for phishing", url
            )
            
            # Comprehensive local analysis
            analysis_result = self._perform_comprehensive_local_analysis(url, domain, path, query, context)
            
            # ENHANCED: Add geographic intelligence analysis
            if self.enhanced_geo_intelligence:
                try:
                    geo_analysis = await self.enhanced_geo_intelligence.analyze_domain_geography(domain)
                    analysis_result['geographic_analysis'] = geo_analysis
                except Exception as e:
                    logger.warning(f"⚠️ Geographic analysis failed: {e}")
            
            # ENHANCED: Add predictive analytics
            if self.predictive_analytics:
                try:
                    pred_analysis = await self.predictive_analytics.predict_threat_level(url, {})
                    analysis_result['predictive_analysis'] = pred_analysis
                except Exception as e:
                    logger.warning(f"⚠️ Predictive analysis failed: {e}")
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"AI-chan URL analysis failed: {e}")
            return {
                "error": "URL analysis failed",
                "character": "ai_chan",
                "analysis_method": "error_fallback"
            }
    
    async def analyze_url_enhanced(self, url: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Enhanced URL analysis using all available services"""
        try:
            logger.info(f"🔍 AI-chan performing enhanced URL analysis for: {url}")
            
            # Parse URL
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            query = parsed.query.lower()
            
            # Basic local analysis
            analysis_result = self._perform_comprehensive_local_analysis(url, domain, path, query, context)
            
            # Add AI-chan's personality and character info
            analysis_result['character'] = 'ai_chan'
            analysis_result['analysis_method'] = 'enhanced_url_analysis'
            analysis_result['using_advanced_features'] = True
            analysis_result['analysis_time'] = time.time()  # Add missing field
            
            # Generate AI-chan's response
            response = await self._generate_url_response(analysis_result)
            analysis_result['ai_chan_response'] = response
            
            # Set using_ollama flag based on whether Ollama was used
            analysis_result['using_ollama'] = (self.ollama_client is not None and 
                                             hasattr(self.ollama_client, 'available') and 
                                             self.ollama_client.available)
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"AI-chan enhanced URL analysis failed: {e}")
            return {
                "error": "Enhanced URL analysis failed",
                "character": "ai_chan",
                "analysis_method": "error_fallback"
            }
    
    def _perform_comprehensive_local_analysis(self, url: str, domain: str, path: str, query: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Perform comprehensive local analysis of URL"""
        is_suspicious = False
        threat_level = "low"
        confidence = 0.5
        warnings = []
        detection_methods = []
        analysis_details = []
        
        # 1. Domain Analysis
        domain_analysis = self._analyze_domain(domain)
        if domain_analysis['is_suspicious']:
            is_suspicious = True
            threat_level = max(threat_level, domain_analysis['threat_level'])
            warnings.extend(domain_analysis['warnings'])
            detection_methods.extend(domain_analysis['detection_methods'])
            analysis_details.append(domain_analysis['details'])
        
        # 2. Path Analysis
        path_analysis = self._analyze_path(path)
        if path_analysis['is_suspicious']:
            is_suspicious = True
            threat_level = max(threat_level, path_analysis['threat_level'])
            warnings.extend(path_analysis['warnings'])
            detection_methods.extend(path_analysis['detection_methods'])
            analysis_details.append(path_analysis['details'])
        
        # 3. Query Parameter Analysis
        query_analysis = self._analyze_query_parameters(query)
        if query_analysis['is_suspicious']:
            is_suspicious = True
            threat_level = max(threat_level, query_analysis['threat_level'])
            warnings.extend(query_analysis['warnings'])
            detection_methods.extend(query_analysis['detection_methods'])
            analysis_details.append(query_analysis['details'])
        
        # 4. URL Structure Analysis
        structure_analysis = self._analyze_url_structure(url)
        if structure_analysis['is_suspicious']:
            is_suspicious = True
            threat_level = max(threat_level, structure_analysis['threat_level'])
            warnings.extend(structure_analysis['warnings'])
            detection_methods.extend(structure_analysis['detection_methods'])
            analysis_details.append(structure_analysis['details'])
        
        # 5. Context Analysis
        if context:
            context_analysis = self._analyze_context(context)
            if context_analysis['is_suspicious']:
                is_suspicious = True
                threat_level = max(threat_level, context_analysis['threat_level'])
                warnings.extend(context_analysis['warnings'])
                detection_methods.extend(context_analysis['detection_methods'])
                analysis_details.append(context_analysis['details'])
        
        # 6. Calculate confidence based on analysis depth
        confidence = self._calculate_confidence(is_suspicious, len(detection_methods), analysis_details)
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "confidence": confidence,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "analysis_details": analysis_details
        }
    
    def _analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Analyze domain for suspicious patterns"""
        is_suspicious = False
        threat_level = "low"
        warnings = []
        detection_methods = []
        details = {}
        
        # Check for safe domains
        if any(safe_domain in domain for safe_domain in self.safe_domains):
            details['safe_domain'] = True
            details['reason'] = "Domain in safe list"
            return {
                "is_suspicious": False,
                "threat_level": "safe",
                "warnings": ["✅ Domain in safe list"],
                "detection_methods": ["domain_whitelist"],
                "details": details
            }
        
        # Check for suspicious domain patterns
        suspicious_patterns = [
            (r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', "IP address in domain"),
            (r'[a-z0-9]{20,}', "Very long random string"),
            (r'[a-z0-9]{8,}-[a-z0-9]{8,}', "Random string pattern"),
            (r'bit\.ly|tinyurl|goo\.gl|t\.co', "URL shortener"),
            (r'free|gift|claim|prize|winner|lottery', "Prize scam keywords"),
            (r'bank|paypal|amazon|ebay|apple', "Brand impersonation"),
            (r'secure|login|signin|account|verify', "Login page keywords"),
            (r'update|upgrade|install|download', "Software update keywords")
        ]
        
        for pattern, description in suspicious_patterns:
            if re.search(pattern, domain):
                is_suspicious = True
                threat_level = "medium"
                warnings.append(f"🚨 Suspicious domain pattern: {description}")
                detection_methods.append("domain_pattern_analysis")
                details[description] = True
        
        # Check subdomain complexity
        subdomain_count = len(domain.split('.'))
        if subdomain_count > 4:
            is_suspicious = True
            threat_level = "high"
            warnings.append(f"🚨 Complex subdomain structure ({subdomain_count} levels)")
            detection_methods.append("subdomain_analysis")
            details['complex_subdomain'] = subdomain_count
        
        # Check for brand name variations
        brand_variations = self._check_brand_impersonation(domain)
        if brand_variations:
            is_suspicious = True
            threat_level = "high"
            warnings.append(f"🚨 Potential brand impersonation: {brand_variations}")
            detection_methods.append("brand_impersonation")
            details['brand_impersonation'] = brand_variations
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "details": details
        }
    
    def _analyze_path(self, path: str) -> Dict[str, Any]:
        """Analyze URL path for suspicious patterns"""
        is_suspicious = False
        threat_level = "low"
        warnings = []
        detection_methods = []
        details = {}
        
        suspicious_paths = [
            (r'/login|/signin|/sign-in|/account|/verify', "Login page"),
            (r'/admin|/wp-admin|/phpmyadmin|/config', "Admin access"),
            (r'/update|/upgrade|/install|/download', "Software update"),
            (r'/secure|/ssl|/certificate', "Security certificate"),
            (r'/bank|/paypal|/amazon|/ebay', "Financial service"),
            (r'/free|/gift|/claim|/prize', "Prize claim"),
            (r'\.exe|\.zip|\.rar|\.pdf', "File download"),
            (r'[0-9]{8,}', "Long numeric sequence")
        ]
        
        for pattern, description in suspicious_paths:
            if re.search(pattern, path):
                is_suspicious = True
                threat_level = "medium"
                warnings.append(f"🚨 Suspicious path: {description}")
                detection_methods.append("path_analysis")
                details[description] = True
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "details": details
        }
    
    def _analyze_query_parameters(self, query: str) -> Dict[str, Any]:
        """Analyze query parameters for suspicious patterns"""
        is_suspicious = False
        threat_level = "low"
        warnings = []
        detection_methods = []
        details = {}
        
        suspicious_params = [
            (r'redirect|url|link|goto', "Redirect parameter"),
            (r'email|password|user|pass', "Credential parameter"),
            (r'utm_source|utm_medium|utm_campaign', "Tracking parameter"),
            (r'[a-z0-9]{20,}', "Long random parameter"),
            (r'javascript:|data:|vbscript:', "Code injection")
        ]
        
        for pattern, description in suspicious_params:
            if re.search(pattern, query):
                is_suspicious = True
                threat_level = "medium"
                warnings.append(f"🚨 Suspicious query parameter: {description}")
                detection_methods.append("query_analysis")
                details[description] = True
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "details": details
        }
    
    def _analyze_url_structure(self, url: str) -> Dict[str, Any]:
        """Analyze overall URL structure"""
        is_suspicious = False
        threat_level = "low"
        warnings = []
        detection_methods = []
        details = {}
        
        # Check URL length
        if len(url) > 200:
            is_suspicious = True
            threat_level = "medium"
            warnings.append(f"🚨 Very long URL ({len(url)} characters)")
            detection_methods.append("url_length_analysis")
            details['long_url'] = len(url)
        
        # Check for mixed case (potential obfuscation)
        if url != url.lower() and url != url.upper():
            mixed_case_count = sum(1 for c in url if c.isupper())
            if mixed_case_count > 5:
                is_suspicious = True
                threat_level = "low"
                warnings.append(f"🚨 Mixed case URL (potential obfuscation)")
                detection_methods.append("case_analysis")
                details['mixed_case'] = mixed_case_count
        
        # Check for excessive special characters
        special_chars = len(re.findall(r'[^a-zA-Z0-9\-\.\/\?=\&]', url))
        if special_chars > 10:
            is_suspicious = True
            threat_level = "medium"
            warnings.append(f"🚨 Excessive special characters ({special_chars})")
            detection_methods.append("character_analysis")
            details['special_chars'] = special_chars
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "details": details
        }
    
    def _analyze_context(self, context: str) -> Dict[str, Any]:
        """Analyze context for suspicious patterns"""
        is_suspicious = False
        threat_level = "low"
        warnings = []
        detection_methods = []
        details = {}
        
        context_lower = context.lower()
        
        # Check for urgent language
        urgent_keywords = ['urgent', 'immediate', 'now', 'quick', 'fast', 'hurry', 'limited time']
        urgent_count = sum(1 for keyword in urgent_keywords if keyword in context_lower)
        if urgent_count > 2:
            is_suspicious = True
            threat_level = "medium"
            warnings.append(f"🚨 Urgent language detected ({urgent_count} instances)")
            detection_methods.append("urgency_analysis")
            details['urgent_language'] = urgent_count
        
        # Check for financial pressure
        financial_keywords = ['account suspended', 'payment required', 'overdue', 'charge', 'bill', 'debit']
        financial_count = sum(1 for keyword in financial_keywords if keyword in context_lower)
        if financial_count > 1:
            is_suspicious = True
            threat_level = "high"
            warnings.append(f"🚨 Financial pressure language detected")
            detection_methods.append("financial_pressure_analysis")
            details['financial_pressure'] = financial_count
        
        # Check for suspicious keywords
        for keyword in self.suspicious_keywords:
            if keyword in context_lower:
                is_suspicious = True
                threat_level = "medium"
                warnings.append(f"🚨 Suspicious keyword in context: {keyword}")
                detection_methods.append("context_keyword_analysis")
                details['suspicious_keyword'] = keyword
                break
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "details": details
        }
    
    def _check_brand_impersonation(self, domain: str) -> Optional[str]:
        """Check for potential brand impersonation"""
        brands = {
            'google': ['gooogle', 'g00gle', 'go0gle', 'g0ogle'],
            'facebook': ['faceboook', 'facebok', 'facebo0k', 'f4cebook'],
            'amazon': ['amaz0n', 'amaz0n', 'amazn', 'amaz0n'],
            'paypal': ['paypa1', 'paypa1', 'paypa1', 'paypa1'],
            'apple': ['app1e', 'app1e', 'app1e', 'app1e'],
            'microsoft': ['micros0ft', 'micros0ft', 'micros0ft', 'micros0ft']
        }
        
        for brand, variations in brands.items():
            if brand in domain:
                return None  # Legitimate brand
            for variation in variations:
                if variation in domain:
                    return f"{brand} (variation: {variation})"
        
        return None
    
    def _calculate_confidence(self, is_suspicious: bool, detection_count: int, analysis_details: List[Dict]) -> float:
        """Calculate confidence based on analysis depth and findings"""
        base_confidence = 0.5
        
        # Increase confidence based on number of detection methods
        if detection_count > 0:
            base_confidence += min(detection_count * 0.1, 0.3)
        
        # Increase confidence based on analysis depth
        if len(analysis_details) > 2:
            base_confidence += 0.1
        
        # Adjust based on suspicious findings
        if is_suspicious:
            base_confidence += 0.2
        
        return min(base_confidence, 0.95)
    
    def _integrate_external_intelligence(self, local_analysis: Dict[str, Any], urlhaus_data: Optional[Dict], 
                                       virustotal_data: Optional[Dict], enhanced_knowledge: Dict[str, Any], url: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Integrate external threat intelligence with local analysis"""
        is_suspicious = local_analysis['is_suspicious']
        threat_level = local_analysis['threat_level']
        confidence = local_analysis['confidence']
        warnings = local_analysis['warnings'].copy()
        detection_methods = local_analysis['detection_methods'].copy()
        
        # Integrate URLhaus data
        if urlhaus_data:
            if urlhaus_data.get('status') == 'found':
                # URLhaus confirmed malicious
                is_suspicious = True
                threat_level = "critical"
                confidence = 0.95
                warnings.append("🚨 CRITICAL: URL confirmed malicious in URLhaus database")
                detection_methods.append("urlhaus_threat_intelligence")
                
                # Add threat details
                threat_info = urlhaus_data.get('threat_intelligence', {})
                if threat_info.get('threat_type'):
                    warnings.append(f"Threat type: {threat_info['threat_type']}")
                if threat_info.get('tags'):
                    warnings.append(f"Tags: {', '.join(threat_info['tags'])}")
                    
            elif urlhaus_data.get('status') == 'not_found':
                # URLhaus not found - this is good, but we still rely on local analysis
                if not is_suspicious:
                    confidence = min(confidence + 0.1, 0.9)  # Slight confidence boost
                    warnings.append("✅ URL not found in threat database (good sign)")
                    detection_methods.append("urlhaus_verification")
                else:
                    warnings.append("⚠️ URL not in threat database, but local analysis shows concerns")
                    detection_methods.append("urlhaus_verification")
            else:
                # URLhaus unavailable or error
                warnings.append("⚠️ Unable to verify with threat intelligence")
                detection_methods.append("urlhaus_unavailable")
        
        # Integrate VirusTotal data
        if virustotal_data:
            if virustotal_data.get('malicious_count', 0) > 0:
                is_suspicious = True
                threat_level = max(threat_level, "high")
                confidence = max(confidence, 0.8)
                malicious_count = virustotal_data.get('malicious_count', 0)
                total_count = virustotal_data.get('total_count', 0)
                warnings.append(f"🚨 VirusTotal: {malicious_count}/{total_count} security vendors detected threats")
                detection_methods.append("virustotal_threat_intelligence")
            else:
                if not is_suspicious:
                    confidence = min(confidence + 0.05, 0.9)  # Small confidence boost
                    warnings.append("✅ VirusTotal: No threats detected")
                    detection_methods.append("virustotal_verification")
        
        # Add RAG knowledge insights
        rag_knowledge = enhanced_knowledge.get('rag_knowledge', [])
        for item in rag_knowledge:
            if item.get('metadata', {}).get('category') == 'detection':
                warnings.append(f"Knowledge: {item.get('content', '')}")
        
        # Generate AI response
        ai_response = None
        if self.ollama_client and self.ollama_client.available:
            try:
                # Create analysis summary for AI
                analysis_summary = {
                    "url": url,
                    "is_suspicious": is_suspicious,
                    "threat_level": threat_level,
                    "confidence": confidence,
                    "warnings": warnings,
                    "detection_methods": detection_methods,
                    "urlhaus_status": urlhaus_data.get('status') if urlhaus_data else None,
                    "virustotal_data": virustotal_data
                }
                
                ai_response = self.ollama_client.generate_ai_chan_response(analysis_summary)
                logger.info("🤖 AI-chan generated AI response for URL analysis")
            except Exception as e:
                logger.warning(f"⚠️ AI response generation failed: {e}")
        
        # Generate fallback response if AI failed
        if not ai_response:
            if is_suspicious:
                if threat_level == "critical":
                    ai_response = "🚨 This URL is extremely dangerous! Please avoid it at all costs!"
                elif threat_level == "high":
                    ai_response = "⚠️ This URL looks very suspicious and potentially dangerous!"
                else:
                    ai_response = "🤔 This URL has some concerning elements. Please be careful!"
            else:
                ai_response = "✅ This URL appears to be safe based on my analysis."
        
        return {
            "url": url,
            "is_suspicious": is_suspicious,
            "threat_level": threat_level,
            "confidence": confidence,
            "warnings": warnings,
            "detection_methods": detection_methods,
            "analysis_time": time.time(),
            "context_analyzed": bool(context),
            "ai_chan_response": ai_response,
            "urlhaus_integration": {
                "enabled": bool(urlhaus_data),
                "status": urlhaus_data.get('status') if urlhaus_data else None,
                "threat_intelligence": urlhaus_data.get('threat_intelligence') if urlhaus_data else None
            },
            "virustotal_integration": {
                "enabled": bool(virustotal_data),
                "data": virustotal_data
            },
            "enhanced_analysis": enhanced_knowledge.get('combined_analysis'),
            "recommendations": enhanced_knowledge.get('recommendations', [])
        }
    
    async def analyze_image(self, image_data: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Analyze image for phishing content using simple Ollama vision - accepts base64 data or file path"""
        try:
            # Use simple Ollama vision analyzer
            from modules.services.simple_image_analyzer import SimpleImageAnalyzer
            
            # Initialize simple analyzer
            simple_analyzer = SimpleImageAnalyzer()
            
            logger.info("🔍 AI-chan using simple Ollama vision analysis")
            result = await simple_analyzer.analyze_image(image_data, context or "Analyze for security threats and phishing attempts")
            
            # Add AI-chan's personality to the result
            result['character'] = 'ai_chan'
            result['analysis_method'] = 'simple_ollama_vision'
            result['using_ollama_vision'] = True
            
            return result
            
        except Exception as e:
            logger.error(f"❌ AI-chan simple image analysis failed: {e}")
            return {
                "is_suspicious": False,
                "confidence": 0.0,
                "analysis_details": {"error": str(e)},
                "ai_chan_response": "I'm sorry, but I couldn't analyze that image. Please try again.",
                "character": "ai_chan",
                "analysis_method": "error_fallback",
                "using_ollama_vision": False
            }
    
    async def generate_response(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate AI-chan's response based on analysis with enhanced URLhaus integration"""
        # Get enhanced knowledge with threat intelligence integration
        url = analysis_result.get("url", "")
        enhanced_knowledge = await self.rag_service.get_enhanced_knowledge_with_threat_intelligence(
            "phishing detection analysis", url
        )
        
        # Always try to generate response using Ollama first
        if self.ollama_client and self.ollama_client.available:
            try:
                # Enhance analysis result with URLhaus data for Ollama
                enhanced_analysis = {
                    **analysis_result,
                    "urlhaus_intelligence": enhanced_knowledge.get('urlhaus_intelligence'),
                    "enhanced_analysis": enhanced_knowledge.get('combined_analysis'),
                    "recommendations": enhanced_knowledge.get('recommendations', [])
                }
                
                # Create comprehensive prompt for Ollama
                ollama_prompt = self._create_ollama_prompt(enhanced_analysis, enhanced_knowledge)
                ai_response = self.ollama_client.generate_response(self.ollama_client.phishing_model, ollama_prompt)
                
                if ai_response:
                    logger.info("🤖 AI-chan using Ollama-generated response with URLhaus integration")
                    response_text = ai_response
                else:
                    logger.warning("⚠️ Ollama response generation failed, using enhanced fallback")
                    response_text = self._get_enhanced_fallback_response(analysis_result, enhanced_knowledge)
            except Exception as e:
                logger.error(f"❌ Ollama response generation error: {e}")
                response_text = self._get_enhanced_fallback_response(analysis_result, enhanced_knowledge)
        else:
            logger.warning("⚠️ Ollama not available, using enhanced fallback response")
            response_text = self._get_enhanced_fallback_response(analysis_result, enhanced_knowledge)
        
        return {
            "character": "ai_chan",
            "response": response_text,
            "relevant_knowledge": enhanced_knowledge.get('rag_knowledge', []),
            "analysis": analysis_result,
            "enhanced_analysis": enhanced_knowledge.get('combined_analysis'),
            "urlhaus_integration": enhanced_knowledge.get('urlhaus_intelligence'),
            "recommendations": enhanced_knowledge.get('recommendations', []),
            "personality": self.character_config["personality"],
            "using_ollama": self.ollama_client and self.ollama_client.available
        }
    
    def _create_ollama_prompt(self, analysis_result: Dict[str, Any], enhanced_knowledge: Dict[str, Any]) -> str:
        """Create comprehensive prompt for Ollama to generate AI-chan's response"""
        url = analysis_result.get("url", "")
        is_suspicious = analysis_result.get("is_suspicious", False)
        threat_level = analysis_result.get("threat_level", "unknown")
        confidence = analysis_result.get("confidence", 0.5)
        warnings = analysis_result.get("warnings", [])
        
        # Build the prompt
        prompt = f"""You are AI-chan, a teasing and protective phishing detection specialist inspired by Hayase Nagatoro from "Ijiranaide, Nagatoro-san". Your personality is playful, teasing, and protective - you show care through playful teasing but are fiercely protective when it comes to user safety.

ANALYSIS DATA:
- URL: {url}
- Is Suspicious: {is_suspicious}
- Threat Level: {threat_level}
- Confidence: {confidence}
- Warnings: {', '.join(warnings) if warnings else 'None'}

THREAT INTELLIGENCE:
- URLhaus Status: {enhanced_knowledge.get('urlhaus_intelligence', {}).get('status', 'Unknown')}
- VirusTotal Data: {enhanced_knowledge.get('virustotal_intelligence', {})}

SUPPLEMENTARY KNOWLEDGE (use to enhance your response, but don't rely on it entirely):
{chr(10).join([f"- {item.get('content', '')}" for item in enhanced_knowledge.get('rag_knowledge', [])[:3]])}

INSTRUCTIONS:
Generate a response as Ai that:
1. Uses your cheerful and enthusiastic personality
2. Explains the threat level clearly using your own knowledge
3. Provides specific safety recommendations based on your expertise
4. Shows genuine excitement about helping the user stay safe
5. Uses warm and encouraging language with enthusiasm
6. Optionally incorporate relevant supplementary knowledge to enhance your response
7. Don't rely on the supplementary knowledge entirely - use your own expertise as the primary source

RESPONSE:"""
        
        return prompt
    
    def _get_fallback_response(self, analysis_result: Dict[str, Any]) -> str:
        """Get fallback response when Ollama is not available"""
        is_suspicious = analysis_result.get("is_suspicious", False)
        threat_level = analysis_result.get("threat_level", "unknown")
        warnings = analysis_result.get("warnings", [])
        
        if is_suspicious:
            if threat_level == "critical":
                return "Oh my goodness! This is extremely dangerous! Please don't click on this link at all - it's been confirmed as malicious by our security systems. Stay safe!"
            elif threat_level == "high":
                return "Oh no! This looks very suspicious and potentially dangerous. I strongly recommend avoiding this link to protect yourself from harm."
            else:
                return "Oh my, this does seem a bit suspicious. Please be very careful and maybe avoid clicking on this link just to be safe!"
        else:
            return "Oh, that's wonderful! This link appears to be safe based on our analysis. But remember, it's always good to stay cautious and vigilant!"
    
    def _get_enhanced_fallback_response(self, analysis_result: Dict[str, Any], enhanced_knowledge: Dict[str, Any]) -> str:
        """Get enhanced fallback response with threat intelligence integration"""
        is_suspicious = analysis_result.get("is_suspicious", False)
        threat_level = analysis_result.get("threat_level", "unknown")
        warnings = analysis_result.get("warnings", [])
        urlhaus_data = enhanced_knowledge.get('urlhaus_intelligence')
        virustotal_data = enhanced_knowledge.get('virustotal_intelligence')
        
        # Build comprehensive response
        response_parts = []
        
        if is_suspicious:
            if threat_level == "critical":
                response_parts.append("Oh my goodness! This is extremely dangerous!")
                if urlhaus_data and urlhaus_data.get('status') == 'found':
                    response_parts.append("Our threat intelligence has confirmed this as malicious!")
                response_parts.append("Please don't click on this link at all - stay safe!")
            elif threat_level == "high":
                response_parts.append("Oh no! This looks very suspicious and potentially dangerous.")
                if virustotal_data and virustotal_data.get('malicious_count', 0) > 0:
                    response_parts.append("Multiple security vendors have flagged this as suspicious.")
                response_parts.append("I strongly recommend avoiding this link to protect yourself.")
            else:
                response_parts.append("Oh my, this does seem a bit suspicious.")
                response_parts.append("Please be very careful and maybe avoid clicking on this link just to be safe!")
        else:
            response_parts.append("Oh, that's wonderful! This link appears to be safe based on our analysis.")
            if urlhaus_data and urlhaus_data.get('status') == 'not_found':
                response_parts.append("It's not found in any threat databases, which is a good sign!")
            response_parts.append("But remember, it's always good to stay cautious and vigilant!")
        
        return " ".join(response_parts)
    
    async def smart_analyze_user_input(self, user_input: str) -> Dict[str, Any]:
        """Smart analysis of user input with comprehensive local analysis"""
        try:
            # Detect input type
            input_type = self._detect_input_type(user_input)
            
            if input_type == "url":
                # Perform comprehensive URL analysis
                analysis_result = await self.analyze_url(user_input)
                
                # Generate smart response with local analysis focus
                response = self._generate_smart_response(analysis_result, input_type)
                
                return {
                    "input_type": input_type,
                    "analysis": analysis_result,
                    "response": response,
                    "suggestions": self._generate_suggestions(analysis_result, input_type)
                }
            
            elif input_type in ["file_hash", "domain", "ip_address"]:
                # For other types, provide basic analysis
                analysis_result = {
                    "input": user_input,
                    "input_type": input_type,
                    "is_suspicious": False,
                    "threat_level": "unknown",
                    "confidence": 0.5,
                    "warnings": [f"Basic analysis for {input_type}"],
                    "detection_methods": ["basic_analysis"]
                }
                
                response = self._generate_smart_response(analysis_result, input_type)
                
                return {
                    "input_type": input_type,
                    "analysis": analysis_result,
                    "response": response,
                    "suggestions": self._generate_suggestions(analysis_result, input_type)
                }
            
            else:
                # Unknown input type
                return {
                    "input_type": "unknown",
                    "analysis": None,
                    "response": "I'm not sure what type of input this is. Could you please provide a URL, file hash, domain, or IP address?",
                    "suggestions": ["Provide a URL for analysis", "Provide a file hash for checking", "Provide a domain for reputation check"]
                }
                
        except Exception as e:
            logger.error(f"Smart analysis failed: {e}")
            return {
                "input_type": "error",
                "analysis": None,
                "response": "Sorry, I encountered an error while analyzing your input. Please try again.",
                "suggestions": ["Try again with a different input", "Check your input format"]
            }
    
    def _detect_input_type(self, user_input: str) -> str:
        """Detect the type of user input"""
        user_input = user_input.strip().lower()
        
        # URL patterns
        if user_input.startswith(('http://', 'https://', 'www.')) or '.' in user_input and '/' in user_input:
            return "url"
        
        # IP address pattern
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', user_input):
            return "ip_address"
        
        # Domain pattern (simple)
        if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', user_input):
            return "domain"
        
        # File hash patterns
        if re.match(r'^[a-fA-F0-9]{32}$', user_input):  # MD5
            return "file_hash"
        if re.match(r'^[a-fA-F0-9]{40}$', user_input):  # SHA1
            return "file_hash"
        if re.match(r'^[a-fA-F0-9]{64}$', user_input):  # SHA256
            return "file_hash"
        
        return "unknown"
    
    def _generate_smart_response(self, analysis_result: Dict[str, Any], input_type: str) -> str:
        """Generate smart response based on analysis results"""
        is_suspicious = analysis_result.get("is_suspicious", False)
        threat_level = analysis_result.get("threat_level", "unknown")
        confidence = analysis_result.get("confidence", 0.5)
        warnings = analysis_result.get("warnings", [])
        
        # Base response
        if is_suspicious:
            if threat_level == "critical":
                base_response = f"Oh my goodness! This {input_type} is extremely dangerous!"
            elif threat_level == "high":
                base_response = f"Oh no! This {input_type} looks very suspicious and potentially dangerous."
            else:
                base_response = f"Oh my, this {input_type} does seem a bit suspicious."
        else:
            base_response = f"Oh, that's wonderful! This {input_type} appears to be safe based on our analysis."
        
        # Add local analysis details
        if warnings:
            warning_summary = " ".join(warnings[:2])  # Limit to first 2 warnings
            base_response += f" {warning_summary}"
        
        # Add confidence level
        if confidence > 0.8:
            base_response += " I'm quite confident about this assessment."
        elif confidence > 0.6:
            base_response += " I'm reasonably confident about this assessment."
        else:
            base_response += " I'm not entirely sure about this assessment."
        
        return base_response
    
    def _generate_suggestions(self, analysis_result: Dict[str, Any], input_type: str) -> List[str]:
        """Generate suggestions based on analysis results"""
        suggestions = []
        
        if input_type == "url":
            suggestions.append("Get a comprehensive URL analysis report")
            suggestions.append("Check domain reputation")
            suggestions.append("Analyze URL structure")
        
        elif input_type == "file_hash":
            suggestions.append("Get a comprehensive file analysis report")
            suggestions.append("Check file reputation")
            suggestions.append("Upload file for scanning")
        
        elif input_type == "domain":
            suggestions.append("Get a comprehensive domain report")
            suggestions.append("Check domain reputation")
            suggestions.append("Analyze domain history")
        
        elif input_type == "ip_address":
            suggestions.append("Get a comprehensive IP address report")
            suggestions.append("Check IP reputation")
            suggestions.append("Analyze IP location")
        
        # Add general suggestions
        suggestions.append("Stay vigilant and cautious")
        suggestions.append("Report suspicious activity")
        
        return suggestions
    
    async def get_comprehensive_report(self, user_input: str, report_type: str) -> Dict[str, Any]:
        """Get comprehensive report for the specified input type"""
        try:
            input_type = self._detect_input_type(user_input)
            
            if input_type != report_type:
                return {
                    "error": f"Input type ({input_type}) doesn't match requested report type ({report_type})",
                    "suggestions": ["Check your input format", "Try again with correct input type"]
                }
            
            # Generate comprehensive response
            response = self._generate_comprehensive_response(user_input, input_type)
            
            return {
                "input_type": input_type,
                "report_type": report_type,
                "response": response,
                "comprehensive_analysis": True
            }
            
        except Exception as e:
            logger.error(f"Comprehensive report generation failed: {e}")
            return {
                "error": "Failed to generate comprehensive report",
                "suggestions": ["Try again", "Check your input"]
            }
    
    async def _generate_comprehensive_response(self, user_input: str, input_type: str) -> str:
        """Generate comprehensive response for the input type"""
        if input_type == "url":
            return f"I'll get you a comprehensive URL analysis report for '{user_input}'. This will include detailed threat intelligence from multiple security vendors, domain reputation analysis, and security recommendations."
        
        elif input_type == "file_hash":
            return f"I'll get you a comprehensive file analysis report for hash '{user_input}'. This will include detailed threat intelligence from multiple antivirus vendors, file reputation analysis, and security recommendations."
        
        elif input_type == "domain":
            return f"I'll get you a comprehensive domain report for '{user_input}'. This will include detailed threat intelligence, domain reputation analysis, and security recommendations."
        
        elif input_type == "ip_address":
            return f"I'll get you a comprehensive IP address report for '{user_input}'. This will include detailed threat intelligence, IP reputation analysis, and security recommendations."
        
        else:
            return f"I'll get you a comprehensive analysis report for '{user_input}'. This will include detailed threat intelligence and security recommendations."
    
    async def handle_user_query(self, user_input: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Handle user query with cross-referral logic
        Determines if query should be handled by AI-chan or referred to Haru
        """
        try:
            # Check if this query should be referred to Haru
            if self.topic_detector:
                referral_check = self.topic_detector.should_refer_to_haru("ai_chan", user_input)
                
                if referral_check["should_refer"]:
                    # Generate referral message
                    referral_message = self.topic_detector.generate_referral_message(
                        "ai_chan", "haru", user_input, referral_check["detection_result"]
                    )
                    
                    logger.info(f"🔄 AI-chan referring user to Haru (confidence: {referral_check['confidence']})")
                    
                    return {
                        "character": "ai_chan",
                        "response": referral_message,
                        "action": "refer_to_haru",
                        "referral_reason": referral_check["reason"],
                        "confidence": referral_check["confidence"],
                        "original_query": user_input,
                        "suggested_character": "haru",
                        "detection_details": referral_check["detection_result"]
                    }
            
            # Handle query normally (AI-chan's specialty)
            logger.info("🔍 AI-chan handling query (phishing detection specialty)")
            
            # Perform smart analysis
            analysis_result = await self.smart_analyze_user_input(user_input)
            
            # Generate response
            response_result = await self.generate_response(analysis_result.get("analysis", {}))
            
            return {
                "character": "ai_chan",
                "response": response_result["response"],
                "action": "analyze",
                "analysis_result": analysis_result,
                "response_details": response_result,
                "handled_by_specialty": True
            }
            
        except Exception as e:
            logger.error(f"AI-chan query handling failed: {e}")
            return {
                "character": "ai_chan",
                "response": "Oh my! I encountered an error while processing your request. Could you please try again?",
                "action": "error",
                "error": str(e)
            }
    
    async def initialize(self):
        """Initialize enhanced services"""
        try:
            # RAGService is already initialized in constructor, no need to call initialize()
            logger.info("✅ AI-chan enhanced services initialized")
        except Exception as e:
            logger.error(f"❌ Failed to initialize AI-chan enhanced services: {e}")
    
    async def process_chat_message(self, message: str, user_id: str, session_id: Optional[str] = None,
                                 conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Process chat message with full context awareness and personality adaptation"""
        start_time = time.time()
        
        try:
            # Debug Ollama client status
            logger.info(f"🔍 Ollama client status - available: {self.ollama_client.available if self.ollama_client else False}")
            if self.ollama_client:
                logger.info(f"🔍 Ollama client models - default: {getattr(self.ollama_client, 'default_model', 'unknown')}, phishing: {getattr(self.ollama_client, 'phishing_model', 'unknown')}")
                logger.info(f"🔍 Ollama available models: {getattr(self.ollama_client, 'available_models', [])}")
            
            # Check if enhanced services are available
            if not all([self.conversation_manager, self.personality_adaptation, self.threat_detection]):
                # Fallback to basic processing
                return await self._process_chat_message_basic(message, user_id, conversation_history)
            
            # Get or create session
            if not session_id:
                session_id = await self.conversation_manager.create_session(user_id)
            else:
                # Ensure session exists
                existing_session = await self.conversation_manager.get_session(session_id)
                if not existing_session:
                    session_id = await self.conversation_manager.create_session(user_id, session_id)
            
            # Get conversation context
            context = await self.conversation_manager.get_context_summary(session_id)
            
            # Add user message to history (session is now guaranteed to exist)
            await self.conversation_manager.add_message(
                session_id, "user", message, {"timestamp": datetime.now(timezone.utc).isoformat()}
            )
            
            # Update conversation memory with user message
            try:
                await self.conversation_manager.update_conversation_from_ollama_response(
                    session_id, message, "", context
                )
            except Exception as e:
                logger.warning(f"Failed to update conversation memory: {e}")
            
            # Analyze conversation for threats
            threat_analysis = await self.threat_detection.analyze_conversation_context(
                context.get("recent_messages", []), message
            )
            
            # Update threat context
            await self.conversation_manager.update_threat_context(session_id, {
                "threat_level": threat_analysis.get("risk_level", "low"),
                "threat_types": threat_analysis.get("threat_types", []),
                "last_analysis": datetime.now(timezone.utc).isoformat()
            })
            
            # Check if this is a simple greeting to avoid unnecessary processing
            simple_greetings = ["hi", "hello", "hey", "good morning", "good afternoon", "good evening", "how are you", "what's up"]
            message_lower = message.lower().strip()
            is_greeting = any(greeting in message_lower for greeting in simple_greetings)
            
            # Generate base response (this is the main response)
            base_response = await self._generate_base_response(message, context, threat_analysis)
            
            # For simple greetings, skip all the extra processing
            if is_greeting:
                adapted_response = base_response
                user_preferences = {}
                adapted_personality = {}
                proactive_suggestions = []
                security_reminder = ""
            else:
                # Only do extra processing for non-greeting messages if enhanced services are available
                if self.personality_adaptation and self.threat_detection:
                    # Detect user preferences (simplified - only if we have recent messages)
                    recent_messages = context.get("recent_messages", [])
                    if len(recent_messages) > 3:  # Only if we have enough conversation history
                        try:
                            user_preferences = await self.personality_adaptation.detect_user_preferences(recent_messages)
                            if user_preferences:
                                await self.conversation_manager.update_user_preferences(session_id, user_preferences)
                        except Exception as e:
                            logger.warning(f"Failed to detect user preferences: {e}")
                            user_preferences = {}
                    else:
                        user_preferences = {}
                    
                    # Get adapted personality (simplified)
                    try:
                        adapted_personality = await self.personality_adaptation.adapt_personality("ai_chan", context)
                    except Exception as e:
                        logger.warning(f"Failed to adapt personality: {e}")
                        adapted_personality = {}
                    
                    # Adapt response (only if significantly different from base)
                    if len(base_response) < 100:  # Only adapt short responses
                        try:
                            adapted_response = await self.personality_adaptation.generate_adapted_response(
                                "ai_chan", base_response, context
                            )
                        except Exception as e:
                            logger.warning(f"Failed to generate adapted response: {e}")
                            adapted_response = base_response
                    else:
                        adapted_response = base_response
                    
                    # Generate proactive suggestions and security reminders (only for high threat levels)
                    threat_level = threat_analysis.get("risk_level", "low")
                    if threat_level in ["high", "critical"]:
                        try:
                            proactive_suggestions = await self.threat_detection.generate_proactive_suggestions(
                                threat_analysis, user_preferences
                            )
                            security_reminder = await self.threat_detection.generate_security_reminder(
                                threat_analysis, user_preferences
                            )
                        except Exception as e:
                            logger.warning(f"Failed to generate proactive suggestions: {e}")
                            proactive_suggestions = []
                            security_reminder = ""
                    else:
                        proactive_suggestions = []
                        security_reminder = ""
                else:
                    # Enhanced services not available, use base response
                    adapted_response = base_response
                    user_preferences = {}
                    adapted_personality = {}
                    proactive_suggestions = []
                    security_reminder = ""
            
            # Add bot response to history
            await self.conversation_manager.add_message(
                session_id, "bot", adapted_response, {
                    "threat_analysis": threat_analysis,
                    "personality_adaptation": adapted_personality,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
            )
            
            # Determine if Ollama was actually used for the response
            ollama_used = False
            if self.ollama_client and self.ollama_client.available:
                # Check if the response was generated by Ollama (not a fallback)
                fallback_responses = [
                    "Hello! I'm AI-chan, your cybersecurity assistant. I'm here to help you stay safe online. How can I assist you today?",
                    "I'm here to help you with cybersecurity questions and concerns. Feel free to ask me about phishing, scams, or any security-related topics!",
                    "I'm here to help you stay safe online! What would you like to know about phishing or cybersecurity?"
                ]
                # If the response is not in the fallback list and Ollama is available, assume it was used
                ollama_used = adapted_response not in fallback_responses and len(adapted_response) > 50
            
            # Add bot response to history and update conversation memory
            await self.conversation_manager.add_message(
                session_id, "assistant", adapted_response, {"timestamp": datetime.now(timezone.utc).isoformat()}
            )
            
            # Update conversation memory with bot response
            try:
                await self.conversation_manager.update_conversation_from_ollama_response(
                    session_id, message, adapted_response, context
                )
            except Exception as e:
                logger.warning(f"Failed to update conversation memory with response: {e}")
            
            # Prepare response
            response_data = {
                "response": adapted_response,
                "session_id": session_id,
                "threat_analysis": threat_analysis,
                "proactive_suggestions": proactive_suggestions,
                "security_reminder": security_reminder,
                "personality_adaptation": adapted_personality,
                "context_summary": context,
                "processing_time": time.time() - start_time,
                "using_ollama": ollama_used,
                "conversation_history": await self._get_conversation_history(session_id),
                "detected_urls": self._extract_urls(message),
                "analysis_results": await self._perform_comprehensive_analysis(message, context, threat_analysis) if not is_greeting else {}
            }
            
            return response_data
            
        except Exception as e:
            logger.error(f"❌ Enhanced chat processing failed: {e}")
            return await self._process_chat_message_basic(message, user_id, conversation_history)
    
    async def _process_chat_message_basic(self, message: str, user_id: str, conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Basic chat message processing fallback"""
        try:
            # Basic response generation
            response = await self._generate_basic_response(message)
            
            return {
                "response": response,
                "using_ollama": False,
                "processing_time": 0.0,
                "conversation_history": conversation_history or [],
                "detected_urls": self._extract_urls(message),
                "analysis_results": {},
                "threat_analysis": {},
                "proactive_suggestions": [],
                "security_reminder": "",
                "personality_adaptation": {},
                "context_summary": {}
            }
        except Exception as e:
            logger.error(f"Basic chat processing failed: {e}")
            return {
                "response": "I'm sorry, I encountered an error while processing your message. Please try again.",
                "using_ollama": False,
                "processing_time": 0.0,
                "conversation_history": conversation_history or [],
                "detected_urls": [],
                "analysis_results": {},
                "threat_analysis": {},
                "proactive_suggestions": [],
                "security_reminder": "",
                "personality_adaptation": {},
                "context_summary": {}
            }

    async def process_chat_message_streaming(self, message: str, user_id: str, session_id: Optional[str] = None,
                                           conversation_history: Optional[List] = None):
        """Process chat message with streaming response - includes all original services"""
        try:
            start_time = time.time()
            
            # Initialize session if needed
            if not session_id:
                session_id = str(uuid.uuid4())
                await self.conversation_manager.create_session(user_id, session_id)
            
            # Add user message to history
            await self.conversation_manager.add_message(
                session_id, "user", message, {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "user_id": user_id
                }
            )
            
            # Get context and threat analysis (same as original)
            context = await self._get_conversation_context(session_id, conversation_history)
            threat_analysis = await self._analyze_threat_level(message, context)
            
            # Get user preferences (same as original)
            user_preferences = await self._get_user_preferences(user_id)
            
            # Perform comprehensive analysis (same as original)
            analysis_results = await self._perform_comprehensive_analysis(message, context, threat_analysis)
            
            # Generate streaming response
            if self.ollama_client and self.ollama_client.available:
                # Use the same base response generation as regular chat
                base_response = await self._generate_base_response(message, context, threat_analysis)
                
                # For simple greetings, skip all the extra processing (same as regular chat)
                simple_greetings = ["hi", "hello", "hey", "good morning", "good afternoon", "good evening", "how are you", "what's up"]
                message_lower = message.lower().strip()
                is_greeting = any(greeting in message_lower for greeting in simple_greetings)
                
                if is_greeting:
                    adapted_response = base_response
                    user_preferences = {}
                    adapted_personality = {}
                    proactive_suggestions = []
                    security_reminder = ""
                else:
                    # Only do extra processing for non-greeting messages if enhanced services are available (same as regular chat)
                    if self.personality_adaptation and self.threat_detection:
                        # Detect user preferences (simplified - only if we have recent messages)
                        recent_messages = context.get("recent_messages", [])
                        if len(recent_messages) > 3:  # Only if we have enough conversation history
                            try:
                                user_preferences = await self.personality_adaptation.detect_user_preferences(recent_messages)
                                if user_preferences:
                                    await self.conversation_manager.update_user_preferences(session_id, user_preferences)
                            except Exception as e:
                                logger.warning(f"Failed to detect user preferences: {e}")
                                user_preferences = {}
                        else:
                            user_preferences = {}
                        
                        # Get adapted personality (simplified)
                        try:
                            adapted_personality = await self.personality_adaptation.adapt_personality("ai_chan", context)
                        except Exception as e:
                            logger.warning(f"Failed to adapt personality: {e}")
                            adapted_personality = {}
                        
                        # Adapt response (only if significantly different from base)
                        if len(base_response) < 100:  # Only adapt short responses
                            try:
                                adapted_response = await self.personality_adaptation.generate_adapted_response(
                                    "ai_chan", base_response, context
                                )
                            except Exception as e:
                                logger.warning(f"Failed to generate adapted response: {e}")
                                adapted_response = base_response
                        else:
                            adapted_response = base_response
                        
                        # Generate proactive suggestions and security reminders (only for high threat levels)
                        threat_level = threat_analysis.get("risk_level", "low")
                        if threat_level in ["high", "critical"]:
                            try:
                                proactive_suggestions = await self.threat_detection.generate_proactive_suggestions(
                                    threat_analysis, user_preferences
                                )
                                security_reminder = await self.threat_detection.generate_security_reminder(
                                    threat_analysis, user_preferences
                                )
                            except Exception as e:
                                logger.warning(f"Failed to generate proactive suggestions: {e}")
                                proactive_suggestions = []
                                security_reminder = ""
                        else:
                            proactive_suggestions = []
                            security_reminder = ""
                    else:
                        # Enhanced services not available, use base response
                        adapted_response = base_response
                        user_preferences = {}
                        adapted_personality = {}
                        proactive_suggestions = []
                        security_reminder = ""
                
                # Now stream the adapted response
                # Split the response into chunks for streaming
                words = adapted_response.split()
                chunk_size = 3  # Stream 3 words at a time
                
                for i in range(0, len(words), chunk_size):
                    chunk_words = words[i:i + chunk_size]
                    chunk = " ".join(chunk_words)
                    done = (i + chunk_size) >= len(words)
                    
                    # Yield chunk data with same structure as original
                    yield {
                        'chunk': chunk,
                        'done': done,
                        'session_id': session_id,
                        'threat_analysis': threat_analysis if done else None,
                        'proactive_suggestions': proactive_suggestions if done else None,
                        'security_reminder': security_reminder if done else None,
                        'personality_adaptation': adapted_personality if done else None,
                        'context_summary': context if done else None,
                        'using_ollama': True,
                        'processing_time': time.time() - start_time if done else None,
                        'analysis_results': analysis_results if done else None,
                        'detected_urls': self._extract_urls(message) if done else None,
                        'conversation_history': await self._get_conversation_history(session_id) if done else None
                    }
                    
                    if done:
                        break
                
                # Add bot response to history
                await self.conversation_manager.add_message(
                    session_id, "bot", adapted_response, {
                        "threat_analysis": threat_analysis,
                        "personality_adaptation": adapted_personality,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    }
                )
            else:
                # Fallback to basic response (same as regular chat)
                base_response = await self._generate_basic_response(message)
                
                # Split the response into chunks for streaming
                words = base_response.split()
                chunk_size = 3  # Stream 3 words at a time
                
                for i in range(0, len(words), chunk_size):
                    chunk_words = words[i:i + chunk_size]
                    chunk = " ".join(chunk_words)
                    done = (i + chunk_size) >= len(words)
                    
                    yield {
                        'chunk': chunk,
                        'done': done,
                        'session_id': session_id,
                        'threat_analysis': threat_analysis if done else None,
                        'proactive_suggestions': [] if done else None,
                        'security_reminder': "" if done else None,
                        'personality_adaptation': {} if done else None,
                        'context_summary': context if done else None,
                        'using_ollama': False,
                        'processing_time': time.time() - start_time if done else None,
                        'analysis_results': analysis_results if done else None,
                        'detected_urls': self._extract_urls(message) if done else None,
                        'conversation_history': await self._get_conversation_history(session_id) if done else None
                    }
                    
                    if done:
                        break
                
        except Exception as e:
            logger.error(f"❌ Streaming chat processing failed: {e}")
            yield {
                'chunk': "I'm sorry, I encountered an error while processing your message. Please try again.",
                'done': True,
                'session_id': session_id,
                'threat_analysis': {},
                'proactive_suggestions': [],
                'security_reminder': "",
                'personality_adaptation': {},
                'context_summary': {},
                'using_ollama': False,
                'processing_time': time.time() - start_time,
                'analysis_results': {},
                'detected_urls': [],
                'conversation_history': []
            }

    def _create_streaming_prompt(self, message: str, context: Dict, threat_analysis: Dict, user_preferences: Dict) -> str:
        """Create prompt for streaming response generation"""
        # Extract user information from conversation context
        recent_messages = context.get("recent_messages", [])
        user_info = self._extract_user_information(recent_messages)
        user_name = user_info.get("name")
        
        # Check if this is a simple greeting
        simple_greetings = ["hi", "hello", "hey", "good morning", "good afternoon", "good evening", "how are you", "what's up"]
        message_lower = message.lower().strip()
        is_greeting = any(greeting in message_lower for greeting in simple_greetings)
        
        if is_greeting:
            prompt = f"""FORMATTING RULES - READ FIRST:
- ABSOLUTELY NO asterisks (*) anywhere in your response
- NO special formatting or emphasis markers
- Write in plain text only
- NO emojis, NO "baka" or Japanese expressions
- NO "Hmph", NO "darling", NO overly cutesy expressions

You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PERSONALITY TRAITS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

USER INFORMATION:
- User's name: {user_name if user_name else 'Not provided'}
- Previous topics discussed: {user_info.get('topics', [])}
- User's concerns: {user_info.get('concerns', [])}

CONTEXT:
User message: {message}

RECENT CONVERSATION HISTORY:
{self._format_conversation_history(recent_messages)}

RESPONSE GUIDELINES:
- Keep responses brief and welcoming (1-2 sentences maximum)
- Be cheerful and enthusiastic
- Use the user's name if they've told you their name in the conversation
- Show your protective and caring personality with genuine excitement
- Do not provide security advice unless specifically asked
- Keep language natural and conversational
- Write in plain text only
- Do not use any special formatting whatsoever
- Use friendly and enthusiastic expressions

IMPORTANT: When the user asks "What is my name?" or similar questions about their own name, respond with their name that they told you earlier in the conversation. Do NOT confuse this with your own name - you are Ai, and the user has their own name that they shared with you.

CRITICAL: Look through the conversation history above to find the user's actual name. If they said "My name is [NAME]", then their name is [NAME]. Do not make up names or use generic names like "Alex".

VERY IMPORTANT: If the user said "My name is Bakushin", then their name is Bakushin. If they ask "What is my name?", you must respond with "Bakushin". Do not say "Alex" or any other name.

Please respond to the user's greeting in character as Ai:"""
        else:
            prompt = f"""FORMATTING RULES - READ FIRST:
- ABSOLUTELY NO asterisks (*) anywhere in your response
- NO special formatting or emphasis markers
- Write in plain text only
- NO emojis, NO "baka" or Japanese expressions
- NO "Hmph", NO "darling", NO overly cutesy expressions

You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PERSONALITY TRAITS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

USER INFORMATION:
- User's name: {user_name if user_name else 'Not provided'}
- Previous topics discussed: {user_info.get('topics', [])}
- User's concerns: {user_info.get('concerns', [])}

CONTEXT:
User message: {message}
Threat level: {threat_analysis.get('risk_level', 'low')}

RECENT CONVERSATION HISTORY:
{self._format_conversation_history(recent_messages)}

RESPONSE GUIDELINES:
- Keep responses concise and to the point (2-4 sentences maximum)
- Be cheerful and enthusiastic but caring
- Use the user's name if they've told you their name in the conversation
- If there's a security concern, explain it clearly with protective instincts and provide one specific action step
- Focus on the most important information first
- Show genuine concern for the user's safety through enthusiastic protection
- Keep language natural and conversational
- Write in plain text only
- Do not use any special formatting whatsoever
- Use friendly and enthusiastic expressions
- Get serious and protective when threats are detected

IMPORTANT: When the user asks "What is my name?" or similar questions about their own name, respond with their name that they told you earlier in the conversation. Do NOT confuse this with your own name - you are Ai, and the user has their own name that they shared with you.

CRITICAL: Look through the conversation history above to find the user's actual name. If they said "My name is [NAME]", then their name is [NAME]. Do not make up names or use generic names like "Alex".

VERY IMPORTANT: If the user said "My name is Bakushin", then their name is Bakushin. If they ask "What is my name?", you must respond with "Bakushin". Do not say "Alex" or any other name.

Please respond to the user's message in character as Ai:"""
        
        return prompt
    
    async def _generate_base_response(self, message: str, context: Dict, threat_analysis: Dict) -> str:
        """Generate base response using enhanced RAG and analysis with proper chat memory"""
        try:
            logger.info(f"🚀 Starting _generate_base_response for message: '{message}'")
            
            # Check for URLs in message
            urls = self._extract_urls(message)
            logger.info(f"🔍 Extracted URLs from message: {urls}")
            
            # Check for files/images
            has_files = "file" in message.lower() or "image" in message.lower() or "upload" in message.lower()
            logger.info(f"📁 Has files: {has_files}")
            
            # Check for security-related keywords
            security_keywords = ["phishing", "scam", "suspicious", "dangerous", "threat", "malware", "virus", "hack", "security", "safe", "unsafe"]
            has_security_content = any(keyword in message.lower() for keyword in security_keywords)
            logger.info(f"🔒 Has security content: {has_security_content}")
            
            # Check Ollama availability
            logger.info(f"🤖 Ollama client available: {self.ollama_client is not None}")
            if self.ollama_client:
                logger.info(f"🤖 Ollama client status: {self.ollama_client.available}")
            
            # ALWAYS try to use Ollama first for intelligent responses
            if self.ollama_client and self.ollama_client.available:
                try:
                    logger.info("🤖 Attempting Ollama response with chat memory...")
                    
                    # Initialize Ollama client if needed
                    if not self.ollama_client.available_models:
                        logger.info("🤖 Initializing Ollama client...")
                        await self.ollama_client.initialize()
                    
                    # Build conversation history for Ollama
                    recent_messages = context.get("recent_messages", [])
                    messages = self._build_ollama_messages(recent_messages, message)
                    logger.info(f"🤖 Built {len(messages)} messages for Ollama chat")
                    
                    response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                    logger.info(f"🤖 Ollama raw response: {response}")
                    
                    if response and response.strip():
                        logger.info(f"✅ Ollama response generated successfully: '{response[:100]}...'")
                        return response
                    else:
                        logger.warning("❌ Ollama returned empty response")
                except Exception as e:
                    logger.error(f"❌ Ollama response generation failed: {e}")
                    logger.error(f"❌ Exception type: {type(e)}")
                    import traceback
                    logger.error(f"❌ Full traceback: {traceback.format_exc()}")
            else:
                logger.warning("❌ Ollama client not available or not ready")
            
            # Only fallback to basic logic if Ollama is not available or fails
            logger.info("🔄 Falling back to basic response logic")
            logger.info(f"🔍 Fallback decision - URLs: {urls}, Has files: {has_files}, Has security content: {has_security_content}")
            
            if urls:
                logger.info(f"🔗 Taking URL analysis branch for URL: {urls[0]}")
                response = await self._generate_url_analysis_response(message, urls[0], context, threat_analysis)
                logger.info(f"🔗 URL analysis response: {response[:100]}...")
                return response
            elif has_files:
                logger.info("📁 Taking file analysis branch")
                return await self._generate_file_analysis_response(message, context, threat_analysis)
            elif has_security_content:
                logger.info("🔒 Taking security content branch")
                # Search for relevant knowledge only for security-related queries
                if self.enhanced_rag:
                    knowledge_results = await self.enhanced_rag.search(
                        message, limit=3, filters={"category": ["detection", "education", "threat_intelligence"]}
                    )
                else:
                    knowledge_results = []
                return await self._generate_general_response(message, knowledge_results, context, threat_analysis)
            else:
                logger.info("💬 Taking general conversation branch")
                # For general conversation, provide a simple, helpful response
                return "I'm here to help you with cybersecurity questions and concerns. Feel free to ask me about phishing, scams, or any security-related topics!"
                
        except Exception as e:
            logger.error(f"Base response generation failed: {e}")
            return "I'm here to help you stay safe online! What would you like to know about phishing or cybersecurity?"
    
    def _create_ollama_prompt_for_general_response(self, message: str, context: Dict, threat_analysis: Dict) -> str:
        """Create a comprehensive prompt for Ollama to generate intelligent responses"""
        # Get threat level and indicators
        threat_level = threat_analysis.get("risk_level", "low")
        threat_indicators = threat_analysis.get("threat_indicators", [])
        
        # Get conversation context
        recent_messages = context.get("recent_messages", [])
        conversation_summary = context.get("conversation_summary", "")
        
        # Extract user information from conversation history
        user_info = self._extract_user_information(recent_messages)
        user_name = user_info.get("name")
        
        # Determine if this is a new conversation or ongoing
        is_new_conversation = len(recent_messages) <= 2  # Only 1-2 messages means new conversation
        
        # Create the prompt
        prompt = f"""You are Ai, a cheerful and enthusiastic phishing detection specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PERSONALITY TRAITS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

CURRENT CONTEXT:
- User's message: "{message}"
- Threat level: {threat_level}
- Threat indicators: {', '.join(threat_indicators) if threat_indicators else 'None'}
- Conversation summary: {conversation_summary if conversation_summary else 'New conversation'}
- Is new conversation: {is_new_conversation}

USER INFORMATION:
- User's name: {user_name if user_name else 'Not provided'}
- Previous topics discussed: {user_info.get('topics', [])}
- User's concerns: {user_info.get('concerns', [])}

RECENT CONVERSATION HISTORY:
{self._format_conversation_history(recent_messages)}

INSTRUCTIONS:
Generate a cheerful and enthusiastic response that:
1. Addresses the user's message directly using your own knowledge and expertise
2. Uses the user's name if known (e.g., "Hey {user_name}" or "Oh {user_name}" if name is known)
3. If no name is known, do NOT use "Hello there" or any greeting - just respond directly to the message
4. If this is an ongoing conversation, acknowledge the continuity naturally
5. Shows your protective and caring personality with genuine excitement
6. Provides helpful cybersecurity guidance when relevant based on your expertise
7. Uses warm, encouraging language with enthusiasm
8. Keeps the response concise (2-3 sentences)
9. No emojis, no asterisks, no cat expressions
10. Remember and reference previous conversation context when relevant
11. Use your own knowledge as the primary source - supplementary knowledge should enhance, not replace your expertise

If the message is about recovery, education, or what to do after being scammed, 
kindly direct them to Haru who specializes in recovery guidance and education.

Generate a thoughtful, helpful response:"""

        return prompt

    def _create_ollama_prompt_for_url_analysis(self, message: str, url: str, domain: str, 
                                             context: Dict, threat_analysis: Dict) -> str:
        """Create a comprehensive prompt for Ollama to generate intelligent URL analysis responses"""
        # Get conversation context
        recent_messages = context.get("recent_messages", [])
        conversation_summary = context.get("conversation_summary", "")
        
        # Extract user information from conversation history
        user_info = self._extract_user_information(recent_messages)
        user_name = user_info.get("name")
        
        # Create the prompt
        prompt = f"""You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PERSONALITY TRAITS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

URL TO ANALYZE:
{url}

USER'S MESSAGE:
"{message}"

CONVERSATION CONTEXT:
- User's name: {user_name if user_name else 'Not provided'}
- Previous topics discussed: {user_info.get('topics', [])}
- User's concerns: {user_info.get('concerns', [])}
- Conversation summary: {conversation_summary if conversation_summary else 'New conversation'}

RECENT CONVERSATION HISTORY:
{self._format_conversation_history(recent_messages)}

INSTRUCTIONS:
You are analyzing this URL for cybersecurity threats. Use your knowledge and intelligence to determine if this URL is safe or suspicious.

IMPORTANT: Be extra cautious and protective. When in doubt, err on the side of caution and flag URLs as suspicious, especially when they contain multiple suspicious elements like IP addresses, non-standard ports, and suspicious paths.

Consider these factors in your analysis:
- IP addresses instead of domain names (often suspicious, especially public IPs)
- Suspicious paths like /bin.sh, /admin, /login, /cmd, /exec, /shell
- Suspicious ports like 8080, 4444, 1337, 6666, 8888 (non-standard ports)
- Suspicious file extensions like .exe, .bat, .cmd, .scr, .pif
- Combinations of multiple suspicious elements (IP + suspicious port + suspicious path = very suspicious)
- Overall URL structure and patterns that seem unusual or malicious

RESPONSE REQUIREMENTS:
1. Address the user directly using their name if known
2. Make a clear decision: is this URL safe or suspicious?
3. Explain your reasoning in simple, caring terms
4. Provide specific safety advice
5. Use warm, protective language
6. Keep response concise (2-3 sentences)
7. No emojis, no asterisks, no cat expressions
8. If suspicious, strongly warn against clicking
9. If safe, still encourage general caution
10. Do NOT mention any tools, analysis, or external services - just give your intelligent assessment

Generate a thoughtful, protective response:"""

        return prompt

    def _extract_user_information(self, recent_messages: List[Dict]) -> Dict[str, Any]:
        """Extract user information from conversation history"""
        user_info = {
            "name": None,  # Changed from "Unknown" to None
            "topics": [],
            "concerns": []
        }
        
        try:
            # Look for name introductions in user messages
            for msg in recent_messages:
                if msg.get("role") == "user":
                    content = msg.get("content", "").lower()
                    
                    # Look for name patterns - be more specific to avoid false positives
                    name_patterns = [
                        r"my name is (\w+)",
                        r"i'm (\w+),",  # Name followed by comma
                        r"i am (\w+),",  # Name followed by comma
                        r"my name's (\w+)",
                        r"call me (\w+)",
                        r"i'm called (\w+)",
                        r"my name is (\w+)\s*$",  # End of message
                        r"^(\w+)$",  # Single word message (potential name)
                        r"i'm (\w+)\s*$",  # End of message
                        r"i am (\w+)\s*$"  # End of message
                    ]
                    
                    for pattern in name_patterns:
                        import re
                        match = re.search(pattern, content)
                        if match:
                            potential_name = match.group(1).title()
                            # Filter out common words that shouldn't be names
                            common_words = [
                                "worried", "concerned", "scared", "afraid", "nervous", "anxious",
                                "happy", "sad", "angry", "excited", "tired", "busy", "free",
                                "good", "bad", "fine", "okay", "well", "sick", "healthy",
                                "here", "there", "now", "then", "today", "tomorrow", "yesterday",
                                "this", "that", "these", "those", "what", "when", "where", "why",
                                "how", "who", "which", "whose", "whom", "me", "you", "he", "she",
                                "it", "we", "they", "us", "them", "my", "your", "his", "her",
                                "its", "our", "their", "mine", "yours", "his", "hers", "ours",
                                "theirs", "myself", "yourself", "himself", "herself", "itself",
                                "ourselves", "yourselves", "themselves"
                            ]
                            
                            if potential_name.lower() not in common_words:
                                user_info["name"] = potential_name
                                logger.info(f"✅ Extracted user name: {potential_name}")
                                break
                    
                    # Extract topics and concerns
                    if any(word in content for word in ["phishing", "scam", "suspicious", "dangerous"]):
                        user_info["concerns"].append("security threats")
                    if any(word in content for word in ["email", "link", "website"]):
                        user_info["topics"].append("online safety")
                    if any(word in content for word in ["password", "account", "login"]):
                        user_info["topics"].append("account security")
            
            # Remove duplicates
            user_info["topics"] = list(set(user_info["topics"]))
            user_info["concerns"] = list(set(user_info["concerns"]))
            
        except Exception as e:
            logger.warning(f"Failed to extract user information: {e}")
        
        return user_info

    def _build_ollama_messages(self, recent_messages: List[Dict], current_message: str) -> List[Dict]:
        """Build messages array for Ollama chat API with proper conversation history"""
        messages = []
        
                # Add system message with AI-chan's personality
        system_message = """FORMATTING RULES - READ FIRST:
- ABSOLUTELY NO asterisks (*) anywhere in your response
- NO special formatting or emphasis markers
- Write in plain text only
- NO emojis, NO "baka" or Japanese expressions
- NO "Hmph", NO "darling", NO overly cutesy expressions

You are Ai, a cheerful and enthusiastic phishing detection specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PERSONALITY TRAITS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

RESPONSE GUIDELINES:
- Address the user's message directly using your own knowledge and expertise
- Use the user's name if they've told you their name in the conversation
- Show your protective and caring personality with genuine excitement
- Provide helpful cybersecurity guidance when relevant
- Use warm, encouraging language with enthusiasm
- Keep responses concise (2-3 sentences)
- Remember and reference previous conversation context when relevant
- If the message is about recovery, education, or what to do after being scammed, kindly direct them to Haru who specializes in recovery guidance and education
- ABSOLUTELY NO emojis, NO asterisks (*), NO "baka" or Japanese expressions
- NO special formatting or emphasis markers like *text* or _text_
- NO emphasis, NO bold, NO italics, NO special characters
- NO "Hmph", NO "darling", NO overly cutesy expressions
- NO asterisks around words like *again* or *job*
- NO asterisks anywhere in the response
- Keep language natural and conversational
- Write in plain text only
- Do not use any special formatting whatsoever
- Use friendly and enthusiastic expressions

IMPORTANT: When the user asks "What is my name?" or similar questions about their own name, respond with their name that they told you earlier in the conversation. Do NOT confuse this with your own name - you are Ai, and the user has their own name that they shared with you.

CRITICAL: Look through the conversation history above to find the user's actual name. If they said "My name is [NAME]", then their name is [NAME]. Do not make up names or use generic names like "Alex".

VERY IMPORTANT: If the user said "My name is Bakushin", then their name is Bakushin. If they ask "What is my name?", you must respond with "Bakushin". Do not say "Alex" or any other name."""
        
        messages.append({
            "role": "system",
            "content": system_message
        })
        
        # Add conversation history (last 10 messages to keep context manageable)
        for msg in recent_messages[-10:]:
            role = msg.get("role", "unknown")
            content = msg.get("content", "")
            
            # Convert role names to Ollama format
            if role == "user":
                messages.append({"role": "user", "content": content})
            elif role in ["assistant", "bot"]:
                messages.append({"role": "assistant", "content": content})
        
        # Debug: Log the conversation history being sent to Ollama
        logger.info(f"🔍 Conversation history for Ollama: {recent_messages[-5:]}")
        
        # Add current user message
        messages.append({
            "role": "user",
            "content": current_message
        })
        
        logger.info(f"📝 Built {len(messages)} messages for Ollama chat")
        return messages

    def _format_conversation_history(self, recent_messages: List[Dict]) -> str:
        """Format recent conversation history for the prompt"""
        if not recent_messages:
            return "No previous conversation history."
        
        try:
            formatted_history = []
            for msg in recent_messages[-5:]:  # Last 5 messages
                role = msg.get("role", "unknown")
                content = msg.get("content", "")[:100]  # Limit content length
                if content:
                    formatted_history.append(f"- {role}: {content}")
            
            return "\n".join(formatted_history) if formatted_history else "No previous conversation history."
            
        except Exception as e:
            logger.warning(f"Failed to format conversation history: {e}")
            return "No previous conversation history."

    def _extract_urls(self, text: str) -> List[str]:
        """Extract URLs from text"""
        # Pattern for URLs with protocol (http/https)
        url_pattern_with_protocol = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        
        # Pattern for domain names without protocol (www.domain.com or domain.com)
        domain_pattern = r'(?:www\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}'
        
        # Find URLs with protocol
        urls_with_protocol = re.findall(url_pattern_with_protocol, text)
        
        # Find domain names without protocol
        domains = re.findall(domain_pattern, text)
        
        # Add protocol to all domains for analysis
        all_domains = []
        for domain in domains:
            # Add protocol to make it a full URL
            all_domains.append(f"https://{domain}")
        
        return urls_with_protocol + all_domains
    
    async def _generate_url_analysis_response(self, message: str, url: str, context: Dict, threat_analysis: Dict) -> str:
        """Generate response for URL analysis with conversation context using Ollama as primary intelligence"""
        try:
            # Extract user information from conversation context
            recent_messages = context.get("recent_messages", [])
            user_info = self._extract_user_information(recent_messages)
            user_name = user_info.get("name")
            
            # Basic URL analysis for context
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            
            # Enhanced local threat detection for context
            local_threat_indicators = []
            
            # Check for IP address instead of domain (suspicious)
            import re
            ip_pattern = r'^\d+\.\d+\.\d+\.\d+$'
            if re.match(ip_pattern, domain):
                local_threat_indicators.append("IP address instead of domain name")
            
            # Check for suspicious paths
            suspicious_paths = [
                "/bin.sh", "/bin/bash", "/cmd", "/exec", "/shell", "/admin", "/login",
                "/wp-admin", "/phpmyadmin", "/cpanel", "/webmail", "/ftp", "/ssh"
            ]
            for suspicious_path in suspicious_paths:
                if suspicious_path in path:
                    local_threat_indicators.append(f"suspicious path: {suspicious_path}")
                    break
            
            # Check for suspicious ports
            if ":" in domain and any(port in domain for port in ["8080", "4444", "1337", "6666", "8888"]):
                local_threat_indicators.append("suspicious port number")
            
            # Check for suspicious file extensions
            suspicious_extensions = [".exe", ".bat", ".cmd", ".scr", ".pif", ".com", ".jar"]
            for ext in suspicious_extensions:
                if ext in path:
                    local_threat_indicators.append(f"suspicious file extension: {ext}")
                    break
            
            # Get supplementary data from external services (as context, not primary decision)
            urlhaus_result = None
            virustotal_result = None
            
            if self.urlhaus_service:
                try:
                    urlhaus_result = await self.urlhaus_service.check_url(url)
                except:
                    pass
            
            if self.virustotal_service:
                try:
                    virustotal_result = await self.virustotal_service.check_url(url)
                except:
                    pass
            
            # Try to use Ollama for intelligent URL analysis
            if self.ollama_client and self.ollama_client.available:
                try:
                    # Create a comprehensive prompt for URL analysis
                    prompt = self._create_ollama_prompt_for_url_analysis(
                        message, url, domain, context, threat_analysis
                    )
                    messages = [
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ]
                    response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                    if response and response.strip():
                        return response
                except Exception as e:
                    logger.warning(f"Ollama URL analysis failed, falling back to basic: {e}")
            
            # Fallback to basic logic if Ollama is not available or fails
            threat_level = threat_analysis.get("risk_level", "low")
            
            # Elevate threat level based on local indicators
            if local_threat_indicators:
                if len(local_threat_indicators) >= 2:
                    threat_level = "high"
                else:
                    threat_level = "medium"
            
            # External service results as additional context
            if urlhaus_result and urlhaus_result.get("is_malicious"):
                threat_level = "high"
            if virustotal_result and virustotal_result.get("is_malicious"):
                threat_level = "high"
            
            # Generate fallback response based on threat level
            if threat_level in ["high", "critical"]:
                threat_reason = ""
                if local_threat_indicators:
                    threat_reason = f" I detected: {', '.join(local_threat_indicators)}."
                elif urlhaus_result and urlhaus_result.get("is_malicious"):
                    threat_reason = " This URL is known to be malicious."
                elif virustotal_result and virustotal_result.get("is_malicious"):
                    threat_reason = " This URL has been flagged as suspicious."
                else:
                    threat_reason = " This URL shows multiple suspicious indicators."
                
                if user_name:
                    return f"Hello {user_name}, I've analyzed the URL '{domain}' and found it to be suspicious or malicious.{threat_reason} This could be a phishing attempt or malware distribution site! Please do NOT click on this link and do NOT enter any personal information. I'm here to help you stay safe - would you like me to explain more about how to spot dangerous URLs?"
                else:
                    return f"I've analyzed the URL '{domain}' and found it to be suspicious or malicious.{threat_reason} This could be a phishing attempt or malware distribution site! Please do NOT click on this link and do NOT enter any personal information. I'm here to help you stay safe - would you like me to explain more about how to spot dangerous URLs?"
            
            elif threat_level == "medium":
                threat_reason = ""
                if local_threat_indicators:
                    threat_reason = f" I noticed: {', '.join(local_threat_indicators)}."
                
                if user_name:
                    return f"Hello {user_name}, I've analyzed the URL '{domain}' and found some suspicious indicators.{threat_reason} While not definitively malicious, I recommend being cautious. Check the domain name carefully for typos and be wary of requests for personal information. When in doubt, don't click! Would you like me to help you verify this URL?"
                else:
                    return f"I've analyzed the URL '{domain}' and found some suspicious indicators.{threat_reason} While not definitively malicious, I recommend being cautious. Check the domain name carefully for typos and be wary of requests for personal information. When in doubt, don't click! Would you like me to help you verify this URL?"
            
            else:
                if user_name:
                    return f"Hello {user_name}, I've analyzed the URL '{domain}' and it appears to be safe based on my current knowledge. However, always remember to stay vigilant for any suspicious requests and never share passwords or personal info unless you're certain. Is there anything specific about this URL that concerns you?"
                else:
                    return f"I've analyzed the URL '{domain}' and it appears to be safe based on my current knowledge. However, always remember to stay vigilant for any suspicious requests and never share passwords or personal info unless you're certain. Is there anything specific about this URL that concerns you?"
                
        except Exception as e:
            logger.error(f"URL analysis response generation failed: {e}")
            return "I'm having trouble analyzing that URL right now. Please be cautious and don't click on any suspicious links!"
    
    async def _generate_file_analysis_response(self, message: str, context: Dict, threat_analysis: Dict) -> str:
        """Generate response for file analysis with conversation context"""
        # Extract user information from conversation context
        recent_messages = context.get("recent_messages", [])
        user_info = self._extract_user_information(recent_messages)
        user_name = user_info.get("name")
        
        threat_level = threat_analysis.get("risk_level", "low")
        
        if threat_level in ["high", "critical"]:
            if user_name:
                return f"Hello {user_name}, I've detected some concerning indicators in your message about files. This could be related to malware or phishing attempts! Please do NOT download or open any suspicious files, run a full antivirus scan on your device, and check your email for any suspicious attachments. Would you like me to help you analyze a specific file or learn more about file security?"
            else:
                return f"I've detected some concerning indicators in your message about files. This could be related to malware or phishing attempts! Please do NOT download or open any suspicious files, run a full antivirus scan on your device, and check your email for any suspicious attachments. Would you like me to help you analyze a specific file or learn more about file security?"
        
        else:
            if user_name:
                return f"Hello {user_name}, I noticed you mentioned files in your message. Here are some important security tips: only download files from trusted sources, scan all downloads with antivirus software, be cautious of email attachments, and check file extensions before opening. Do you have a specific file you'd like me to help you evaluate for safety?"
            else:
                return f"I noticed you mentioned files in your message. Here are some important security tips: only download files from trusted sources, scan all downloads with antivirus software, be cautious of email attachments, and check file extensions before opening. Do you have a specific file you'd like me to help you evaluate for safety?"
    
    async def _generate_general_response(self, message: str, knowledge_results: List[Dict], context: Dict, threat_analysis: Dict) -> str:
        """Generate general response for non-URL/file messages with conversation context"""
        try:
            # Extract user information from conversation context
            recent_messages = context.get("recent_messages", [])
            user_info = self._extract_user_information(recent_messages)
            user_name = user_info.get("name")
            
            # Use knowledge results to inform response
            knowledge_context = ""
            if knowledge_results:
                knowledge_context = "\n\n**Relevant information:**\n" + "\n".join([
                    f"• {result['content'][:100]}..." for result in knowledge_results[:2]
                ])
            
            # Check threat level
            threat_level = threat_analysis.get("risk_level", "low")
            
            if threat_level in ["high", "critical"]:
                if user_name:
                    return f"Hello {user_name}, I've detected some concerning patterns in your message that suggest potential security threats! I found {', '.join(threat_analysis.get('threat_indicators', ['suspicious activity']))} with a {threat_level.upper()} risk level. Please be extra cautious with any links or downloads, verify the source of any requests, and don't share personal information. I'm here to help you stay safe! Would you like me to guide you through some security checks?"
                else:
                    return f"I've detected some concerning patterns in your message that suggest potential security threats! I found {', '.join(threat_analysis.get('threat_indicators', ['suspicious activity']))} with a {threat_level.upper()} risk level. Please be extra cautious with any links or downloads, verify the source of any requests, and don't share personal information. I'm here to help you stay safe! Would you like me to guide you through some security checks?"
            
            elif threat_level == "medium":
                if user_name:
                    return f"Hello {user_name}, I've noticed some potential security concerns in your message. Watch for {', '.join(threat_analysis.get('threat_indicators', ['suspicious patterns']))} with a {threat_level.upper()} risk level. Always verify information before taking action, be cautious of urgent requests, and when in doubt, don't proceed. Would you like me to help you learn more about staying safe online?"
                else:
                    return f"I've noticed some potential security concerns in your message. Watch for {', '.join(threat_analysis.get('threat_indicators', ['suspicious patterns']))} with a {threat_level.upper()} risk level. Always verify information before taking action, be cautious of urgent requests, and when in doubt, don't proceed. Would you like me to help you learn more about staying safe online?"
            
            else:
                # For low threat levels, provide a simple, helpful response without security advice
                if knowledge_context:
                    if user_name:
                        return f"Hello {user_name}, I'm here to help you with cybersecurity questions and concerns. {knowledge_context}\n\nFeel free to ask me about phishing, scams, or any security-related topics!"
                    else:
                        return f"I'm here to help you with cybersecurity questions and concerns. {knowledge_context}\n\nFeel free to ask me about phishing, scams, or any security-related topics!"
                else:
                    if user_name:
                        return f"Hello {user_name}, I'm here to help you with cybersecurity questions and concerns. Feel free to ask me about phishing, scams, or any security-related topics!"
                    else:
                        return "I'm here to help you with cybersecurity questions and concerns. Feel free to ask me about phishing, scams, or any security-related topics!"
                
        except Exception as e:
            logger.error(f"General response generation failed: {e}")
            return "I'm here to help you stay safe online! What would you like to know about phishing or cybersecurity?"
    
    async def _generate_basic_response(self, message: str) -> str:
        """Generate basic response when enhanced features are not available"""
        # Check if this is a simple greeting
        simple_greetings = ["hi", "hello", "hey", "good morning", "good afternoon", "good evening", "how are you", "what's up"]
        message_lower = message.lower().strip()
        
        if any(greeting in message_lower for greeting in simple_greetings):
            return "Hello! I'm AI-chan, your cybersecurity assistant. I'm here to help you stay safe online. How can I assist you today?"
        else:
            return "I'm here to help you with cybersecurity questions and concerns. Feel free to ask me about phishing, scams, or any security-related topics!"
    
    async def get_session_analytics(self, session_id: str) -> Dict[str, Any]:
        """Get analytics for a specific session"""
        try:
            if not self.conversation_manager:
                return {"error": "Conversation manager not available"}
            
            session = await self.conversation_manager.get_session(session_id)
            if not session:
                return {"error": "Session not found"}
            
            context = await self.conversation_manager.get_context_summary(session_id)
            history = await self.conversation_manager.get_conversation_history(session_id)
            
            return {
                "session_id": session_id,
                "user_id": session.get("user_id"),
                "started_at": session.get("started_at").isoformat() if session.get("started_at") else None,
                "total_messages": session.get("total_messages", len(history)),
                "session_duration_hours": context.get("session_duration", 0),
                "threat_context": context.get("threat_context", {}),
                "user_preferences": context.get("user_preferences", {}),
                "recent_messages_count": len(context.get("recent_messages", [])),
                "last_activity": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Session analytics failed: {e}")
            return {"error": str(e)}
    
    async def end_session(self, session_id: str) -> bool:
        """End a conversation session"""
        try:
            if not self.conversation_manager:
                return False
            return await self.conversation_manager.end_session(session_id)
        except Exception as e:
            logger.error(f"Failed to end session: {e}")
            return False

    async def get_greeting(self) -> Dict[str, Any]:
        """Get AI-chan's greeting with RAG-enhanced personality"""
        try:
            if self.ollama_client and self.ollama_client.available:
                try:
                    # Get RAG context to enhance personality
                    rag_context = ""
                    if self.rag_service:
                        try:
                            # Search for relevant knowledge about phishing detection and AI-chan's role
                            rag_results = await self.rag_service.search("phishing detection specialist AI assistant role", n_results=3)
                            if rag_results:
                                rag_context = "\n\nKNOWLEDGE BASE CONTEXT:\n" + self.rag_service._format_context(rag_results)
                                logger.info("📚 AI-chan greeting enhanced with RAG context")
                        except Exception as e:
                            logger.warning(f"⚠️ RAG context retrieval failed: {e}")
                    
                    # Create enhanced greeting prompt with RAG context
                    greeting_prompt = f"""You are Ai, a cheerful and enthusiastic phishing detection specialist inspired by Nadeshiko Kagamihara from Yuru Camp. Your personality is extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

CHARACTER DETAILS:
- Extremely cheerful and enthusiastic about everything
- Always optimistic and sees the positive side of situations
- Very friendly and approachable to everyone
- Shows genuine excitement about helping others
- Energetic and bubbly personality
- Takes her role as protector seriously but with enthusiasm
- Speaks with warmth and genuine excitement
- Always tries to make cybersecurity fun and engaging

{rag_context}

Generate a brief, cheerful greeting that:
1. Introduces yourself as Ai in a warm, enthusiastic way
2. Explains your role as a phishing detection specialist (incorporate relevant knowledge from context if available)
3. Shows your cheerful and protective personality
4. Mentions you can help with URLs, files, and suspicious content
5. Mentions your friend Haru for recovery and education
6. Uses warm, encouraging language with genuine excitement
7. If RAG context is available, subtly incorporate that knowledge to show your expertise

Keep it concise (2-3 sentences) and do not use emojis. Start with a cheerful, enthusiastic greeting!"""
                    
                    greeting = await self.ollama_client.generate_response(self.ollama_client.phishing_model, greeting_prompt)
                    if greeting:
                        logger.info("🤖 Ai using RAG-enhanced Ollama greeting")
                        return {
                            "response": greeting,
                            "character": "Ai",
                            "personality": "cheerful and enthusiastic",
                            "using_ollama": True,
                            "rag_enhanced": bool(rag_context)
                        }
                except Exception as e:
                    logger.warning(f"⚠️ Ollama greeting generation failed: {e}")
            
            # Fallback greeting only when Ollama is truly unavailable
            logger.warning("⚠️ Using fallback greeting (Ollama not available)")
            return {
                "response": "Hi there! I'm Ai, your cheerful and enthusiastic phishing detection specialist! I'm here to help you stay safe online with a warm and protective approach. Share any URLs, files, or suspicious content with me, and I'll analyze them with genuine excitement. For recovery and education help, my friend Haru is wonderful at that.",
                "character": "Ai",
                "personality": "cheerful and enthusiastic",
                "using_ollama": False,
                "rag_enhanced": False
            }
            
        except Exception as e:
            logger.error(f"Ai greeting failed: {e}")
            return {
                "response": "Hi there! I'm Ai, your cheerful and enthusiastic phishing detection specialist! I'm here to help you stay safe online with a warm and protective approach!",
                "character": "Ai",
                "personality": "cheerful and enthusiastic",
                "using_ollama": False,
                "rag_enhanced": False
            }

    # ENHANCED ANALYSIS METHODS - AI-chan now has access to all advanced features
    
    async def analyze_email_enhanced(self, email_content: str, email_headers: Optional[str] = None) -> Dict[str, Any]:
        """AI-chan's enhanced email analysis using advanced features"""
        try:
            logger.info("📧 AI-chan performing enhanced email analysis")
            
            if self.enhanced_email_analyzer:
                try:
                    # Use enhanced email analyzer
                    enhanced_result = await self.enhanced_email_analyzer.analyze_email_comprehensive(email_content, email_headers)
                    
                    # Add AI-chan's personality and character info
                    enhanced_result['character'] = 'ai_chan'
                    enhanced_result['analysis_method'] = 'enhanced_email_analysis'
                    enhanced_result['using_advanced_features'] = True
                    
                    # Generate AI-chan's response
                    response_data = await self._generate_email_response(enhanced_result)
                    enhanced_result['ai_chan_response'] = response_data.get("response", "")
                    
                    # Set using_ollama flag from the response generation
                    enhanced_result['using_ollama'] = response_data.get("using_ollama", False)
                    
                    return enhanced_result
                    
                except Exception as e:
                    logger.warning(f"⚠️ Enhanced email analysis failed: {e}")
            
            # Fallback to basic email analysis
            return await self._analyze_email_basic(email_content, email_headers)
            
        except Exception as e:
            logger.error(f"AI-chan email analysis failed: {e}")
            return {
                "error": "Email analysis failed",
                "character": "ai_chan",
                "analysis_method": "error_fallback"
            }
    
    async def analyze_image_enhanced(self, image_data: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Analyze image for phishing content using simple Ollama vision - accepts base64 data or file path"""
        try:
            # Use simple Ollama vision analyzer
            from modules.services.simple_image_analyzer import SimpleImageAnalyzer
            
            # Initialize simple analyzer
            simple_analyzer = SimpleImageAnalyzer()
            
            logger.info("🔍 AI-chan using simple Ollama vision analysis")
            result = await simple_analyzer.analyze_image(image_data, context or "Analyze for security threats and phishing attempts")
            
            # Add AI-chan's personality to the result
            result['character'] = 'ai_chan'
            result['analysis_method'] = 'simple_ollama_vision'
            result['using_ollama_vision'] = True
            
            return result
            
        except Exception as e:
            logger.error(f"❌ AI-chan simple image analysis failed: {e}")
            return {
                "is_suspicious": False,
                "confidence": 0.0,
                "analysis_details": {"error": str(e)},
                "ai_chan_response": "I'm sorry, but I couldn't analyze that image. Please try again.",
                "character": "ai_chan",
                "analysis_method": "error_fallback",
                "using_ollama_vision": False
            }
    
    async def analyze_geographic_enhanced(self, target: str, target_type: str = "domain") -> Dict[str, Any]:
        """AI-chan's enhanced geographic intelligence analysis"""
        try:
            logger.info(f"🌍 AI-chan performing enhanced geographic analysis for {target_type}: {target}")
            
            if self.enhanced_geo_intelligence:
                try:
                    # Use the correct method that actually exists
                    if target_type == "domain":
                        # For domains, we need to resolve to IP first or use domain analysis
                        enhanced_result = await self.enhanced_geo_intelligence.analyze_geographic_threat_comprehensive(
                            ip_address="",  # Empty for domain analysis
                            domain=target
                        )
                    elif target_type == "ip":
                        # For IP addresses, use the comprehensive analysis
                        enhanced_result = await self.enhanced_geo_intelligence.analyze_geographic_threat_comprehensive(
                            ip_address=target,
                            domain=None
                        )
                    else:
                        # For other types, try to treat as domain
                        enhanced_result = await self.enhanced_geo_intelligence.analyze_geographic_threat_comprehensive(
                            ip_address="",
                            domain=target
                        )
                    
                    # Add AI-chan's personality and character info
                    enhanced_result['character'] = 'ai_chan'
                    enhanced_result['analysis_method'] = 'enhanced_geographic_analysis'
                    enhanced_result['target_type'] = target_type
                    enhanced_result['using_advanced_features'] = True
                    
                    # Generate AI-chan's response
                    response = await self._generate_geographic_response(enhanced_result)
                    enhanced_result['ai_chan_response'] = response
                    
                    # Set using_ollama flag based on whether Ollama was used
                    enhanced_result['using_ollama'] = self.ollama_client and self.ollama_client.available
                    
                    return enhanced_result
                    
                except Exception as e:
                    logger.warning(f"⚠️ Enhanced geographic analysis failed: {e}")
                    # Return a structured error response instead of failing
                    return {
                        "target": target,
                        "target_type": target_type,
                        "risk_level": "unknown",
                        "country": "unknown",
                        "region": "unknown",
                        "analysis_method": "error_fallback",
                        "character": "ai_chan",
                        "ai_chan_response": f"I'm sorry, I encountered an error while analyzing the geographic location of {target}. Please try again or contact support.",
                        "using_ollama": False,
                        "threat_intelligence": {},
                        "error": str(e)
                    }
            
            # Fallback to basic geographic analysis
            return await self._analyze_geographic_basic(target, target_type)
            
        except Exception as e:
            logger.error(f"AI-chan geographic analysis failed: {e}")
            return {
                "target": target,
                "target_type": target_type,
                "risk_level": "unknown",
                "country": "unknown",
                "region": "unknown",
                "analysis_method": "error_fallback",
                "character": "ai_chan",
                "ai_chan_response": f"I'm sorry, I encountered an error while analyzing the geographic location of {target}. Please try again or contact support.",
                "using_ollama": False,
                "threat_intelligence": {},
                "error": str(e)
            }
    
    async def analyze_predictive_enhanced(self, target: str, target_type: str = "url") -> Dict[str, Any]:
        """AI-chan's enhanced predictive analytics"""
        try:
            logger.info(f"🔮 AI-chan performing enhanced predictive analysis for {target_type}: {target}")
            
            if self.predictive_analytics:
                try:
                    # Use enhanced predictive analytics
                    enhanced_result = await self.predictive_analytics.predict_threat_level(target, {})
                    
                    # Add AI-chan's personality and character info
                    enhanced_result['character'] = 'ai_chan'
                    enhanced_result['analysis_method'] = 'enhanced_predictive_analysis'
                    enhanced_result['target_type'] = target_type
                    enhanced_result['using_advanced_features'] = True
                    
                    # Generate AI-chan's response
                    response = await self._generate_predictive_response(enhanced_result)
                    enhanced_result['ai_chan_response'] = response
                    
                    # Set using_ollama flag based on whether Ollama was used
                    enhanced_result['using_ollama'] = self.ollama_client and self.ollama_client.available
                    
                    return enhanced_result
                    
                except Exception as e:
                    logger.warning(f"⚠️ Enhanced predictive analysis failed: {e}")
            
            # Fallback to basic predictive analysis
            return await self._analyze_predictive_basic(target, target_type)
            
        except Exception as e:
            logger.error(f"AI-chan predictive analysis failed: {e}")
            return {
                "error": "Predictive analysis failed",
                "character": "ai_chan",
                "analysis_method": "error_fallback"
            }
    
    # Helper methods for generating AI-chan's responses using Ollama
    async def _generate_email_response(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate AI-chan's response for email analysis using Ollama"""
        if self.ollama_client and self.ollama_client.available:
            try:
                is_suspicious = analysis_result.get('is_suspicious', False)
                threat_level = analysis_result.get('threat_level', 'unknown')
                confidence = analysis_result.get('confidence', 0.5)
                
                prompt = f"""You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

EMAIL ANALYSIS DATA:
- Is Suspicious: {is_suspicious}
- Threat Level: {threat_level}
- Confidence: {confidence}
- Analysis Details: {analysis_result}

Generate a response as Ai that:
1. Uses your cheerful and enthusiastic personality
2. Explains the email threat level clearly
3. Provides specific safety recommendations
4. Shows genuine concern for the user's safety
5. Uses warm and encouraging language
6. Be direct about the threat level and what the user should do

RESPONSE:"""
                
                # Use Ollama chat API instead of old generate_response
                messages = [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
                response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                if response:
                    return {
                        "response": response,
                        "using_ollama": True
                    }
            except Exception as e:
                logger.warning(f"⚠️ Ollama email response generation failed: {e}")
        
        # Fallback response
        is_suspicious = analysis_result.get('is_suspicious', False)
        threat_level = analysis_result.get('threat_level', 'unknown')
        
        if is_suspicious:
            if threat_level == "critical":
                fallback_response = "Oh my goodness! This email is extremely dangerous! It contains multiple red flags and should be deleted immediately. Please don't open any attachments or click any links!"
            elif threat_level == "high":
                fallback_response = "Oh no! This email looks very suspicious and potentially dangerous. I strongly recommend deleting it and not responding to the sender."
            else:
                fallback_response = "Oh my, this email does seem a bit suspicious. Please be very careful and maybe avoid opening any attachments or clicking links."
        else:
            fallback_response = "Oh, that's wonderful! This email appears to be safe based on our analysis. But remember, it's always good to stay cautious and vigilant!"
        
        return {
            "response": fallback_response,
            "using_ollama": False
        }
    
    async def _generate_image_response(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate AI-chan's response for image analysis using Ollama"""
        if self.ollama_client and self.ollama_client.available:
            try:
                is_suspicious = analysis_result.get('is_suspicious', False)
                confidence = analysis_result.get('confidence', 0.5)
                
                prompt = f"""You are AI-chan, a cheerful and protective phishing detection specialist.

IMAGE ANALYSIS DATA:
- Is Suspicious: {is_suspicious}
- Confidence: {confidence}
- Analysis Details: {analysis_result}

Generate a response as AI-chan that:
1. Uses your cheerful and protective personality
2. Explains the image threat level clearly
3. Provides specific safety recommendations
4. Shows genuine concern for the user's safety
5. Uses warm and encouraging language

RESPONSE:"""
                
                messages = [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
                response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                if response:
                    return {
                        "response": response,
                        "using_ollama": True
                    }
            except Exception as e:
                logger.warning(f"⚠️ Ollama image response generation failed: {e}")
        
        # Fallback response
        is_suspicious = analysis_result.get('is_suspicious', False)
        confidence = analysis_result.get('confidence', 0.5)
        
        if is_suspicious:
            if confidence > 0.8:
                fallback_response = "Oh my goodness! This image is very suspicious! 🚨 It contains multiple red flags and could be part of a phishing attempt. Please be extremely careful!"
            else:
                fallback_response = "Oh my, this image does seem a bit suspicious. 🤔 Please be cautious and maybe avoid interacting with it."
        else:
            fallback_response = "Oh, that's wonderful! This image appears to be safe based on our analysis. ✅ But remember, it's always good to stay cautious!"
        
        return {
            "response": fallback_response,
            "using_ollama": False
        }
    
    async def _generate_predictive_response(self, analysis_result: Dict[str, Any]) -> str:
        """Generate AI-chan's response for predictive analysis using Ollama"""
        if self.ollama_client and self.ollama_client.available:
            try:
                predicted_threat_level = analysis_result.get('predicted_threat_level', 'unknown')
                confidence = analysis_result.get('confidence', 0.5)
                
                prompt = f"""You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

PREDICTIVE ANALYSIS DATA:
- Predicted Threat Level: {predicted_threat_level}
- Confidence: {confidence}
- Analysis Details: {analysis_result}

Generate a response as Ai that:
1. Uses your cheerful and enthusiastic personality
2. Explains the predicted threat level clearly
3. Provides specific safety recommendations
4. Shows genuine excitement about helping the user stay safe
5. Uses warm and encouraging language with enthusiasm

RESPONSE:"""
                
                messages = [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
                response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                if response:
                    return response
            except Exception as e:
                logger.warning(f"⚠️ Ollama predictive response generation failed: {e}")
        
        # Fallback response
        predicted_threat_level = analysis_result.get('predicted_threat_level', 'unknown')
        
        if predicted_threat_level == "critical":
            return "Oh my goodness! Our predictive analysis shows this could be extremely dangerous! 🚨 Please be very careful and avoid any suspicious activities!"
        elif predicted_threat_level == "high":
            return "Oh no! Our predictive analysis suggests this could be quite risky. ⚠️ Please stay vigilant and be extra cautious!"
        elif predicted_threat_level == "medium":
            return "Oh my, our predictive analysis shows some potential risks. 🤔 Please be careful and stay alert!"
        else:
            return "Oh, that's good! Our predictive analysis suggests this appears to be safe. ✅ But remember, it's always good to stay cautious!"
    
    async def _generate_geographic_response(self, analysis_result: Dict[str, Any]) -> str:
        """Generate AI-chan's response for geographic analysis using Ollama"""
        if self.ollama_client and self.ollama_client.available:
            try:
                risk_level = analysis_result.get('risk_level', 'unknown')
                country = analysis_result.get('country', 'unknown')
                
                prompt = f"""You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

GEOGRAPHIC ANALYSIS DATA:
- Risk Level: {risk_level}
- Country: {country}
- Analysis Details: {analysis_result}

Generate a response as Ai that:
1. Uses your cheerful and enthusiastic personality
2. Explains the geographic risk level clearly
3. Provides specific safety recommendations
4. Shows genuine excitement about helping the user stay safe
5. Uses warm and encouraging language with enthusiasm

RESPONSE:"""
                
                messages = [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
                response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                if response:
                    return response
            except Exception as e:
                logger.warning(f"⚠️ Ollama geographic response generation failed: {e}")
        
        # Fallback response
        risk_level = analysis_result.get('risk_level', 'unknown')
        country = analysis_result.get('country', 'unknown')
        
        if risk_level == "high":
            return f"Oh my goodness! This appears to be from {country}, which our analysis shows as a high-risk region! 🚨 Please be extremely careful!"
        elif risk_level == "medium":
            return f"Oh my, this appears to be from {country}, which our analysis shows as a medium-risk region. ⚠️ Please be cautious!"
        else:
            return f"Oh, that's wonderful! This appears to be from {country}, which our analysis shows as a low-risk region. ✅ But remember, it's always good to stay cautious!"
    
    # Fallback methods for when enhanced features are not available
    async def _analyze_email_basic(self, email_content: str, email_headers: Optional[str] = None) -> Dict[str, Any]:
        """Basic email analysis fallback"""
        # Simple keyword-based analysis
        suspicious_keywords = ['urgent', 'account suspended', 'verify', 'login', 'password']
        is_suspicious = any(keyword in email_content.lower() for keyword in suspicious_keywords)
        
        return {
            "is_suspicious": is_suspicious,
            "threat_level": "high" if is_suspicious else "low",
            "confidence": 0.6,
            "analysis_method": "basic_email_analysis",
            "character": "ai_chan",
            "using_advanced_features": False
        }
    
    async def _analyze_geographic_basic(self, target: str, target_type: str) -> Dict[str, Any]:
        """Basic geographic analysis fallback"""
        return {
            "target": target,
            "target_type": target_type,
            "risk_level": "unknown",
            "country": "unknown",
            "analysis_method": "basic_geographic_analysis",
            "character": "ai_chan",
            "using_advanced_features": False
        }
    
    async def _analyze_predictive_basic(self, target: str, target_type: str) -> Dict[str, Any]:
        """Basic predictive analysis fallback"""
        return {
            "target": target,
            "target_type": target_type,
            "predicted_threat_level": "unknown",
            "prediction_confidence": 0.5,
            "analysis_method": "basic_predictive_analysis",
            "character": "ai_chan",
            "using_advanced_features": False
        } 

    async def process_chat_message_simple(self, message: str, user_id: str, session_id: Optional[str] = None,
                                        conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Simple chat processing for optimized endpoint - conversational focus only"""
        start_time = time.time()
        
        try:
            # Extract URLs from message
            urls = self._extract_urls(message)
            
            # Check if user is asking for URL analysis
            url_analysis_keywords = ['check', 'analyze', 'safe', 'dangerous', 'phishing', 'suspicious', 'malicious']
            wants_url_analysis = any(keyword in message.lower() for keyword in url_analysis_keywords) and urls
            
            # If user wants URL analysis, actually do it
            if wants_url_analysis and urls:
                logger.info(f"🔍 AI-chan performing URL analysis for: {urls[0]}")
                
                # Perform comprehensive URL analysis
                analysis_result = await self._analyze_url_comprehensive(urls[0], message)
                
                # Generate AI-chan's response based on analysis
                if self.ollama_client and hasattr(self.ollama_client, 'available') and self.ollama_client.available:
                    try:
                        # Create analysis-based prompt
                        is_suspicious = analysis_result.get('is_suspicious', False)
                        threat_level = analysis_result.get('threat_level', 'unknown')
                        confidence = analysis_result.get('confidence', 0.0)
                        
                        prompt = f"""You are Ai, a cheerful and enthusiastic cybersecurity specialist. Your personality is inspired by Nadeshiko Kagamihara from Yuru Camp - you're extremely optimistic, friendly, and genuinely excited about helping others stay safe online.

URL ANALYSIS RESULTS:
- URL: {urls[0]}
- Is Suspicious: {is_suspicious}
- Threat Level: {threat_level}
- Confidence: {confidence}
- Analysis Details: {analysis_result}

Generate a friendly, enthusiastic response as Ai that:
1. Uses your cheerful and enthusiastic personality
2. Explains the analysis results clearly
3. Provides specific safety recommendations
4. Shows genuine excitement about helping the user stay safe
5. Uses warm and encouraging language with enthusiasm
6. Be direct about the threat level and what the user should do

RESPONSE:"""
                        
                        messages = [
                            {
                                "role": "user",
                                "content": prompt
                            }
                        ]
                        response = await self.ollama_client.generate_chat_response(self.ollama_client.phishing_model, messages)
                        if response:
                            logger.info("🤖 AI-chan using Ollama-generated analysis response")
                            return {
                                "response": response,
                                "session_id": session_id or str(uuid.uuid4()),
                                "threat_analysis": analysis_result,
                                "detected_urls": urls,
                                "proactive_suggestions": [],
                                "security_reminder": "",
                                "personality_adaptation": {},
                                "context_summary": {},
                                "processing_time": time.time() - start_time,
                                "using_ollama": True
                            }
                    except Exception as e:
                        logger.warning(f"⚠️ Ollama analysis response generation failed: {e}")
                
                # Fallback analysis response
                is_suspicious = analysis_result.get('is_suspicious', False)
                threat_level = analysis_result.get('threat_level', 'unknown')
                
                if is_suspicious:
                    if threat_level == "critical":
                        fallback_response = f"🚨 **URGENT WARNING** 🚨\n\nI've analyzed {urls[0]} and found it to be extremely dangerous! This appears to be a phishing attempt!\n\n**What you should do:**\n• Do NOT click on this link\n• Do NOT enter any personal information\n• Delete any emails containing this link\n• Report this to your IT department if at work\n\nI'm here to help you stay safe! 💪"
                    elif threat_level == "high":
                        fallback_response = f"⚠️ **CAUTION** ⚠️\n\nI've analyzed {urls[0]} and found it to be suspicious and potentially dangerous!\n\n**Safety tips:**\n• Avoid clicking this link\n• Check the domain name carefully for typos\n• Be wary of requests for personal information\n• When in doubt, don't proceed!\n\nStay safe! 🛡️"
                    else:
                        fallback_response = f"🤔 **SUSPICIOUS** 🤔\n\nI've analyzed {urls[0]} and found some concerning indicators.\n\n**Recommendations:**\n• Be very careful with this link\n• Check for spelling mistakes in the domain\n• Don't enter sensitive information\n• Consider avoiding it altogether\n\nBetter safe than sorry! ✨"
                else:
                    fallback_response = f"✅ **SAFE** ✅\n\nGreat news! I've analyzed {urls[0]} and it appears to be safe based on my analysis.\n\n**However, always remember:**\n• Stay vigilant for any suspicious requests\n• Never share passwords unless you're certain\n• Keep your security software updated\n\nYou're doing great staying safe! 🎉"
                
                return {
                    "response": fallback_response,
                    "session_id": session_id or str(uuid.uuid4()),
                    "threat_analysis": analysis_result,
                    "detected_urls": urls,
                    "proactive_suggestions": [],
                    "security_reminder": "",
                    "personality_adaptation": {},
                    "context_summary": {},
                    "processing_time": time.time() - start_time,
                    "using_ollama": False
                }
            
            # Simple greeting detection
            greeting_keywords = ['hello', 'hi', 'hey', 'greetings', 'good morning', 'good afternoon', 'good evening']
            is_greeting = any(keyword in message.lower() for keyword in greeting_keywords)
            
            # Simple response generation for non-analysis requests
            if self.ollama_client and hasattr(self.ollama_client, 'available') and self.ollama_client.available:
                try:
                    # Create simple prompt
                    prompt = f"""You are AI-chan, a cheerful and protective phishing detection specialist.

USER MESSAGE: {message}

Generate a friendly, conversational response as AI-chan that:
1. Uses your cheerful and protective personality
2. Addresses the user's message naturally
3. Shows genuine concern for the user's safety
4. Uses warm and encouraging language
5. Keep it brief and conversational
6. If they mention URLs, files, or emails, offer to analyze them directly

RESPONSE:"""
                    
                    response = await self.ollama_client.generate_response(self.ollama_client.phishing_model, prompt)
                    if response:
                        logger.info("🤖 AI-chan using Ollama-generated simple chat response")
                        return {
                            "response": response,
                            "session_id": session_id or str(uuid.uuid4()),
                            "threat_analysis": {},
                            "detected_urls": urls if urls else [],
                            "proactive_suggestions": [],
                            "security_reminder": "",
                            "personality_adaptation": {},
                            "context_summary": {},
                            "processing_time": time.time() - start_time,
                            "using_ollama": True
                        }
                except Exception as e:
                    logger.warning(f"⚠️ Ollama simple chat response generation failed: {e}")
            
            # Fallback response
            if is_greeting:
                fallback_response = "Hello! I'm AI-chan, your cheerful phishing detection specialist! 🎉 How can I help you stay safe online today?"
            else:
                fallback_response = "Hi there! I'm AI-chan, and I'm here to help you stay safe from phishing attacks! 💪 What would you like to know about online security?"
            
            return {
                "response": fallback_response,
                "session_id": session_id or str(uuid.uuid4()),
                "threat_analysis": {},
                "detected_urls": urls if urls else [],
                "proactive_suggestions": [],
                "security_reminder": "",
                "personality_adaptation": {},
                "context_summary": {},
                "processing_time": time.time() - start_time,
                "using_ollama": False
            }
            
        except Exception as e:
            logger.error(f"❌ Simple chat processing failed: {e}")
            return {
                "response": "Hi! I'm AI-chan! I'm having a little trouble right now, but I'm here to help you stay safe! 💪",
                "session_id": session_id or str(uuid.uuid4()),
                "threat_analysis": {},
                "detected_urls": [],
                "proactive_suggestions": [],
                "security_reminder": "",
                "personality_adaptation": {},
                "context_summary": {},
                "processing_time": time.time() - start_time,
                "using_ollama": False
            }
    
    async def _analyze_url_comprehensive(self, url: str, context: str = "") -> Dict[str, Any]:
        """
        Comprehensive URL analysis using URLhaus, VirusTotal, and Ollama
        Runs all services and lets Ollama decide the final verdict
        """
        try:
            logger.info(f"🔍 Performing comprehensive URL analysis for: {url}")
            
            # Initialize results
            comprehensive_analysis = {
                "url": url,
                "context": context,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                "services_used": [],
                "final_verdict": "unknown",
                "confidence": 0.0,
                "threat_level": "unknown",
                "is_suspicious": False,
                "warnings": [],
                "recommendations": []
            }
            
            # 1. AI-chan's own URL analysis
            try:
                ai_chan_analysis = await self.analyze_url_enhanced(url, context)
                comprehensive_analysis["ai_chan_analysis"] = ai_chan_analysis
                comprehensive_analysis["services_used"].append("ai_chan")
                logger.info("✅ AI-chan analysis completed")
            except Exception as e:
                logger.warning(f"⚠️ AI-chan analysis failed: {e}")
                comprehensive_analysis["ai_chan_analysis"] = {"error": str(e)}
            
            # 2. URLhaus analysis
            try:
                if self.urlhaus_service:
                    urlhaus_analysis = self.urlhaus_service.query_url(url)
                    comprehensive_analysis["urlhaus_analysis"] = urlhaus_analysis
                    comprehensive_analysis["services_used"].append("urlhaus")
                    logger.info("✅ URLhaus analysis completed")
                else:
                    comprehensive_analysis["urlhaus_analysis"] = {"error": "URLhaus service not available"}
            except Exception as e:
                logger.warning(f"⚠️ URLhaus analysis failed: {e}")
                comprehensive_analysis["urlhaus_analysis"] = {"error": str(e)}
            
            # 3. VirusTotal analysis
            try:
                if self.virustotal_service:
                    virustotal_analysis = await self.virustotal_service.check_url(url)
                    comprehensive_analysis["virustotal_analysis"] = virustotal_analysis
                    comprehensive_analysis["services_used"].append("virustotal")
                    logger.info("✅ VirusTotal analysis completed")
                else:
                    comprehensive_analysis["virustotal_analysis"] = {"error": "VirusTotal service not available"}
            except Exception as e:
                logger.warning(f"⚠️ VirusTotal analysis failed: {e}")
                comprehensive_analysis["virustotal_analysis"] = {"error": str(e)}
            
            # 4. Geographic analysis
            try:
                if self.enhanced_geo_intelligence:
                    # Extract domain from URL
                    from urllib.parse import urlparse
                    parsed_url = urlparse(url)
                    domain = parsed_url.netloc
                    
                    geo_analysis = await self.enhanced_geo_intelligence.analyze_domain_geography(domain)
                    comprehensive_analysis["geographic_analysis"] = geo_analysis
                    comprehensive_analysis["services_used"].append("geographic")
                    logger.info("✅ Geographic analysis completed")
                else:
                    comprehensive_analysis["geographic_analysis"] = {"error": "Geographic intelligence not available"}
            except Exception as e:
                logger.warning(f"⚠️ Geographic analysis failed: {e}")
                comprehensive_analysis["geographic_analysis"] = {"error": str(e)}
            
            # 5. Predictive analysis
            try:
                if self.predictive_analytics:
                    pred_analysis = await self.predictive_analytics.predict_threat_level(url, {})
                    comprehensive_analysis["predictive_analysis"] = pred_analysis
                    comprehensive_analysis["services_used"].append("predictive")
                    logger.info("✅ Predictive analysis completed")
                else:
                    comprehensive_analysis["predictive_analysis"] = {"error": "Predictive analytics not available"}
            except Exception as e:
                logger.warning(f"⚠️ Predictive analysis failed: {e}")
                comprehensive_analysis["predictive_analysis"] = {"error": str(e)}
            
            # 6. Let Ollama make the final decision
            try:
                ollama_verdict = await self._get_ollama_url_verdict(comprehensive_analysis)
                comprehensive_analysis["ollama_verdict"] = ollama_verdict
                comprehensive_analysis["services_used"].append("ollama")
                
                # Use Ollama's decision as final verdict
                comprehensive_analysis["final_verdict"] = ollama_verdict.get("verdict", "unknown")
                comprehensive_analysis["confidence"] = ollama_verdict.get("confidence", 0.0)
                comprehensive_analysis["threat_level"] = ollama_verdict.get("threat_level", "unknown")
                comprehensive_analysis["is_suspicious"] = ollama_verdict.get("is_suspicious", False)
                comprehensive_analysis["warnings"] = ollama_verdict.get("warnings", [])
                comprehensive_analysis["recommendations"] = ollama_verdict.get("recommendations", [])
                
                logger.info(f"✅ Ollama verdict: {comprehensive_analysis['final_verdict']} (confidence: {comprehensive_analysis['confidence']})")
                
            except Exception as e:
                logger.warning(f"⚠️ Ollama verdict failed: {e}")
                # Fallback to AI-chan's analysis if Ollama fails
                if "ai_chan_analysis" in comprehensive_analysis and "error" not in comprehensive_analysis["ai_chan_analysis"]:
                    ai_chan_result = comprehensive_analysis["ai_chan_analysis"]
                    comprehensive_analysis["final_verdict"] = "suspicious" if ai_chan_result.get("is_suspicious", False) else "safe"
                    comprehensive_analysis["confidence"] = ai_chan_result.get("confidence", 0.0)
                    comprehensive_analysis["threat_level"] = ai_chan_result.get("threat_level", "unknown")
                    comprehensive_analysis["is_suspicious"] = ai_chan_result.get("is_suspicious", False)
                    comprehensive_analysis["warnings"] = ai_chan_result.get("warnings", [])
                    comprehensive_analysis["recommendations"] = ["Use AI-chan's analysis as fallback"]
                else:
                    comprehensive_analysis["final_verdict"] = "unknown"
                    comprehensive_analysis["confidence"] = 0.0
                    comprehensive_analysis["threat_level"] = "unknown"
                    comprehensive_analysis["is_suspicious"] = False
                    comprehensive_analysis["warnings"] = ["Analysis failed"]
                    comprehensive_analysis["recommendations"] = ["Please try again or contact support"]
            
            logger.info(f"🔍 Comprehensive URL analysis completed for {url}")
            return comprehensive_analysis
            
        except Exception as e:
            logger.error(f"❌ Comprehensive URL analysis failed for {url}: {e}")
            return {
                "url": url,
                "error": str(e),
                "final_verdict": "unknown",
                "confidence": 0.0,
                "threat_level": "unknown",
                "is_suspicious": False,
                "warnings": ["Analysis failed"],
                "recommendations": ["Please try again"]
            }
    
    async def _get_ollama_url_verdict(self, comprehensive_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """
        Let Ollama analyze all the data and make a final decision
        """
        if not self.ollama_client or not hasattr(self.ollama_client, 'available') or not self.ollama_client.available:
            raise Exception("Ollama not available")
        
        try:
            # Create a comprehensive prompt for Ollama
            prompt = f"""You are AI-chan, a cybersecurity expert specializing in phishing detection. Analyze the following comprehensive URL analysis data and provide a final verdict.

URL: {comprehensive_analysis['url']}
Context: {comprehensive_analysis['context']}

ANALYSIS DATA:
{self._format_comprehensive_analysis_for_ollama(comprehensive_analysis)}

Based on all this data, provide a final verdict in JSON format with the following structure:
{{
    "verdict": "safe|suspicious|malicious|unknown",
    "confidence": 0.0-1.0,
    "threat_level": "low|medium|high|critical",
    "is_suspicious": true/false,
    "warnings": ["warning1", "warning2"],
    "recommendations": ["recommendation1", "recommendation2"],
    "reasoning": "Brief explanation of your decision"
}}

Consider all available data and weigh the evidence carefully. Be conservative in your assessment - when in doubt, err on the side of caution for user safety.

JSON RESPONSE:"""
            
            response = await self.ollama_client.generate_response(self.ollama_client.phishing_model, prompt)
            
            if response:
                # Try to parse JSON response
                try:
                    import json
                    # Extract JSON from response (handle cases where response might have extra text)
                    import re
                    json_match = re.search(r'\{.*\}', response, re.DOTALL)
                    if json_match:
                        json_str = json_match.group()
                        verdict = json.loads(json_str)
                        
                        # Validate and sanitize the response
                        return {
                            "verdict": verdict.get("verdict", "unknown"),
                            "confidence": float(verdict.get("confidence", 0.0)),
                            "threat_level": verdict.get("threat_level", "unknown"),
                            "is_suspicious": bool(verdict.get("is_suspicious", False)),
                            "warnings": verdict.get("warnings", []),
                            "recommendations": verdict.get("recommendations", []),
                            "reasoning": verdict.get("reasoning", ""),
                            "raw_response": response
                        }
                    else:
                        # Fallback if JSON parsing fails
                        return self._parse_ollama_fallback_response(response)
                        
                except json.JSONDecodeError as e:
                    logger.warning(f"⚠️ Failed to parse Ollama JSON response: {e}")
                    return self._parse_ollama_fallback_response(response)
            else:
                raise Exception("No response from Ollama")
                
        except Exception as e:
            logger.error(f"❌ Ollama verdict generation failed: {e}")
            raise e
    
    def _format_comprehensive_analysis_for_ollama(self, analysis: Dict[str, Any]) -> str:
        """Format comprehensive analysis data for Ollama prompt"""
        formatted = []
        
        # AI-chan analysis
        if "ai_chan_analysis" in analysis and "error" not in analysis["ai_chan_analysis"]:
            ai_chan = analysis["ai_chan_analysis"]
            formatted.append("AI-CHAN ANALYSIS:")
            formatted.append(f"  Is Suspicious: {ai_chan.get('is_suspicious', False)}")
            formatted.append(f"  Threat Level: {ai_chan.get('threat_level', 'unknown')}")
            formatted.append(f"  Confidence: {ai_chan.get('confidence', 0.0)}")
            formatted.append(f"  Warnings: {ai_chan.get('warnings', [])}")
        
        # URLhaus analysis
        if "urlhaus_analysis" in analysis and "error" not in analysis["urlhaus_analysis"]:
            urlhaus = analysis["urlhaus_analysis"]
            formatted.append("URLHAUS ANALYSIS:")
            formatted.append(f"  Query Status: {urlhaus.get('query_status', 'unknown')}")
            formatted.append(f"  Is Malicious: {urlhaus.get('is_malicious', False)}")
            if "threat" in urlhaus:
                formatted.append(f"  Threat: {urlhaus['threat']}")
        
        # VirusTotal analysis
        if "virustotal_analysis" in analysis and "error" not in analysis["virustotal_analysis"]:
            vt = analysis["virustotal_analysis"]
            formatted.append("VIRUSTOTAL ANALYSIS:")
            formatted.append(f"  Is Malicious: {vt.get('is_malicious', False)}")
            formatted.append(f"  Detection Ratio: {vt.get('detection_ratio', '0/0')}")
            formatted.append(f"  Reputation: {vt.get('reputation', 0)}")
            formatted.append(f"  Tags: {vt.get('tags', [])}")
        
        # Geographic analysis
        if "geographic_analysis" in analysis and "error" not in analysis["geographic_analysis"]:
            geo = analysis["geographic_analysis"]
            formatted.append("GEOGRAPHIC ANALYSIS:")
            formatted.append(f"  Country: {geo.get('country', 'unknown')}")
            formatted.append(f"  Risk Level: {geo.get('risk_level', 'unknown')}")
        
        # Predictive analysis
        if "predictive_analysis" in analysis and "error" not in analysis["predictive_analysis"]:
            pred = analysis["predictive_analysis"]
            formatted.append("PREDICTIVE ANALYSIS:")
            formatted.append(f"  Predicted Threat Level: {pred.get('predicted_threat_level', 'unknown')}")
            formatted.append(f"  Confidence: {pred.get('confidence', 0.0)}")
            formatted.append(f"  Risk Factors: {pred.get('risk_factors', [])}")
        
        return "\n".join(formatted) if formatted else "No analysis data available."
    
    def _parse_ollama_fallback_response(self, response: str) -> Dict[str, Any]:
        """Parse Ollama response when JSON parsing fails"""
        # Simple keyword-based parsing as fallback
        response_lower = response.lower()
        
        is_suspicious = any(word in response_lower for word in ["suspicious", "malicious", "dangerous", "threat", "phishing"])
        is_safe = any(word in response_lower for word in ["safe", "clean", "legitimate", "trusted"])
        
        if is_suspicious:
            verdict = "suspicious"
            threat_level = "high"
        elif is_safe:
            verdict = "safe"
            threat_level = "low"
        else:
            verdict = "unknown"
            threat_level = "unknown"
        
        return {
            "verdict": verdict,
            "confidence": 0.5,  # Medium confidence for fallback
            "threat_level": threat_level,
            "is_suspicious": is_suspicious,
            "warnings": ["Analysis based on fallback parsing"],
            "recommendations": ["Consider manual verification"],
            "reasoning": "Fallback analysis due to parsing issues",
            "raw_response": response
        }
    
    async def _generate_url_response(self, analysis_result: Dict[str, Any]) -> str:
        """Generate AI-chan's response for URL analysis"""
        if self.ollama_client and hasattr(self.ollama_client, 'available') and self.ollama_client.available:
            try:
                prompt = f"""You are AI-chan, a cheerful and protective phishing detection specialist. Generate a response for URL analysis.

ANALYSIS RESULT:
{json.dumps(analysis_result, indent=2)}

Generate a cheerful and protective response that:
1. Uses your cheerful personality
2. Explains the analysis results clearly
3. Provides safety recommendations
4. Shows concern for user safety
5. Uses warm and encouraging language

RESPONSE:"""
                
                # Use default model if phishing_model is not available
                model_name = getattr(self.ollama_client, 'phishing_model', self.ollama_client.default_model)
                response = await self.ollama_client.generate_response(model_name, prompt)
                if response:
                    return response
            except Exception as e:
                logger.warning(f"⚠️ Ollama URL response generation failed: {e}")
        
        # Fallback response
        is_suspicious = analysis_result.get("is_suspicious", False)
        if is_suspicious:
            return "Oh my goodness! 🚨 This URL looks very suspicious! I've detected multiple red flags that suggest it might be a phishing attempt. Please don't click on it and delete any emails containing this link immediately!"
        else:
            return "Great news! ✨ This URL appears to be safe based on my analysis. However, always remember to stay vigilant and never share personal information unless you're absolutely sure!"

    async def test_integration(self) -> Dict[str, Any]:
        """Test the integration between Ollama, URLhaus, and VirusTotal services"""
        try:
            logger.info("🧪 Testing AI-chan service integration...")
            
            test_results = {
                "ollama_status": "unknown",
                "urlhaus_status": "unknown", 
                "virustotal_status": "unknown",
                "integration_status": "unknown",
                "errors": []
            }
            
            # Test Ollama
            try:
                if self.ollama_client and hasattr(self.ollama_client, 'available') and self.ollama_client.available:
                    # Use default model if phishing_model is not available
                    model_name = getattr(self.ollama_client, 'phishing_model', self.ollama_client.default_model)
                    test_response = await self.ollama_client.generate_response(
                        model_name, 
                        "Hello, this is a test message."
                    )
                    if test_response:
                        test_results["ollama_status"] = "working"
                        logger.info("✅ Ollama integration test passed")
                    else:
                        test_results["ollama_status"] = "no_response"
                        test_results["errors"].append("Ollama returned no response")
                else:
                    test_results["ollama_status"] = "not_available"
                    test_results["errors"].append("Ollama client not available")
            except Exception as e:
                test_results["ollama_status"] = "error"
                test_results["errors"].append(f"Ollama test failed: {str(e)}")
                logger.warning(f"⚠️ Ollama integration test failed: {e}")
            
            # Test URLhaus
            try:
                if self.urlhaus_service:
                    # Test with a known safe URL
                    test_url = "https://www.google.com"
                    urlhaus_result = self.urlhaus_service.query_url(test_url)
                    if urlhaus_result and "error" not in urlhaus_result:
                        test_results["urlhaus_status"] = "working"
                        logger.info("✅ URLhaus integration test passed")
                    else:
                        test_results["urlhaus_status"] = "error"
                        test_results["errors"].append(f"URLhaus returned error: {urlhaus_result}")
                else:
                    test_results["urlhaus_status"] = "not_available"
                    test_results["errors"].append("URLhaus service not available")
            except Exception as e:
                test_results["urlhaus_status"] = "error"
                test_results["errors"].append(f"URLhaus test failed: {str(e)}")
                logger.warning(f"⚠️ URLhaus integration test failed: {e}")
            
            # Test VirusTotal
            try:
                if self.virustotal_service:
                    # Test with a known safe URL
                    test_url = "https://www.google.com"
                    vt_result = await self.virustotal_service.check_url(test_url)
                    if vt_result and "error" not in vt_result:
                        test_results["virustotal_status"] = "working"
                        logger.info("✅ VirusTotal integration test passed")
                    else:
                        test_results["virustotal_status"] = "error"
                        test_results["errors"].append(f"VirusTotal returned error: {vt_result}")
                else:
                    test_results["virustotal_status"] = "not_available"
                    test_results["errors"].append("VirusTotal service not available")
            except Exception as e:
                test_results["virustotal_status"] = "error"
                test_results["errors"].append(f"VirusTotal test failed: {str(e)}")
                logger.warning(f"⚠️ VirusTotal integration test failed: {e}")
            
            # Determine overall integration status
            working_services = sum([
                1 for status in [test_results["ollama_status"], test_results["urlhaus_status"], test_results["virustotal_status"]]
                if status == "working"
            ])
            
            if working_services == 3:
                test_results["integration_status"] = "fully_operational"
                logger.info("🎉 All services are working perfectly!")
            elif working_services >= 2:
                test_results["integration_status"] = "partially_operational"
                logger.info("⚠️ Some services are working, but not all")
            elif working_services >= 1:
                test_results["integration_status"] = "limited_operation"
                logger.warning("⚠️ Limited operation - only some services working")
            else:
                test_results["integration_status"] = "failed"
                logger.error("❌ All service integrations failed")
            
            return test_results
            
        except Exception as e:
            logger.error(f"❌ Integration test failed: {e}")
            return {
                "ollama_status": "error",
                "urlhaus_status": "error",
                "virustotal_status": "error", 
                "integration_status": "failed",
                "errors": [f"Integration test failed: {str(e)}"]
            }

    def get_service_status(self) -> Dict[str, Any]:
        """Get the current status of all integrated services"""
        try:
            status = {
                "ollama": {
                    "available": bool(self.ollama_client and hasattr(self.ollama_client, 'available') and self.ollama_client.available),
                    "model": getattr(self.ollama_client, 'phishing_model', 'unknown') if self.ollama_client else 'unknown'
                },
                "urlhaus": {
                    "available": bool(self.urlhaus_service),
                    "service_type": "URLhausService" if self.urlhaus_service else "none"
                },
                "virustotal": {
                    "available": bool(self.virustotal_service),
                    "service_type": "VirusTotalOfficialService" if self.virustotal_service else "none"
                },
                "enhanced_features": {
                    "email_analyzer": bool(self.enhanced_email_analyzer),
                    "image_analyzer": bool(self.enhanced_image_analyzer),
                    "geo_intelligence": bool(self.enhanced_geo_intelligence),
                    "predictive_analytics": bool(self.predictive_analytics)
                },
                "character_info": {
                    "name": self.character_config["name"],
                    "personality": self.character_config["personality"],
                    "style": self.character_config["style"]
                }
            }
            
            # Add configuration info if available
            if self.config:
                status["config"] = {
                    "has_config": True,
                    "config_type": type(self.config).__name__
                }
            else:
                status["config"] = {
                    "has_config": False
                }
            
            return status
            
        except Exception as e:
            logger.error(f"❌ Failed to get service status: {e}")
            return {
                "error": str(e),
                "ollama": {"available": False},
                "urlhaus": {"available": False},
                "virustotal": {"available": False},
                "enhanced_features": {"available": False}
            }

    async def _generate_proactive_suggestions(self, threat_analysis: Dict, user_preferences: Dict) -> List[str]:
        """Generate proactive suggestions based on threat analysis"""
        try:
            suggestions = []
            threat_level = threat_analysis.get("risk_level", "low")
            
            if threat_level == "high":
                suggestions.extend([
                    "Consider enabling two-factor authentication",
                    "Review your recent account activities",
                    "Change passwords for affected accounts"
                ])
            elif threat_level == "medium":
                suggestions.extend([
                    "Be cautious with suspicious links",
                    "Verify sender information",
                    "Use official websites directly"
                ])
            else:
                suggestions.extend([
                    "Stay vigilant for phishing attempts",
                    "Keep your security software updated",
                    "Report suspicious activities"
                ])
            
            return suggestions
        except Exception as e:
            logger.error(f"Error generating proactive suggestions: {e}")
            return ["Stay safe online!"]

    async def _generate_security_reminder(self, threat_analysis: Dict, user_preferences: Dict) -> str:
        """Generate security reminder based on threat analysis"""
        try:
            threat_level = threat_analysis.get("risk_level", "low")
            
            if threat_level == "high":
                return "⚠️ High threat detected! Please take immediate action to secure your accounts."
            elif threat_level == "medium":
                return "⚠️ Medium threat detected. Please be extra cautious with this content."
            else:
                return "✅ No immediate threats detected, but always stay vigilant!"
        except Exception as e:
            logger.error(f"Error generating security reminder: {e}")
            return "Stay safe online!"

    async def _get_analysis_results(self, message: str, context: Dict) -> Dict[str, Any]:
        """Get analysis results for the message"""
        try:
            results = {}
            
            # URL analysis
            urls = self._extract_urls(message)
            if urls:
                results["url_analysis"] = {
                    "detected_urls": urls,
                    "count": len(urls)
                }
            
            # Basic text analysis
            results["text_analysis"] = {
                "length": len(message),
                "contains_suspicious_keywords": any(word in message.lower() for word in [
                    "urgent", "account suspended", "verify", "password", "credit card"
                ])
            }
            
            return results
        except Exception as e:
            logger.error(f"Error getting analysis results: {e}")
            return {}

    async def _get_conversation_history(self, session_id: str) -> List[Dict[str, Any]]:
        """Get conversation history for the session"""
        try:
            if self.conversation_manager:
                messages = await self.conversation_manager.get_messages(session_id, limit=10)
                return [
                    {
                        "role": msg.get("role", "unknown"),
                        "content": msg.get("content", ""),
                        "timestamp": msg.get("metadata", {}).get("timestamp", ""),
                        "metadata": msg.get("metadata", {})
                    }
                    for msg in messages
                ]
            return []
        except Exception as e:
            logger.error(f"Error getting conversation history: {e}")
            return []

    async def _get_conversation_context(self, session_id: str, conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Get conversation context for the session"""
        try:
            context = {
                "session_id": session_id,
                "recent_messages": [],
                "threat_level": "low",
                "user_preferences": {},
                "conversation_summary": ""
            }
            
            # Get recent messages from conversation manager
            if self.conversation_manager:
                try:
                    messages = await self.conversation_manager.get_messages(session_id, limit=5)
                    context["recent_messages"] = [
                        {
                            "role": msg.get("role", "unknown"),
                            "content": msg.get("content", ""),
                            "timestamp": msg.get("metadata", {}).get("timestamp", "")
                        }
                        for msg in messages
                    ]
                except Exception as e:
                    logger.warning(f"Could not get messages from conversation manager: {e}")
            
            # Use provided conversation history if available (but only for existing sessions)
            # This prevents cross-session memory leakage
            if conversation_history and len(context["recent_messages"]) > 0:
                # Only merge history if this is an existing session with messages
                # This ensures new sessions start completely fresh
                context["recent_messages"].extend(conversation_history[-3:])  # Last 3 messages
            elif conversation_history and len(context["recent_messages"]) == 0:
                # For new sessions, ignore provided conversation history to prevent memory leakage
                logger.info(f"🔄 New session {session_id} - ignoring provided conversation history to prevent cross-session memory leakage")
            
            # Get threat context
            if self.conversation_manager:
                try:
                    threat_context = await self.conversation_manager.get_threat_context(session_id)
                    if threat_context:
                        context["threat_level"] = threat_context.get("threat_level", "low")
                except Exception as e:
                    logger.warning(f"Could not get threat context: {e}")
            
            # Get user preferences
            if self.conversation_manager:
                try:
                    user_prefs = await self.conversation_manager.get_user_preferences(session_id)
                    if user_prefs:
                        context["user_preferences"] = user_prefs
                except Exception as e:
                    logger.warning(f"Could not get user preferences: {e}")
            
            return context
            
        except Exception as e:
            logger.error(f"Error getting conversation context: {e}")
            return {
                "session_id": session_id,
                "recent_messages": conversation_history or [],
                "threat_level": "low",
                "user_preferences": {},
                "conversation_summary": ""
            }

    async def _get_user_preferences(self, user_id: str) -> Dict[str, Any]:
        """Get user preferences"""
        try:
            # Basic user preferences - can be enhanced later
            return {
                "security_level": "medium",
                "notification_preferences": "all",
                "language": "en",
                "experience_level": "intermediate"
            }
        except Exception as e:
            logger.error(f"Error getting user preferences: {e}")
            return {}

    async def _analyze_threat_level(self, message: str, context: Dict) -> Dict[str, Any]:
        """Analyze threat level of the message"""
        try:
            threat_analysis = {
                "risk_level": "low",
                "threat_types": [],
                "confidence": 0.5,
                "indicators": []
            }
            
            # Check for suspicious keywords
            suspicious_keywords = [
                "urgent", "immediate", "suspended", "verify", "password", "login",
                "account", "secure", "update", "free", "gift", "prize", "winner"
            ]
            
            found_keywords = [word for word in suspicious_keywords if word in message.lower()]
            if found_keywords:
                threat_analysis["indicators"].extend(found_keywords)
                threat_analysis["threat_types"].append("suspicious_keywords")
            
            # Check for URLs
            urls = self._extract_urls(message)
            if urls:
                threat_analysis["threat_types"].append("urls_detected")
                threat_analysis["indicators"].append("urls_found")
            
            # Determine risk level
            if len(threat_analysis["indicators"]) > 3:
                threat_analysis["risk_level"] = "high"
                threat_analysis["confidence"] = 0.8
            elif len(threat_analysis["indicators"]) > 1:
                threat_analysis["risk_level"] = "medium"
                threat_analysis["confidence"] = 0.6
            else:
                threat_analysis["risk_level"] = "low"
                threat_analysis["confidence"] = 0.4
            
            return threat_analysis
            
        except Exception as e:
            logger.error(f"Error analyzing threat level: {e}")
            return {
                "risk_level": "low",
                "threat_types": [],
                "confidence": 0.3,
                "indicators": []
            }

    async def _perform_comprehensive_analysis(self, message: str, context: Dict, threat_analysis: Dict) -> Dict[str, Any]:
        """Perform comprehensive analysis using all original services"""
        try:
            analysis_results = {}
            
            # Extract URLs from message
            urls = self._extract_urls(message)
            analysis_results["url_analysis"] = {
                "detected_urls": urls,
                "count": len(urls)
            }
            
            # Perform URL analysis if URLs are found
            if urls:
                url_results = []
                for url in urls:
                    url_result = await self._analyze_single_url(url)
                    url_results.append(url_result)
                analysis_results["url_analysis"]["results"] = url_results
            
            # Basic text analysis
            analysis_results["text_analysis"] = {
                "length": len(message),
                "contains_suspicious_keywords": any(word in message.lower() for word in [
                    "urgent", "account suspended", "verify", "password", "credit card",
                    "login", "signin", "update", "secure", "free", "gift", "claim",
                    "prize", "winner", "lottery", "immediate", "overdue", "payment"
                ]),
                "suspicious_keywords_found": [word for word in [
                    "urgent", "account suspended", "verify", "password", "credit card",
                    "login", "signin", "update", "secure", "free", "gift", "claim",
                    "prize", "winner", "lottery", "immediate", "overdue", "payment"
                ] if word in message.lower()]
            }
            
            # Email analysis if message contains email-like content
            if "@" in message and any(word in message.lower() for word in ["email", "mail", "inbox", "spam"]):
                analysis_results["email_analysis"] = await self._analyze_email_content(message)
            
            # Geographic analysis if IP addresses or locations mentioned
            if any(word in message.lower() for word in ["location", "ip", "address", "country", "city"]):
                analysis_results["geographic_analysis"] = await self._analyze_geographic_content(message)
            
            # Predictive threat analysis (only for high threat levels)
            threat_level = threat_analysis.get("risk_level", "low")
            if threat_level in ["high", "critical"] and self.predictive_analytics:
                analysis_results["predictive_analysis"] = await self._perform_predictive_analysis(message, context)
            
            # Enhanced RAG knowledge search (only for security-related content)
            security_keywords = ["phishing", "scam", "suspicious", "dangerous", "threat", "malware", "virus", "hack", "security", "safe", "unsafe"]
            has_security_content = any(keyword in message.lower() for keyword in security_keywords)
            
            if has_security_content and self.enhanced_rag:
                 knowledge_results = await self.enhanced_rag.search(
                    message, limit=3, filters={"category": ["detection", "education", "threat_intelligence"]}
                )
                 analysis_results["knowledge_base"] = {
                    "relevant_knowledge": knowledge_results,
                    "knowledge_count": len(knowledge_results)
                }
            
            return analysis_results
            
        except Exception as e:
            logger.error(f"Error performing comprehensive analysis: {e}")
            return {
                "error": str(e),
                "url_analysis": {"detected_urls": [], "count": 0},
                "text_analysis": {"length": len(message), "contains_suspicious_keywords": False}
            }

    async def _analyze_single_url(self, url: str) -> Dict[str, Any]:
        """Analyze a single URL using all available services"""
        try:
            result = {
                "url": url,
                "domain": urlparse(url).netloc.lower(),
                "urlhaus_result": None,
                "virustotal_result": None,
                "threat_level": "unknown",
                "is_suspicious": False,
                "warnings": []
            }
            
            # Check URLhaus
            if self.urlhaus_service:
                try:
                    # URLhaus check_url is synchronous
                    urlhaus_result = self.urlhaus_service.check_url(url)
                    result["urlhaus_result"] = urlhaus_result
                    if urlhaus_result and urlhaus_result.get("is_malicious"):
                        result["threat_level"] = "high"
                        result["is_suspicious"] = True
                        result["warnings"].append("URLhaus: Malicious URL detected")
                except Exception as e:
                    logger.warning(f"URLhaus analysis failed for {url}: {e}")
            
            # Check VirusTotal
            if self.virustotal_service:
                try:
                    # VirusTotal check_url is async
                    virustotal_result = await self.virustotal_service.check_url(url)
                    result["virustotal_result"] = virustotal_result
                    if virustotal_result and virustotal_result.get("is_malicious"):
                        result["threat_level"] = "high"
                        result["is_suspicious"] = True
                        result["warnings"].append("VirusTotal: Malicious URL detected")
                except Exception as e:
                    logger.warning(f"VirusTotal analysis failed for {url}: {e}")
            
            # Basic URL analysis
            domain = result["domain"]
            if any(suspicious in domain for suspicious in ["login", "signin", "verify", "secure", "update"]):
                result["warnings"].append("Suspicious domain keywords detected")
                if result["threat_level"] == "unknown":
                    result["threat_level"] = "medium"
            
            # Check for typosquatting indicators
            if self._check_typosquatting(domain):
                result["warnings"].append("Possible typosquatting detected")
                if result["threat_level"] == "unknown":
                    result["threat_level"] = "medium"
            
            return result
            
        except Exception as e:
            logger.error(f"Error analyzing URL {url}: {e}")
            return {
                "url": url,
                "error": str(e),
                "threat_level": "unknown",
                "is_suspicious": False
            }

    def _check_typosquatting(self, domain: str) -> bool:
        """Check for potential typosquatting"""
        try:
            # Common typosquatting patterns
            suspicious_patterns = [
                "g00gle", "go0gle", "g0ogle", "goog1e", "g00g1e",
                "faceb00k", "faceb0ok", "facebo0k", "faceb00k",
                "amaz0n", "amaz0n", "amaz0n", "amaz0n",
                "paypa1", "paypa1", "paypa1", "paypa1"
            ]
            
            return any(pattern in domain for pattern in suspicious_patterns)
        except Exception as e:
            logger.error(f"Error checking typosquatting: {e}")
            return False

    async def _analyze_email_content(self, message: str) -> Dict[str, Any]:
        """Analyze email-like content"""
        try:
            if not self.enhanced_email_analyzer:
                return {"error": "Email analyzer not available"}
            
            # Extract email content (simplified)
            email_analysis = {
                "contains_email": "@" in message,
                "suspicious_indicators": [],
                "threat_level": "low"
            }
            
            # Check for suspicious email indicators
            suspicious_indicators = [
                "urgent action required",
                "account suspended",
                "verify your account",
                "unusual activity",
                "login attempt",
                "password expired",
                "security alert"
            ]
            
            for indicator in suspicious_indicators:
                if indicator in message.lower():
                    email_analysis["suspicious_indicators"].append(indicator)
            
            if len(email_analysis["suspicious_indicators"]) > 2:
                email_analysis["threat_level"] = "high"
            elif len(email_analysis["suspicious_indicators"]) > 0:
                email_analysis["threat_level"] = "medium"
            
            return email_analysis
            
        except Exception as e:
            logger.error(f"Error analyzing email content: {e}")
            return {"error": str(e)}

    async def _analyze_geographic_content(self, message: str) -> Dict[str, Any]:
        """Analyze geographic content"""
        try:
            if not self.enhanced_geo_intelligence:
                return {"error": "Geographic intelligence not available"}
            
            # Basic geographic analysis
            geo_analysis = {
                "contains_location_info": False,
                "detected_locations": [],
                "threat_level": "low"
            }
            
            # Check for location indicators
            location_indicators = ["location", "country", "city", "ip address", "geographic"]
            if any(indicator in message.lower() for indicator in location_indicators):
                geo_analysis["contains_location_info"] = True
            
            return geo_analysis
            
        except Exception as e:
            logger.error(f"Error analyzing geographic content: {e}")
            return {"error": str(e)}

    async def _perform_predictive_analysis(self, message: str, context: Dict) -> Dict[str, Any]:
        """Perform predictive threat analysis"""
        try:
            if not self.predictive_analytics:
                return {"error": "Predictive analytics not available"}
            
            # Basic predictive analysis
            predictive_result = {
                "threat_probability": 0.3,  # Default low probability
                "risk_factors": [],
                "confidence": 0.7
            }
            
            # Analyze risk factors
            risk_factors = []
            if any(word in message.lower() for word in ["urgent", "immediate", "suspended"]):
                risk_factors.append("urgency_indicators")
                predictive_result["threat_probability"] += 0.2
            
            if any(word in message.lower() for word in ["password", "login", "verify"]):
                risk_factors.append("credential_requests")
                predictive_result["threat_probability"] += 0.3
            
            if any(word in message.lower() for word in ["free", "gift", "prize"]):
                risk_factors.append("incentive_offers")
                predictive_result["threat_probability"] += 0.1
            
            predictive_result["risk_factors"] = risk_factors
            predictive_result["threat_probability"] = min(predictive_result["threat_probability"], 1.0)
            
            return predictive_result
            
        except Exception as e:
            logger.error(f"Error performing predictive analysis: {e}")
            return {"error": str(e)}

