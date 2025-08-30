"""
Proactive Threat Detection Service for PhishGuard AI Chatbot
Suggests security checks and proactive measures based on conversation context
Uses Ollama for intelligent threat analysis and recommendations
"""

import logging
import json
import re
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class ProactiveThreatDetectionService:
    """Proactively detects threats and suggests security measures"""
    
    def __init__(self, ollama_client):
        self.ollama_client = ollama_client
        
        # Threat patterns and indicators
        self.threat_indicators = {
            "phishing": [
                "urgent action required", "account suspended", "verify your account",
                "click here to confirm", "limited time offer", "you've won",
                "bank account locked", "suspicious activity", "login attempt"
            ],
            "malware": [
                "download now", "free software", "system scan", "virus detected",
                "update your browser", "install plugin", "security update"
            ],
            "social_engineering": [
                "help me", "emergency", "family member", "stranded abroad",
                "need money", "urgent request", "friend in trouble"
            ],
            "credential_theft": [
                "password expired", "login failed", "account verification",
                "security check", "confirm identity", "update password"
            ]
        }
        
        # Security check categories
        self.security_checks = {
            "immediate": [
                "Check for suspicious emails",
                "Verify website authenticity",
                "Review recent account activity",
                "Check for unauthorized transactions"
            ],
            "short_term": [
                "Update passwords",
                "Enable two-factor authentication",
                "Review privacy settings",
                "Check device security"
            ],
            "long_term": [
                "Regular security audits",
                "Security awareness training",
                "Backup important data",
                "Monitor credit reports"
            ]
        }
    
    async def analyze_conversation_context(self, conversation_history: List[Dict], 
                                         current_message: str) -> Dict:
        """Analyze conversation context for threat indicators"""
        try:
            # Combine conversation history with current message
            full_context = "\n".join([
                f"{msg.get('role', 'user')}: {msg.get('content', '')}"
                for msg in conversation_history[-10:]  # Last 10 messages
            ])
            full_context += f"\nuser: {current_message}"
            
            # Create analysis prompt
            prompt = f"""
Analyze the following conversation for potential security threats and risks:

{full_context}

Identify:
1. Threat indicators (phishing, malware, social engineering, credential theft)
2. Risk level (low/medium/high/critical)
3. Specific concerns or suspicious patterns
4. Recommended immediate actions
5. User vulnerability factors

Respond with JSON format:
{{
    "threat_indicators": ["indicator1", "indicator2"],
    "threat_types": ["phishing", "malware", etc.],
    "risk_level": "low/medium/high/critical",
    "specific_concerns": ["concern1", "concern2"],
    "immediate_actions": ["action1", "action2"],
    "vulnerability_factors": ["factor1", "factor2"],
    "confidence": 0.0-1.0
}}
"""
            
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,
                prompt,
                max_tokens=500,
                temperature=0.4
            )
            
            if response:
                try:
                    # Try to parse JSON response
                    analysis = json.loads(response)
                    return analysis
                except json.JSONDecodeError:
                    # Fallback to pattern-based analysis
                    return self._fallback_analysis(full_context)
            else:
                return self._fallback_analysis(full_context)
                
        except Exception as e:
            logger.error(f"Conversation context analysis failed: {e}")
            return self._get_error_response()
    
    async def analyze_user_behavior(self, conversation_history: List[Dict], 
                                   current_message: str) -> Dict:
        """Alias for analyze_conversation_context for compatibility"""
        return await self.analyze_conversation_context(conversation_history, current_message)
    
    def _fallback_analysis(self, full_context: str) -> Dict:
        """Fallback pattern-based analysis when AI analysis fails"""
        try:
            analysis = {
                "threat_indicators": [],
                "threat_types": [],
                "risk_level": "low",
                "specific_concerns": [],
                "immediate_actions": [],
                "vulnerability_factors": [],
                "confidence": 0.3
            }
            
            # Pattern-based threat detection
            context_lower = full_context.lower()
            
            # Check for phishing indicators
            phishing_patterns = [
                "urgent", "account suspended", "verify", "click here",
                "password expired", "security alert", "login attempt"
            ]
            
            for pattern in phishing_patterns:
                if pattern in context_lower:
                    analysis["threat_indicators"].append(f"Phishing indicator: {pattern}")
                    analysis["threat_types"].append("phishing")
                    analysis["risk_level"] = "medium"
                    analysis["specific_concerns"].append(f"Suspicious language: {pattern}")
                    analysis["immediate_actions"].append("Do not click any links")
                    analysis["confidence"] = 0.6
            
            # Check for social engineering
            social_patterns = [
                "help me", "emergency", "family member", "stranded",
                "need money", "urgent request", "friend in trouble"
            ]
            
            for pattern in social_patterns:
                if pattern in context_lower:
                    analysis["threat_indicators"].append(f"Social engineering: {pattern}")
                    analysis["threat_types"].append("social_engineering")
                    analysis["risk_level"] = "medium"
                    analysis["specific_concerns"].append(f"Emotional manipulation: {pattern}")
                    analysis["immediate_actions"].append("Verify the request through other channels")
                    analysis["confidence"] = 0.7
            
            return analysis
            
        except Exception as e:
            logger.error(f"Fallback analysis failed: {e}")
            return self._get_error_response()
    
    def _get_error_response(self) -> Dict:
        """Get error response when analysis fails"""
        return {
            "threat_indicators": [],
            "threat_types": [],
            "risk_level": "unknown",
            "specific_concerns": ["Analysis failed"],
            "immediate_actions": ["Contact security team"],
            "vulnerability_factors": [],
            "confidence": 0.0,
            "error": "Analysis failed"
        }
    
    def _get_immediate_actions(self, risk_level: str) -> List[str]:
        """Get immediate actions based on risk level"""
        if risk_level == "critical":
            return [
                "Stop all online activities immediately",
                "Contact your bank/financial institutions",
                "Change all passwords from a secure device",
                "Enable two-factor authentication everywhere",
                "Monitor accounts for suspicious activity"
            ]
        elif risk_level == "high":
            return [
                "Verify the source of any suspicious messages",
                "Don't click on any links or download files",
                "Check your account activity",
                "Update your security settings"
            ]
        elif risk_level == "medium":
            return [
                "Be cautious of unsolicited requests",
                "Verify information before taking action",
                "Check for signs of phishing"
            ]
        else:
            return [
                "Stay vigilant for suspicious activity",
                "Keep security software updated"
            ]
    
    async def generate_proactive_suggestions(self, context_analysis: Dict, 
                                           user_profile: Dict) -> List[Dict]:
        """Generate proactive security suggestions"""
        try:
            risk_level = context_analysis.get("risk_level", "low")
            threat_types = context_analysis.get("threat_types", [])
            
            # Create suggestion prompt
            prompt = f"""
Based on the following threat analysis, generate proactive security suggestions:

Risk Level: {risk_level}
Threat Types: {', '.join(threat_types)}
User Profile: {json.dumps(user_profile, indent=2)}

Generate 3-5 specific, actionable security suggestions that are:
1. Relevant to the detected threats
2. Appropriate for the user's technical level
3. Practical and easy to implement
4. Prioritized by urgency

Format each suggestion as:
- Title: Brief description
- Action: Specific steps to take
- Priority: High/Medium/Low
- Time Required: Estimated time to complete

Respond with JSON format:
{{
    "suggestions": [
        {{
            "title": "suggestion title",
            "action": "detailed action steps",
            "priority": "high/medium/low",
            "time_required": "estimated time",
            "category": "immediate/short_term/long_term"
        }}
    ]
}}
"""
            
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,
                prompt,
                max_tokens=500,
                temperature=0.4
            )
            
            if response:
                try:
                    suggestions_data = json.loads(response.strip())
                    return suggestions_data.get("suggestions", [])
                except json.JSONDecodeError:
                    logger.warning("Failed to parse suggestions JSON")
            
        except Exception as e:
            logger.error(f"Failed to generate proactive suggestions: {e}")
        
        # Fallback to predefined suggestions
        return self._get_fallback_suggestions(risk_level, threat_types)
    
    def _get_fallback_suggestions(self, risk_level: str, threat_types: List[str]) -> List[Dict]:
        """Get fallback suggestions based on risk level and threat types"""
        suggestions = []
        
        if risk_level in ["high", "critical"]:
            suggestions.extend([
                {
                    "title": "Immediate Account Security Check",
                    "action": "Review all your accounts for suspicious activity, change passwords, and enable two-factor authentication",
                    "priority": "high",
                    "time_required": "30 minutes",
                    "category": "immediate"
                },
                {
                    "title": "Device Security Scan",
                    "action": "Run a full antivirus scan on all your devices and update security software",
                    "priority": "high",
                    "time_required": "1 hour",
                    "category": "immediate"
                }
            ])
        
        if "phishing" in threat_types:
            suggestions.append({
                "title": "Phishing Awareness Training",
                "action": "Learn to identify phishing attempts and practice safe email habits",
                "priority": "medium",
                "time_required": "15 minutes",
                "category": "short_term"
            })
        
        if "malware" in threat_types:
            suggestions.append({
                "title": "Malware Prevention Setup",
                "action": "Install and configure reliable antivirus software with real-time protection",
                "priority": "high",
                "time_required": "20 minutes",
                "category": "immediate"
            })
        
        return suggestions
    
    async def detect_user_vulnerability_factors(self, conversation_history: List[Dict]) -> List[str]:
        """Detect factors that make the user more vulnerable to threats"""
        try:
            # Analyze conversation for vulnerability indicators
            user_messages = [msg for msg in conversation_history if msg.get("role") == "user"]
            
            if not user_messages:
                return []
            
            recent_content = "\n".join([msg.get("content", "") for msg in user_messages[-5:]])
            
            prompt = f"""
Analyze the following user messages to identify vulnerability factors:

{recent_content}

Look for indicators of:
1. Technical inexperience
2. Trusting nature
3. Financial stress
4. Urgency in decision making
5. Lack of security awareness
6. Social isolation
7. Age-related factors

Respond with JSON format:
{{
    "vulnerability_factors": ["factor1", "factor2"],
    "confidence": 0.0-1.0
}}
"""
            
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,
                prompt,
                max_tokens=200,
                temperature=0.3
            )
            
            if response:
                try:
                    analysis = json.loads(response.strip())
                    return analysis.get("vulnerability_factors", [])
                except json.JSONDecodeError:
                    logger.warning("Failed to parse vulnerability analysis JSON")
            
        except Exception as e:
            logger.error(f"Failed to detect vulnerability factors: {e}")
        
        return []
    
    async def generate_security_reminder(self, context_analysis: Dict, 
                                       user_preferences: Dict) -> str:
        """Generate a personalized security reminder"""
        try:
            risk_level = context_analysis.get("risk_level", "low")
            threat_types = context_analysis.get("threat_types", [])
            
            # Determine reminder tone based on user preferences
            tone = user_preferences.get("emotional_tone", "neutral")
            if risk_level in ["high", "critical"]:
                tone = "concerned"
            
            prompt = f"""
Generate a personalized security reminder for a user with the following context:

Risk Level: {risk_level}
Threat Types: {', '.join(threat_types)}
Preferred Tone: {tone}
User Preferences: {json.dumps(user_preferences, indent=2)}

Create a brief, friendly reminder that:
1. Acknowledges the current security context
2. Provides encouragement and support
3. Suggests one simple action they can take
4. Maintains the specified tone
5. Is under 100 words

The reminder should be conversational and not alarming.
"""
            
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,
                prompt,
                max_tokens=150,
                temperature=0.7
            )
            
            if response:
                return response.strip()
            
        except Exception as e:
            logger.error(f"Failed to generate security reminder: {e}")
        
        # Fallback reminder
        if risk_level in ["high", "critical"]:
            return "I'm here to help keep you safe! Let's work together to protect your security. Would you like me to guide you through some security checks?"
        else:
            return "Remember to stay vigilant online! I'm always here if you need help with security questions."
    
    def get_threat_level_description(self, risk_level: str) -> Dict:
        """Get description and recommendations for threat levels"""
        descriptions = {
            "low": {
                "description": "Minimal risk detected",
                "color": "green",
                "recommendation": "Continue with normal security practices"
            },
            "medium": {
                "description": "Some risk indicators present",
                "color": "yellow",
                "recommendation": "Exercise caution and verify information"
            },
            "high": {
                "description": "Significant risk detected",
                "color": "orange",
                "recommendation": "Take immediate security measures"
            },
            "critical": {
                "description": "Critical security threat detected",
                "color": "red",
                "recommendation": "Stop all activities and secure accounts immediately"
            }
        }
        
        return descriptions.get(risk_level, descriptions["low"]) 