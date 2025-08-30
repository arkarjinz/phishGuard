"""
Personality Adaptation Service for PhishGuard AI Chatbot
Adapts character communication style based on user preferences and threat severity
Uses Ollama for dynamic personality generation
"""

import logging
import json
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class PersonalityAdaptationService:
    """Adapts character personalities based on context and user preferences"""
    
    def __init__(self, ollama_client):
        self.ollama_client = ollama_client
        self.base_personalities = {
            "ai_chan": {
                "name": "AI-chan",
                "base_traits": [
                    "caring and protective",
                    "cheerful and energetic",
                    "enthusiastic about cybersecurity",
                    "warm and encouraging",
                    "protective big sister energy"
                ],
                "communication_style": {
                    "formal": "polite and respectful",
                    "casual": "friendly and warm",
                    "urgent": "concerned and alert",
                    "educational": "patient and explanatory"
                }
            },
            "haru": {
                "name": "Haru",
                "base_traits": [
                    "laid back and practical",
                    "calm and methodical",
                    "recovery and education focused",
                    "patient and understanding",
                    "supportive and encouraging"
                ],
                "communication_style": {
                    "formal": "professional and structured",
                    "casual": "relaxed and approachable",
                    "urgent": "focused and direct",
                    "educational": "clear and comprehensive"
                }
            }
        }
    
    async def adapt_personality(self, character: str, context: Dict) -> Dict:
        """Adapt character personality based on context"""
        if character not in self.base_personalities:
            logger.warning(f"Unknown character: {character}")
            return {}
        
        base_personality = self.base_personalities[character]
        user_preferences = context.get("user_preferences", {})
        threat_context = context.get("threat_context", {})
        recent_messages = context.get("recent_messages", [])
        
        # Determine adaptation factors
        adaptation_factors = await self._analyze_adaptation_factors(
            character, user_preferences, threat_context, recent_messages
        )
        
        # Generate adapted personality using Ollama
        adapted_personality = await self._generate_adapted_personality(
            character, base_personality, adaptation_factors
        )
        
        return adapted_personality
    
    async def _analyze_adaptation_factors(self, character: str, user_preferences: Dict, 
                                        threat_context: Dict, recent_messages: List) -> Dict:
        """Analyze factors that should influence personality adaptation"""
        factors = {
            "communication_style": "casual",  # default
            "formality_level": "medium",
            "urgency_level": "normal",
            "emotional_tone": "neutral",
            "technical_depth": "medium"
        }
        
        # Analyze user preferences
        if user_preferences.get("preferred_style") == "formal":
            factors["communication_style"] = "formal"
            factors["formality_level"] = "high"
        elif user_preferences.get("preferred_style") == "casual":
            factors["communication_style"] = "casual"
            factors["formality_level"] = "low"
        
        # Analyze threat context
        threat_level = threat_context.get("threat_level", "low")
        if threat_level in ["high", "critical"]:
            factors["urgency_level"] = "high"
            factors["emotional_tone"] = "concerned"
        elif threat_level == "medium":
            factors["urgency_level"] = "medium"
            factors["emotional_tone"] = "alert"
        
        # Analyze recent conversation
        if recent_messages:
            # Check for technical terms or questions
            technical_terms = ["encryption", "firewall", "malware", "phishing", "security"]
            has_technical_content = any(
                any(term in msg.get("content", "").lower() for term in technical_terms)
                for msg in recent_messages[-3:]  # Last 3 messages
            )
            
            if has_technical_content:
                factors["technical_depth"] = "high"
        
        return factors
    
    async def _generate_adapted_personality(self, character: str, base_personality: Dict, 
                                          adaptation_factors: Dict) -> Dict:
        """Generate adapted personality using Ollama"""
        try:
            # Create prompt for personality adaptation
            prompt = self._create_adaptation_prompt(character, base_personality, adaptation_factors)
            
            # Generate adapted personality using Ollama
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,  # Use default model
                prompt,
                max_tokens=500,
                temperature=0.7
            )
            
            if response:
                # Parse the response to extract personality traits
                adapted_traits = self._parse_personality_response(response)
                
                return {
                    "character": character,
                    "base_personality": base_personality,
                    "adaptation_factors": adaptation_factors,
                    "adapted_traits": adapted_traits,
                    "communication_style": adaptation_factors["communication_style"],
                    "urgency_level": adaptation_factors["urgency_level"],
                    "technical_depth": adaptation_factors["technical_depth"],
                    "generated_at": datetime.now(timezone.utc).isoformat()
                }
            
        except Exception as e:
            logger.error(f"Failed to generate adapted personality: {e}")
        
        # Fallback to base personality with adaptation factors
        return {
            "character": character,
            "base_personality": base_personality,
            "adaptation_factors": adaptation_factors,
            "adapted_traits": base_personality["base_traits"],
            "communication_style": adaptation_factors["communication_style"],
            "urgency_level": adaptation_factors["urgency_level"],
            "technical_depth": adaptation_factors["technical_depth"],
            "generated_at": datetime.now(timezone.utc).isoformat()
        }
    
    def _create_adaptation_prompt(self, character: str, base_personality: Dict, 
                                adaptation_factors: Dict) -> str:
        """Create prompt for personality adaptation"""
        return f"""
You are an AI assistant that adapts character personalities for a cybersecurity chatbot.

Character: {character}
Base Personality: {', '.join(base_personality['base_traits'])}

Adaptation Factors:
- Communication Style: {adaptation_factors['communication_style']}
- Formality Level: {adaptation_factors['formality_level']}
- Urgency Level: {adaptation_factors['urgency_level']}
- Emotional Tone: {adaptation_factors['emotional_tone']}
- Technical Depth: {adaptation_factors['technical_depth']}

Please generate 5-7 adapted personality traits that maintain the character's core identity while incorporating the adaptation factors. Focus on how the character should communicate and behave given these factors.

Respond with only the traits, one per line, starting with a dash (-).
"""
    
    def _parse_personality_response(self, response: str) -> List[str]:
        """Parse personality response from Ollama"""
        traits = []
        lines = response.strip().split('\n')
        
        for line in lines:
            line = line.strip()
            if line.startswith('-') or line.startswith('•'):
                trait = line[1:].strip()
                if trait:
                    traits.append(trait)
            elif line and not line.startswith('#') and not line.startswith('```'):
                # If no bullet points, treat each non-empty line as a trait
                traits.append(line)
        
        # If no traits found, return default
        if not traits:
            return ["maintains core personality while adapting to context"]
        
        return traits[:7]  # Limit to 7 traits
    
    async def generate_adapted_response(self, character: str, base_response: str, 
                                      context: Dict) -> str:
        """Generate an adapted response using the current personality"""
        try:
            # Get adapted personality
            adapted_personality = await self.adapt_personality(character, context)
            
            # Create response adaptation prompt
            prompt = f"""
You are {character}, a cybersecurity AI assistant with the following adapted personality:

{', '.join(adapted_personality.get('adapted_traits', []))}

Communication Style: {adapted_personality.get('communication_style', 'casual')}
Urgency Level: {adapted_personality.get('urgency_level', 'normal')}
Technical Depth: {adapted_personality.get('technical_depth', 'medium')}

Original Response: {base_response}

Please adapt this response to match the current personality while maintaining the same core message and information. Make it more {adapted_personality.get('communication_style', 'casual')} and {adapted_personality.get('urgency_level', 'normal')} urgency.

IMPORTANT: Use natural, conversational language. Do not add "-chan" suffixes or Japanese honorifics unless specifically addressing the user as "user-san" in a greeting context. Keep responses professional but warm.

Adapted Response:
"""
            
            # Generate adapted response using Ollama
            adapted_response = await self.ollama_client.generate_response(
                self.ollama_client.default_model,
                prompt,
                max_tokens=300,
                temperature=0.8
            )
            
            if adapted_response:
                return adapted_response.strip()
            
        except Exception as e:
            logger.error(f"Failed to generate adapted response: {e}")
        
        # Fallback to base response
        return base_response
    
    async def detect_user_preferences(self, conversation_history: List[Dict]) -> Dict:
        """Detect user preferences from conversation history"""
        try:
            # Analyze recent messages for preference indicators
            user_messages = [msg for msg in conversation_history if msg.get("role") == "user"]
            
            if not user_messages:
                return {}
            
            # Create analysis prompt
            recent_content = "\n".join([msg.get("content", "") for msg in user_messages[-5:]])
            
            prompt = f"""
Analyze the following user messages to detect communication preferences:

{recent_content}

Detect preferences for:
1. Formality level (formal/casual)
2. Technical depth (basic/medium/advanced)
3. Response length (brief/detailed)
4. Emotional tone preference (neutral/empathetic/encouraging)

Respond with JSON format:
{{
    "preferred_style": "formal/casual",
    "technical_level": "basic/medium/advanced", 
    "response_length": "brief/detailed",
    "emotional_tone": "neutral/empathetic/encouraging",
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
                    # Try to parse JSON response
                    preferences = json.loads(response.strip())
                    return preferences
                except json.JSONDecodeError:
                    logger.warning("Failed to parse preferences JSON")
            
        except Exception as e:
            logger.error(f"Failed to detect user preferences: {e}")
        
        return {}
    
    def get_communication_style_guide(self, character: str, style: str) -> Dict:
        """Get communication style guidelines for a character"""
        if character not in self.base_personalities:
            return {}
        
        base_personality = self.base_personalities[character]
        style_guide = base_personality.get("communication_style", {}).get(style, {})
        
        return {
            "character": character,
            "style": style,
            "guidelines": style_guide,
            "base_traits": base_personality["base_traits"]
        } 