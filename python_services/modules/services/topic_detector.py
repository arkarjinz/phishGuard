"""
Topic Detection Service for AI-chan and Haru Cross-Referrals
Analyzes user queries to determine appropriate character specialization
"""

import re
import logging
from typing import List, Dict, Any, Optional
from enum import Enum

logger = logging.getLogger(__name__)

class CharacterSpecialty(Enum):
    """Character specialties for cross-referrals"""
    AI_CHAN = "ai_chan"  # Phishing detection, URL analysis, threat assessment
    HARU = "haru"        # Recovery, education, guidance, support
    BOTH = "both"        # Can be handled by either
    UNCLEAR = "unclear"  # Needs clarification

class TopicDetector:
    """Detects user query topics to route to appropriate character"""
    
    def __init__(self):
        # AI-chan specialties (phishing detection, threat analysis)
        self.ai_chan_keywords = {
            # Phishing detection
            'phishing_detection': [
                'phishing', 'phish', 'suspicious url', 'suspicious link', 'suspicious site',
                'malicious url', 'malicious link', 'malicious site', 'fake website',
                'scam url', 'scam link', 'scam site', 'dangerous url', 'dangerous link'
            ],
            # URL analysis
            'url_analysis': [
                'analyze url', 'check url', 'scan url', 'test url', 'verify url',
                'url safe', 'url secure', 'url legitimate', 'url check', 'link check',
                'analyze link', 'check link', 'scan link', 'test link', 'verify link'
            ],
            # Threat assessment
            'threat_assessment': [
                'threat level', 'threat assessment', 'risk level', 'risk assessment',
                'security check', 'security scan', 'safety check', 'safety scan',
                'malware detection', 'virus detection', 'suspicious activity'
            ],
            # Image/email analysis
            'content_analysis': [
                'analyze image', 'scan image', 'check image', 'suspicious image',
                'analyze email', 'scan email', 'check email', 'suspicious email',
                'email phishing', 'image phishing', 'attachment analysis'
            ],
            # Detection questions
            'detection_questions': [
                'is this safe', 'is this legitimate', 'is this real', 'is this suspicious',
                'should i click', 'should i trust', 'can i trust', 'is it safe to',
                'detect phishing', 'spot phishing', 'identify phishing', 'recognize phishing'
            ]
        }
        
        # Haru specialties (recovery, education, guidance)
        self.haru_keywords = {
            # Recovery guidance
            'recovery': [
                'got scammed', 'been scammed', 'fell for scam', 'clicked suspicious',
                'gave my password', 'shared my info', 'lost money', 'money stolen',
                'account compromised', 'identity theft', 'fraud victim', 'scam victim',
                'what do i do', 'help me recover', 'how to recover', 'been hacked'
            ],
            # Educational content
            'education': [
                'learn about', 'teach me', 'explain phishing', 'what is phishing',
                'how to prevent', 'how to avoid', 'stay safe', 'protect myself',
                'security tips', 'safety tips', 'best practices', 'prevention tips',
                'educate me', 'information about', 'guide on', 'tutorial on'
            ],
            # Support and guidance
            'support': [
                'need help', 'need support', 'need guidance', 'feeling confused',
                'dont know what to do', 'what should i do', 'how should i',
                'steps to take', 'next steps', 'guidance on', 'advice on',
                'support with', 'help with recovery', 'emotional support'
            ],
            # Post-incident
            'post_incident': [
                'after scam', 'post scam', 'scam happened', 'already clicked',
                'already gave', 'already shared', 'damage done', 'too late',
                'change passwords', 'report scam', 'contact bank', 'file report'
            ],
            # Learning questions
            'learning_questions': [
                'how does phishing work', 'why do scams exist', 'who creates scams',
                'types of scams', 'common scams', 'phishing techniques', 'scam methods',
                'warning signs', 'red flags', 'how to spot', 'how to recognize'
            ]
        }
        
        # Questions that could be either (both can help)
        self.both_keywords = [
            'phishing', 'scam', 'suspicious', 'help', 'security', 'safety',
            'protect', 'fraud', 'malicious', 'dangerous'
        ]
        
        # Create combined patterns for efficient matching
        self.ai_chan_patterns = self._create_patterns(self.ai_chan_keywords)
        self.haru_patterns = self._create_patterns(self.haru_keywords)
    
    def _create_patterns(self, keyword_dict: Dict[str, List[str]]) -> List[str]:
        """Create regex patterns from keyword dictionary"""
        all_keywords = []
        for keywords in keyword_dict.values():
            all_keywords.extend(keywords)
        return all_keywords
    
    def detect_topic(self, user_input: str) -> Dict[str, Any]:
        """
        Detect the main topic and suggest appropriate character
        
        Args:
            user_input: User's message/query
            
        Returns:
            Dict with detection results and recommendations
        """
        user_input_lower = user_input.lower().strip()
        
        # Score for each character
        ai_chan_score = 0
        haru_score = 0
        
        # Detailed analysis
        ai_chan_matches = []
        haru_matches = []
        
        # Check AI-chan keywords
        for category, keywords in self.ai_chan_keywords.items():
            for keyword in keywords:
                if keyword in user_input_lower:
                    ai_chan_score += 1
                    ai_chan_matches.append((category, keyword))
        
        # Check Haru keywords
        for category, keywords in self.haru_keywords.items():
            for keyword in keywords:
                if keyword in user_input_lower:
                    haru_score += 1
                    haru_matches.append((category, keyword))
        
        # Determine recommendation
        recommendation = self._determine_recommendation(
            user_input_lower, ai_chan_score, haru_score, ai_chan_matches, haru_matches
        )
        
        return {
            "user_input": user_input,
            "ai_chan_score": ai_chan_score,
            "haru_score": haru_score,
            "ai_chan_matches": ai_chan_matches,
            "haru_matches": haru_matches,
            "recommendation": recommendation,
            "confidence": self._calculate_confidence(ai_chan_score, haru_score),
            "suggested_character": recommendation.value if isinstance(recommendation, CharacterSpecialty) else recommendation,
            "analysis_details": self._get_analysis_details(ai_chan_matches, haru_matches)
        }
    
    def _determine_recommendation(self, user_input: str, ai_chan_score: int, haru_score: int, 
                                ai_chan_matches: List, haru_matches: List) -> CharacterSpecialty:
        """Determine which character should handle the query"""
        
        # Strong indicators for specific characters
        strong_ai_chan_indicators = [
            'analyze', 'check', 'scan', 'detect', 'is this safe', 'suspicious url',
            'malicious link', 'phishing detection', 'threat assessment'
        ]
        
        strong_haru_indicators = [
            'got scammed', 'been scammed', 'need help', 'what do i do', 'how to recover',
            'fell for', 'clicked suspicious', 'gave my password', 'lost money'
        ]
        
        # Check for strong indicators first
        for indicator in strong_ai_chan_indicators:
            if indicator in user_input:
                return CharacterSpecialty.AI_CHAN
        
        for indicator in strong_haru_indicators:
            if indicator in user_input:
                return CharacterSpecialty.HARU
        
        # Score-based determination
        if ai_chan_score > haru_score * 1.5:  # AI-chan clearly better
            return CharacterSpecialty.AI_CHAN
        elif haru_score > ai_chan_score * 1.5:  # Haru clearly better
            return CharacterSpecialty.HARU
        elif ai_chan_score > 0 and haru_score > 0:  # Both could help
            return CharacterSpecialty.BOTH
        elif ai_chan_score > 0:  # Only AI-chan matches
            return CharacterSpecialty.AI_CHAN
        elif haru_score > 0:  # Only Haru matches
            return CharacterSpecialty.HARU
        else:  # No clear matches
            return CharacterSpecialty.UNCLEAR
    
    def _calculate_confidence(self, ai_chan_score: int, haru_score: int) -> float:
        """Calculate confidence in the recommendation"""
        total_score = ai_chan_score + haru_score
        
        if total_score == 0:
            return 0.1  # Very low confidence for unclear queries
        
        max_score = max(ai_chan_score, haru_score)
        confidence = max_score / total_score
        
        # Boost confidence for clear single-character matches
        if (ai_chan_score > 0 and haru_score == 0) or (haru_score > 0 and ai_chan_score == 0):
            confidence = min(confidence + 0.3, 1.0)
        
        return round(confidence, 2)
    
    def _get_analysis_details(self, ai_chan_matches: List, haru_matches: List) -> Dict[str, Any]:
        """Get detailed analysis of the matches"""
        ai_chan_categories = {}
        haru_categories = {}
        
        # Group AI-chan matches by category
        for category, keyword in ai_chan_matches:
            if category not in ai_chan_categories:
                ai_chan_categories[category] = []
            ai_chan_categories[category].append(keyword)
        
        # Group Haru matches by category
        for category, keyword in haru_matches:
            if category not in haru_categories:
                haru_categories[category] = []
            haru_categories[category].append(keyword)
        
        return {
            "ai_chan_categories": ai_chan_categories,
            "haru_categories": haru_categories,
            "primary_ai_chan_category": max(ai_chan_categories.keys(), key=lambda k: len(ai_chan_categories[k])) if ai_chan_categories else None,
            "primary_haru_category": max(haru_categories.keys(), key=lambda k: len(haru_categories[k])) if haru_categories else None
        }
    
    def should_refer_to_ai_chan(self, current_character: str, user_input: str) -> Dict[str, Any]:
        """Check if current character should refer user to AI-chan"""
        if current_character == "ai_chan":
            return {"should_refer": False, "reason": "Already with AI-chan"}
        
        detection_result = self.detect_topic(user_input)
        
        should_refer = (
            detection_result["recommendation"] == CharacterSpecialty.AI_CHAN and 
            detection_result["confidence"] > 0.6
        )
        
        return {
            "should_refer": should_refer,
            "confidence": detection_result["confidence"],
            "reason": f"Query about {detection_result['analysis_details']['primary_ai_chan_category']}" if should_refer else "Not AI-chan's specialty",
            "detection_result": detection_result
        }
    
    def should_refer_to_haru(self, current_character: str, user_input: str) -> Dict[str, Any]:
        """Check if current character should refer user to Haru"""
        if current_character == "haru":
            return {"should_refer": False, "reason": "Already with Haru"}
        
        detection_result = self.detect_topic(user_input)
        
        should_refer = (
            detection_result["recommendation"] == CharacterSpecialty.HARU and 
            detection_result["confidence"] > 0.6
        )
        
        return {
            "should_refer": should_refer,
            "confidence": detection_result["confidence"],
            "reason": f"Query about {detection_result['analysis_details']['primary_haru_category']}" if should_refer else "Not Haru's specialty",
            "detection_result": detection_result
        }
    
    def generate_referral_message(self, from_character: str, to_character: str, 
                                 user_input: str, detection_result: Dict[str, Any]) -> str:
        """Generate a referral message from one character to another"""
        
        primary_category = None
        if to_character == "ai_chan":
            primary_category = detection_result["analysis_details"]["primary_ai_chan_category"]
        elif to_character == "haru":
            primary_category = detection_result["analysis_details"]["primary_haru_category"]
        
        if from_character == "ai_chan" and to_character == "haru":
            if primary_category == "recovery":
                return "Oh my! It sounds like you need recovery help. Let me connect you with Haru - she's wonderful at helping people recover from scams and providing guidance. She's very calm and practical, and will help you through this step by step!"
            elif primary_category == "education":
                return "Oh! You're looking to learn more about staying safe. That's wonderful! Let me connect you with Haru - she's excellent at providing educational guidance and teaching people how to protect themselves. She has great practical advice!"
            elif primary_category == "support":
                return "Oh my, it sounds like you need some support and guidance. Let me connect you with Haru - she's amazing at providing calm, practical help and emotional support. She'll help you figure out the best next steps!"
            else:
                return "Oh! This seems like something Haru would be much better at helping you with. She specializes in recovery and educational guidance. Let me connect you with her - she's very calm and practical!"
        
        elif from_character == "haru" and to_character == "ai_chan":
            if primary_category == "phishing_detection":
                return "This sounds like you need something analyzed for threats. AI-chan is much better at phishing detection than me. She has advanced analysis tools and can check if something is suspicious. Let me connect you with her."
            elif primary_category == "url_analysis":
                return "You want a URL analyzed. AI-chan handles that - she has all the threat detection tools. She can scan links and tell you if they're safe. Let me connect you with her."
            elif primary_category == "threat_assessment":
                return "This needs threat assessment. AI-chan is the specialist for that - she can analyze security risks and tell you threat levels. Let me connect you with her."
            else:
                return "This is more of AI-chan's area. She handles phishing detection and threat analysis. She has the tools for this kind of analysis. Let me connect you with her."
        
        # Generic fallback
        return f"This seems like something {to_character.replace('_', '-').title()} would be better at helping you with. Let me connect you!"

# Factory function for easy instantiation
def create_topic_detector() -> TopicDetector:
    """Create a new TopicDetector instance"""
    return TopicDetector()
