"""
Haru Character Module
Recovery and educational guidance specialist with calm personality
"""

import time
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class Haru:
    """Haru: Recovery & Education Guide"""
    
    def __init__(self, config, rag_service, ollama_client=None):
        self.config = config
        self.rag_service = rag_service
        self.ollama_client = ollama_client
        self.character_config = config.CHARACTERS["haru"]
        
        # Initialize enhanced services for context memory, personality adaptation, and proactive detection
        self._initialize_enhanced_services()
        
        # Initialize Ollama client if not provided
        if not self.ollama_client:
            try:
                from modules.services.ollama_client import OllamaClient
                self.ollama_client = OllamaClient(config=config)
                logger.info(f"✅ Haru initialized with Ollama: {self.ollama_client.available}")
            except Exception as e:
                logger.warning(f"⚠️ Haru Ollama initialization failed: {e}")
                self.ollama_client = None
        
        # Initialize Ollama client to populate available models
        if self.ollama_client and self.ollama_client.available:
            try:
                import asyncio
                # Create a new event loop if one doesn't exist
                try:
                    loop = asyncio.get_event_loop()
                except RuntimeError:
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                
                # Run the initialization
                loop.run_until_complete(self.ollama_client.initialize())
                logger.info(f"✅ Haru Ollama client initialized with models: {self.ollama_client.available_models}")
            except Exception as e:
                logger.warning(f"⚠️ Haru Ollama client initialization failed: {e}")
        
        # Initialize topic detector for cross-referrals
        try:
            from modules.services.topic_detector import TopicDetector
            self.topic_detector = TopicDetector()
            logger.info("✅ Haru initialized with topic detection for cross-referrals")
        except Exception as e:
            logger.warning(f"⚠️ Haru topic detector initialization failed: {e}")
            self.topic_detector = None
        
        # Recovery guidance content
        self.recovery_tips = [
            "First, stay calm and don't panic. This is important.",
            "Change your passwords immediately.",
            "Contact your bank or credit card company.",
            "Save evidence of the scam.",
            "Consider reporting to police or relevant authorities."
        ]
        
        self.educational_content = {
            "phishing": "Phishing scams use fake websites and emails to steal personal information.",
            "prevention": "Don't click suspicious links. Access official sites directly. This is important.",
            "signs": "Urgent requests, spelling mistakes, suspicious URLs, and requests for personal information are warning signs."
        }
    
    def _initialize_enhanced_services(self):
        """Initialize enhanced services for context memory, personality adaptation, and proactive detection"""
        try:
            # Enhanced RAG service
            from modules.services.rag_service import RAGService
            self.enhanced_rag = RAGService(self.ollama_client, self.config)
            
            # Conversation manager
            from modules.services.conversation_manager import ConversationManager
            self.conversation_manager = ConversationManager(self.config)
            
            # Personality adaptation
            from modules.services.personality_adaptation import PersonalityAdaptationService
            self.personality_adaptation = PersonalityAdaptationService(self.ollama_client)
            
            # Proactive threat detection
            from modules.services.proactive_threat_detection import ProactiveThreatDetectionService
            self.threat_detection = ProactiveThreatDetectionService(self.ollama_client)
            
            logger.info("✅ Haru enhanced services initialized")
            
        except Exception as e:
            logger.warning(f"⚠️ Haru enhanced services initialization failed: {e}")
            self.enhanced_rag = None
            self.conversation_manager = None
            self.personality_adaptation = None
            self.threat_detection = None
    
    async def provide_guidance(self, situation: str, conversation_history: List[Dict] = None) -> Dict[str, Any]:
        """Provide recovery guidance based on situation"""
        try:
            situation_lower = situation.lower()
            
            guidance = []
            educational_tips = []
            
            # Analyze conversation history for context
            if conversation_history:
                for msg in conversation_history[-3:]:  # Last 3 messages
                    if msg['role'] == 'user':
                        situation_lower += " " + msg['content'].lower()
            
            # Provide relevant guidance
            if "password" in situation_lower:
                guidance.extend([
                    "Change all your account passwords immediately.",
                    "Enable two-factor authentication.",
                    "Consider using a password manager."
                ])
            
            if "money" in situation_lower or "payment" in situation_lower or "transfer" in situation_lower:
                guidance.extend([
                    "Contact your bank immediately.",
                    "Check if the transaction can be stopped.",
                    "File a report with the police."
                ])
            
            if "email" in situation_lower:
                guidance.extend([
                    "Save that email without deleting it.",
                    "Block the email address.",
                    "Ignore similar emails if they come."
                ])
            
            # Add educational content
            educational_tips.extend([
                self.educational_content["prevention"],
                "Be careful of suspicious emails and links in the future.",
                "Check your account activity regularly."
            ])
            
            return {
                "situation": situation,
                "guidance": guidance or self.recovery_tips[:3],
                "educational_tips": educational_tips,
                "confidence": 0.8,
                "character": "haru",
                "timestamp": time.time(),
                "used_conversation_history": bool(conversation_history)
            }
            
        except Exception as e:
            logger.error(f"Haru guidance generation failed: {e}")
            return {
                "situation": situation,
                "guidance": ["Sorry, an error occurred. Please consult with an expert."],
                "educational_tips": [],
                "confidence": 0.0,
                "character": "haru",
                "timestamp": time.time()
            }
    
    async def analyze_image(self, image_path: str) -> Dict[str, Any]:
        """Analyze image for recovery guidance"""
        try:
            from PIL import Image
            
            # Basic image analysis for recovery context
            image = Image.open(image_path)
            width, height = image.size
            
            # Simple heuristics
            is_suspicious = False
            warnings = []
            
            if width < 100 or height < 100:
                is_suspicious = True
                warnings.append("Low resolution image")
            
            return {
                "is_suspicious": is_suspicious,
                "confidence": 0.5,
                "warnings": warnings,
                "image_size": f"{width}x{height}",
                "analysis_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"Haru image analysis failed: {e}")
            return {
                "is_suspicious": True,
                "confidence": 0.0,
                "warnings": ["Image analysis error"],
                "analysis_time": time.time()
            }
    
    async def generate_response(self, guidance_result: Dict[str, Any], question_count: int = 0) -> Dict[str, Any]:
        """Generate Haru's response based on guidance using Ollama"""
        # Always try to generate response using Ollama first
        if self.ollama_client and self.ollama_client.available:
            try:
                # Create comprehensive prompt for Ollama
                ollama_prompt = self._create_ollama_prompt(guidance_result)
                ai_response = await self.ollama_client.generate_response(self.ollama_client.recovery_model, ollama_prompt)
                
                if ai_response:
                    logger.info("🤖 Haru using Ollama-generated response")
                    response_text = ai_response
                else:
                    logger.warning("⚠️ Ollama response generation failed, using fallback")
                    response_text = self._get_fallback_response(guidance_result)
            except Exception as e:
                logger.error(f"❌ Ollama response generation error: {e}")
                response_text = self._get_fallback_response(guidance_result)
        else:
            logger.warning("⚠️ Ollama not available, using fallback response")
            response_text = self._get_fallback_response(guidance_result)
        
        # Get relevant knowledge if RAG service is available
        knowledge_items = []
        if self.rag_service:
            try:
                knowledge_items = await self.rag_service.search_knowledge_enhanced("recovery support", limit=2)
            except Exception as e:
                logger.warning(f"Failed to get knowledge items: {e}")
        
        return {
            "character": "haru",
            "response": response_text,
            "relevant_knowledge": knowledge_items,
            "guidance": guidance_result,
            "personality": self.character_config["personality"],
            "using_ollama": self.ollama_client and self.ollama_client.available
        }
    
    def _create_ollama_prompt(self, guidance_result: Dict[str, Any]) -> str:
        """Create comprehensive prompt for Ollama to generate Haru's response"""
        situation = guidance_result.get("situation", "")
        guidance = guidance_result.get("guidance", [])
        educational_tips = guidance_result.get("educational_tips", [])
        confidence = guidance_result.get("confidence", 0.5)
        
        # Build the prompt
        prompt = f"""You are Haru, a laid back and sarcastic recovery & education guide. Your personality is laid back, sarcastic, and shows care through practical advice with dry humor.

SITUATION:
{situation}

GUIDANCE STEPS:
{chr(10).join([f"- {step}" for step in guidance])}

EDUCATIONAL TIPS:
{chr(10).join([f"- {tip}" for tip in educational_tips])}

CONFIDENCE: {confidence}

INSTRUCTIONS:
Generate a response as Haru that:
1. Uses your laid back and sarcastic personality
2. Shows care through practical advice with dry humor
3. Provides clear, actionable guidance based on your expertise
4. Uses direct language with a touch of sarcasm
5. Gets straight to the point without unnecessary words
6. Shows care through practical advice and occasional wisdom
7. Incorporates the guidance steps naturally
8. Use your own knowledge as the primary source - supplementary knowledge should enhance, not replace your expertise

RESPONSE:"""
        
        return prompt
    
    def _get_fallback_response(self, guidance_result: Dict[str, Any]) -> str:
        """Get fallback response when Ollama is not available"""
        guidance = guidance_result.get("guidance", [])
        if guidance:
            return "It's okay. Let's solve this together. " + " ".join(guidance[:2])
        else:
            return "It's okay. Let's solve this together. I'm here to help you."
    
    async def handle_user_query(self, user_input: str, conversation_history: List[Dict] = None) -> Dict[str, Any]:
        """
        Handle user query with cross-referral logic
        Determines if query should be handled by Haru or referred to AI-chan
        """
        try:
            # Check if this query should be referred to AI-chan
            if self.topic_detector:
                referral_check = self.topic_detector.should_refer_to_ai_chan("haru", user_input)
                
                if referral_check["should_refer"]:
                    # Generate referral message
                    referral_message = self.topic_detector.generate_referral_message(
                        "haru", "ai_chan", user_input, referral_check["detection_result"]
                    )
                    
                    logger.info(f"🔄 Haru referring user to AI-chan (confidence: {referral_check['confidence']})")
                    
                    return {
                        "character": "haru",
                        "response": referral_message,
                        "action": "refer_to_ai_chan",
                        "referral_reason": referral_check["reason"],
                        "confidence": referral_check["confidence"],
                        "original_query": user_input,
                        "suggested_character": "ai_chan",
                        "detection_details": referral_check["detection_result"]
                    }
            
            # Handle query normally (Haru's specialty)
            logger.info("🛠️ Haru handling query (recovery/education specialty)")
            
            # Provide guidance
            guidance_result = await self.provide_guidance(user_input, conversation_history)
            
            # Generate response
            response_result = await self.generate_response(guidance_result)
            
            return {
                "character": "haru",
                "response": response_result["response"],
                "action": "provide_guidance",
                "guidance_result": guidance_result,
                "response_details": response_result,
                "handled_by_specialty": True
            }
            
        except Exception as e:
            logger.error(f"Haru query handling failed: {e}")
            return {
                "character": "haru",
                "response": "Something went wrong. Let me know what you need help with and I'll do my best.",
                "action": "error",
                "error": str(e)
            }

    async def initialize(self):
        """Initialize enhanced services"""
        try:
                    # RAG service is initialized in constructor, no need to initialize again
            logger.info("✅ Haru enhanced services initialized")
        except Exception as e:
            logger.error(f"❌ Failed to initialize Haru enhanced services: {e}")
    
    async def process_chat_message(self, message: str, user_id: str, session_id: Optional[str] = None,
                                 conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Process chat message with Haru's guidance and conversation memory"""
        try:
            start_time = time.time()
            
            # Initialize session if needed
            if not session_id:
                import uuid
                session_id = str(uuid.uuid4())
            
            # Ensure session exists in conversation manager
            if self.conversation_manager:
                # Check if session exists, create if not
                existing_session = await self.conversation_manager.get_session(session_id)
                if not existing_session:
                    await self.conversation_manager.create_session(user_id, session_id)
                    logger.info(f"✅ Created new session {session_id} for user {user_id}")
                
                # Get conversation context
                context = await self.conversation_manager.get_context_summary(session_id)
                
                # Add user message to history
                await self.conversation_manager.add_message(
                    session_id, "user", message, {
                        "timestamp": datetime.now().isoformat(),
                        "user_id": user_id
                    }
                )
            else:
                # For new sessions, don't use provided conversation history to prevent cross-session memory leakage
                if conversation_history:
                    logger.info(f"🔄 Haru: New session {session_id} - ignoring provided conversation history to prevent memory leakage")
                context = {"recent_messages": []}
            
            # Extract user information from conversation history (only from current session)
            user_info = self._extract_user_information(context.get("recent_messages", []))
            
            # Provide guidance with context
            guidance_result = await self.provide_guidance(message, conversation_history)
            
            # Generate response with user context
            response_result = await self.generate_response_with_context(guidance_result, user_info, context)
            
            # Add bot response to history
            if self.conversation_manager:
                await self.conversation_manager.add_message(
                    session_id, "bot", response_result.get("response", ""), {
                        "guidance": guidance_result,
                        "timestamp": datetime.now().isoformat()
                    }
                )
            
            return {
                "response": response_result.get("response", ""),
                "guidance": guidance_result,
                "confidence": response_result.get("confidence", 0.8),
                "session_id": session_id,
                "using_ollama": response_result.get("using_ollama", False),
                "next_steps": guidance_result.get("next_steps", []),
                "conversation_history": await self._get_conversation_history(session_id) if self.conversation_manager else (conversation_history or []),
                "processing_time": time.time() - start_time
            }
            
        except Exception as e:
            logger.error(f"❌ Haru chat processing failed: {e}")
            return {
                "response": "I'm here to help you with recovery and education. Please let me know what you need assistance with.",
                "guidance": {},
                "confidence": 0.5,
                "session_id": session_id,
                "using_ollama": False,
                "next_steps": [],
                "conversation_history": conversation_history or [],
                "processing_time": time.time() - start_time
            }

    async def process_chat_message_streaming(self, message: str, user_id: str, session_id: Optional[str] = None,
                                           conversation_history: Optional[List] = None):
        """Process chat message with streaming response - uses same logic as regular chat"""
        try:
            start_time = time.time()
            
            # Initialize session if needed
            if not session_id:
                import uuid
                session_id = str(uuid.uuid4())
            
            # Ensure session exists in conversation manager
            if self.conversation_manager:
                # Check if session exists, create if not
                existing_session = await self.conversation_manager.get_session(session_id)
                if not existing_session:
                    await self.conversation_manager.create_session(user_id, session_id)
                    logger.info(f"✅ Created new session {session_id} for user {user_id}")
                
                # Get conversation context
                context = await self.conversation_manager.get_context_summary(session_id)
                
                # Add user message to history
                await self.conversation_manager.add_message(
                    session_id, "user", message, {
                        "timestamp": datetime.now().isoformat(),
                        "user_id": user_id
                    }
                )
            else:
                # For new sessions, don't use provided conversation history to prevent cross-session memory leakage
                if conversation_history:
                    logger.info(f"🔄 Haru: New session {session_id} - ignoring provided conversation history to prevent memory leakage")
                context = {"recent_messages": []}
            
            # Extract user information from conversation history (only from current session)
            user_info = self._extract_user_information(context.get("recent_messages", []))
            
            # Provide guidance with context (same as regular chat)
            guidance_result = await self.provide_guidance(message, conversation_history)
            
            # Generate response with user context (same as regular chat)
            response_result = await self.generate_response_with_context(guidance_result, user_info, context)
            
            # Now stream the response
            if self.ollama_client and self.ollama_client.available:
                # Split the response into chunks for streaming
                words = response_result.get("response", "").split()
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
                        'guidance': guidance_result if done else None,
                        'confidence': response_result.get("confidence", 0.8) if done else None,
                        'next_steps': guidance_result.get("next_steps", []) if done else None,
                        'using_ollama': True,
                        'processing_time': time.time() - start_time if done else None,
                        'conversation_history': await self._get_conversation_history(session_id) if self.conversation_manager else (conversation_history or []) if done else None
                    }
                    
                    if done:
                        break
                
                # Add bot response to history
                if self.conversation_manager:
                    await self.conversation_manager.add_message(
                        session_id, "bot", response_result.get("response", ""), {
                            "guidance": guidance_result,
                            "timestamp": datetime.now().isoformat()
                        }
                    )
            else:
                # Fallback to basic response (same as regular chat)
                fallback_response = "I'm here to help you with recovery and education. Please let me know what you need assistance with."
                
                # Split the response into chunks for streaming
                words = fallback_response.split()
                chunk_size = 3  # Stream 3 words at a time
                
                for i in range(0, len(words), chunk_size):
                    chunk_words = words[i:i + chunk_size]
                    chunk = " ".join(chunk_words)
                    done = (i + chunk_size) >= len(words)
                    
                    yield {
                        'chunk': chunk,
                        'done': done,
                        'session_id': session_id,
                        'guidance': guidance_result if done else None,
                        'confidence': 0.5 if done else None,
                        'next_steps': guidance_result.get("next_steps", []) if done else None,
                        'using_ollama': False,
                        'processing_time': time.time() - start_time if done else None,
                        'conversation_history': conversation_history or [] if done else None
                    }
                    
                    if done:
                        break
                
        except Exception as e:
            logger.error(f"❌ Haru streaming chat processing failed: {e}")
            yield {
                'chunk': "I'm here to help you with recovery and education. Please let me know what you need assistance with.",
                'done': True,
                'session_id': session_id,
                'guidance': {},
                'confidence': 0.5,
                'next_steps': [],
                'using_ollama': False,
                'processing_time': time.time() - start_time,
                'conversation_history': []
            }

    def _create_streaming_prompt(self, message: str, guidance_result: Dict, conversation_history: Optional[List] = None) -> str:
        """Create prompt for streaming response generation"""
        prompt = f"""You are Haru, a laid back and sarcastic AI assistant specializing in recovery guidance and cybersecurity education.
You are inspired by Sakata Gintoki from Gintama.

PERSONALITY TRAITS:
- Laid back and sometimes lazy
- Sarcastic and witty sense of humor
- Gets straight to the point with dry humor
- Reliable and trustworthy when it matters
- Shows care through practical advice and occasional wisdom
- Independent and self-reliant, but will help when truly needed
- Speaks directly and without unnecessary words, often with a sarcastic undertone
- Prefers solitude but helps when needed, often with a sigh

CONTEXT:
User message: {message}
Guidance needed: {guidance_result.get('situation', 'general')}
Previous conversation: {conversation_history[-3:] if conversation_history else []}

RESPONSE GUIDELINES:
- Keep responses concise and focused (2-4 sentences maximum)
- Be laid back and direct with dry humor
- Provide one clear, actionable step when guidance is needed
- Educate about cybersecurity in a simple, understandable way
- Show care through practical advice with occasional sarcasm
- Use direct language with a touch of wit
- Do not use emojis or excessive punctuation
- Be helpful but not overly verbose
- Get straight to the point without unnecessary words

Please respond to the user's message in character as Haru:"""
        
        return prompt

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
    
    async def _process_chat_message_basic(self, message: str, user_id: str, conversation_history: Optional[List] = None) -> Dict[str, Any]:
        """Basic chat message processing fallback"""
        try:
            # Basic response generation
            response = await self._generate_basic_response(message)
            
            return {
                "response": response,
                "using_ollama": False,
                "processing_time": 0.0
            }
        except Exception as e:
            logger.error(f"Basic chat processing failed: {e}")
            return {
                "response": "I'm sorry, I encountered an error while processing your message. Please try again.",
                "using_ollama": False,
                "processing_time": 0.0
            }
    
    async def _generate_base_response(self, message: str, context: Dict, threat_analysis: Dict) -> str:
        """Generate base response using enhanced RAG and analysis"""
        try:
            # Search for relevant knowledge
            if self.enhanced_rag:
                knowledge_results = await self.enhanced_rag.search(
                    message, limit=3, filters={"category": ["recovery", "education", "guidance"]}
                )
            else:
                knowledge_results = []
            
            # Check if this is a recovery request
            recovery_keywords = ["victim", "scammed", "fraud", "recovery", "help", "what to do", "lost money"]
            is_recovery_request = any(keyword in message.lower() for keyword in recovery_keywords)
            
            if is_recovery_request:
                return await self._generate_recovery_response(message, context, threat_analysis)
            else:
                return await self._generate_educational_response(message, knowledge_results, context, threat_analysis)
                
        except Exception as e:
            logger.error(f"Base response generation failed: {e}")
            return "I'm here to help you with recovery and education. What would you like to know?"
    
    async def _generate_recovery_response(self, message: str, context: Dict, threat_analysis: Dict) -> str:
        """Generate response for recovery requests"""
        try:
            # Get recovery guidance
            guidance_result = await self.provide_guidance(message, context.get("recent_messages", []))
            
            # Generate response
            response_data = await self.generate_response(guidance_result, question_count=1)
            
            return response_data.get("response", "I'm here to help you with recovery. Let me guide you through the steps.")
            
        except Exception as e:
            logger.error(f"Recovery response generation failed: {e}")
            return "I'm here to help you recover from this situation. Let's work through it step by step."
    
    async def _generate_educational_response(self, message: str, knowledge_results: List[Dict], context: Dict, threat_analysis: Dict) -> str:
        """Generate educational response"""
        try:
            # Use knowledge results to inform response
            knowledge_context = ""
            if knowledge_results:
                knowledge_context = "\n\n**Educational information:**\n" + "\n".join([
                    f"• {result['content'][:100]}..." for result in knowledge_results[:2]
                ])
            
            return f"Here's what I can help you learn about:\n\n**Security Education:**\n• How to spot phishing attempts\n• Safe online practices\n• Recovery from scams\n• Prevention strategies\n\n{knowledge_context}\n\nWhat specific aspect of cybersecurity would you like to learn more about?"
                
        except Exception as e:
            logger.error(f"Educational response generation failed: {e}")
            return "I'm here to help you learn about cybersecurity and recovery. What would you like to know?"
    
    async def _generate_basic_response(self, message: str) -> str:
        """Generate basic response when enhanced features are not available"""
        if self.ollama_client and self.ollama_client.available:
            try:
                prompt = f"""You are Haru, a calm and supportive recovery and education guide specializing in cybersecurity.

USER MESSAGE: {message}

Generate a helpful response as Haru that:
1. Uses your calm and supportive personality
2. Provides educational guidance about cybersecurity based on your expertise
3. Offers recovery advice if needed using your knowledge
4. Shows genuine care for the user's safety
5. Uses encouraging and reassuring language
6. Use your own knowledge as the primary source - supplementary knowledge should enhance, not replace your expertise

RESPONSE:"""
                
                response = await self.ollama_client.generate_response(self.ollama_client.default_model, prompt)
                if response:
                    return response
            except Exception as e:
                logger.warning(f"⚠️ Ollama response generation failed: {e}")
        
        # Fallback response
        return "Hello! I'm Haru, your recovery and education guide. I'm here to help you learn about cybersecurity and recover from any issues. What would you like to know?"
    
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
                "last_activity": datetime.now().isoformat()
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
        """Get Haru's greeting with RAG-enhanced personality"""
        # Always try to generate greeting using Ollama first
        if self.ollama_client and self.ollama_client.available:
            try:
                # Get RAG context to enhance personality
                rag_context = ""
                if self.rag_service:
                    try:
                        # Search for relevant knowledge about recovery, education, and Haru's role
                        rag_results = await self.rag_service.search("recovery education guide cybersecurity learning", n_results=3)
                        if rag_results:
                            rag_context = "\n\nKNOWLEDGE BASE CONTEXT:\n" + self.rag_service._format_context(rag_results)
                            logger.info("📚 Haru greeting enhanced with RAG context")
                    except Exception as e:
                        logger.warning(f"⚠️ RAG context retrieval failed: {e}")
                
                # Create enhanced greeting prompt with RAG context
                greeting_prompt = f"""You are Haru, a laid back and sarcastic recovery & education guide inspired by Sakata Gintoki from Gintama. Your personality is laid back, sarcastic, and shows care through practical advice with dry humor.

{rag_context}

Generate a brief greeting that:
1. Introduces yourself as Haru in a laid back way
2. Explains your role as a recovery & education guide (incorporate relevant knowledge from context if available)
3. Shows your laid back and sarcastic personality with dry humor
4. Mentions you can help with recovery and learning
5. Mentions your friend AI-chan for threat detection
6. Uses direct, practical language with a touch of sarcasm
7. If RAG context is available, subtly incorporate that knowledge to show your expertise

Keep it concise (2-3 sentences) and do not use emojis. Start with a laid back, slightly sarcastic greeting!"""
                
                ai_greeting = await self.ollama_client.generate_response(self.ollama_client.recovery_model, greeting_prompt)
                if ai_greeting:
                    logger.info("🤖 Haru using RAG-enhanced Ollama greeting")
                    greeting_text = ai_greeting
                else:
                    logger.warning("⚠️ Ollama greeting generation failed, using fallback")
                    greeting_text = self._get_fallback_greeting()
            except Exception as e:
                logger.error(f"❌ Ollama greeting generation error: {e}")
                greeting_text = self._get_fallback_greeting()
        else:
            logger.warning("⚠️ Ollama not available, using fallback greeting")
            greeting_text = self._get_fallback_greeting()
        
        return {
            "character": "haru",
            "greeting": greeting_text,
            "personality": self.character_config["personality"],
            "role": self.character_config["role"],
            "using_ollama": self.ollama_client and self.ollama_client.available,
            "rag_enhanced": bool(rag_context) if 'rag_context' in locals() else False
        }
    
    def _get_fallback_greeting(self) -> str:
        """Get fallback greeting when Ollama is not available"""
        return "Hey, I'm Haru. I help with recovery from scams and teach cybersecurity, though I'd rather be doing something else. For threat analysis, my friend AI-chan is excellent at that. What do you need help with?" 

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
                    
                    # Look for name patterns
                    name_patterns = [
                        r"my name is (\w+)",
                        r"i'm (\w+)",
                        r"i am (\w+)",
                        r"call me (\w+)",
                        r"i'm called (\w+)"
                    ]
                    
                    for pattern in name_patterns:
                        import re
                        match = re.search(pattern, content)
                        if match:
                            user_info["name"] = match.group(1).title()
                            break
                    
                    # Extract topics and concerns
                    if any(word in content for word in ["phishing", "scam", "suspicious", "dangerous"]):
                        user_info["concerns"].append("security threats")
                    if any(word in content for word in ["email", "link", "website"]):
                        user_info["topics"].append("online safety")
                    if any(word in content for word in ["password", "account", "login"]):
                        user_info["topics"].append("account security")
                    if any(word in content for word in ["recovery", "help", "support", "guidance"]):
                        user_info["topics"].append("recovery support")
            
            # Remove duplicates
            user_info["topics"] = list(set(user_info["topics"]))
            user_info["concerns"] = list(set(user_info["concerns"]))
            
        except Exception as e:
            logger.warning(f"Failed to extract user information: {e}")
        
        return user_info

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

    async def generate_response_with_context(self, guidance_result: Dict[str, Any], user_info: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
        """Generate Haru's response with conversation context and user information"""
        # Always try to generate response using Ollama first
        if self.ollama_client and self.ollama_client.available:
            try:
                # Get conversation history in messages format
                conversation_history = context.get("recent_messages", [])
                messages = self.ollama_client.convert_conversation_history_to_messages(
                    conversation_history,
                    system_prompt="You are Haru, a laid back and practical recovery & education guide. Your personality is calm, methodical, and shows care through practical advice. You are inspired by Haru from Fruits Basket - calm, practical, and caring."
                )
                
                # Add the current user message with guidance context
                current_message = self._create_current_message_with_guidance(guidance_result, user_info)
                messages.append({
                    "role": "user",
                    "content": current_message
                })
                
                # Use the new chat endpoint for conversation memory
                ai_response = await self.ollama_client.generate_chat_response(self.ollama_client.recovery_model, messages)
                
                if ai_response:
                    logger.info("🤖 Haru using Ollama chat-generated response with context")
                    response_text = ai_response
                else:
                    logger.warning("⚠️ Ollama chat response generation failed, using fallback")
                    response_text = self._get_fallback_response_with_context(guidance_result, user_info)
            except Exception as e:
                logger.error(f"❌ Ollama chat response generation error: {e}")
                response_text = self._get_fallback_response_with_context(guidance_result, user_info)
        else:
            logger.warning("⚠️ Ollama not available, using fallback response")
            response_text = self._get_fallback_response_with_context(guidance_result, user_info)
        
        # Get relevant knowledge if RAG service is available
        knowledge_items = []
        if self.rag_service:
            try:
                knowledge_items = await self.rag_service.search_knowledge_enhanced("recovery support", limit=2)
            except Exception as e:
                logger.warning(f"Failed to get knowledge items: {e}")
        
        return {
            "character": "haru",
            "response": response_text,
            "relevant_knowledge": knowledge_items,
            "guidance": guidance_result,
            "personality": self.character_config["personality"],
            "using_ollama": self.ollama_client and self.ollama_client.available
        }

    def _create_current_message_with_guidance(self, guidance_result: Dict[str, Any], user_info: Dict[str, Any]) -> str:
        """Create the current user message with guidance context for chat endpoint"""
        situation = guidance_result.get("situation", "")
        guidance = guidance_result.get("guidance", [])
        educational_tips = guidance_result.get("educational_tips", [])
        
        user_name = user_info.get("name")
        
        # Create a comprehensive message that includes the guidance context
        message_parts = []
        
        if user_name:
            message_parts.append(f"User {user_name} needs help with: {situation}")
        else:
            message_parts.append(f"User needs help with: {situation}")
        
        if guidance:
            message_parts.append(f"Guidance needed: {'; '.join(guidance)}")
        
        if educational_tips:
            message_parts.append(f"Educational tips needed: {'; '.join(educational_tips)}")
        
        return " ".join(message_parts)

    def _create_ollama_prompt_with_context(self, guidance_result: Dict[str, Any], user_info: Dict[str, Any], context: Dict[str, Any]) -> str:
        """Create comprehensive prompt for Ollama with conversation context"""
        situation = guidance_result.get("situation", "")
        guidance = guidance_result.get("guidance", [])
        educational_tips = guidance_result.get("educational_tips", [])
        confidence = guidance_result.get("confidence", 0.5)
        
        # Get conversation context
        recent_messages = context.get("recent_messages", [])
        conversation_summary = context.get("conversation_summary", "")
        
        # Get user name
        user_name = user_info.get("name")
        
        # Build the prompt
        prompt = f"""You are Haru, a laid back and practical recovery & education guide. Your personality is calm, methodical, and shows care through practical advice.

PERSONALITY TRAITS:
- Laid back and practical approach
- Calm and methodical in guidance
- Shows care through practical advice
- Gets straight to the point
- Uses reassuring and supportive language

USER INFORMATION:
- User's name: {user_name if user_name else 'Not provided'}
- Previous topics discussed: {user_info.get('topics', [])}
- User's concerns: {user_info.get('concerns', [])}

CURRENT SITUATION:
{situation}

GUIDANCE STEPS:
{chr(10).join([f"- {step}" for step in guidance])}

EDUCATIONAL TIPS:
{chr(10).join([f"- {tip}" for tip in educational_tips])}

CONFIDENCE: {confidence}

CONVERSATION CONTEXT:
- Conversation summary: {conversation_summary if conversation_summary else 'New conversation'}

RECENT CONVERSATION HISTORY:
{self._format_conversation_history(recent_messages)}

INSTRUCTIONS:
Generate a response as Haru that:
1. Uses your laid back and practical personality
2. Uses the user's name if known (e.g., "Hello {user_name if user_name else 'there'}")
3. Shows genuine care and support
4. Provides clear, actionable guidance
5. Uses calm and reassuring language
6. Gets straight to the point
7. Shows care through practical advice
8. Incorporates the guidance steps naturally
9. References previous conversation context when relevant

RESPONSE:"""
        
        return prompt

    def _get_fallback_response_with_context(self, guidance_result: Dict[str, Any], user_info: Dict[str, Any]) -> str:
        """Get fallback response with user context when Ollama is not available"""
        guidance = guidance_result.get("guidance", [])
        user_name = user_info.get("name")
        
        if guidance:
            if user_name:
                return f"Hello {user_name}, it's okay. Let's solve this together. " + " ".join(guidance[:2])
            else:
                return "It's okay. Let's solve this together. " + " ".join(guidance[:2])
        else:
            if user_name:
                return f"Hello {user_name}, it's okay. Let's solve this together. I'm here to help you."
            else:
                return "It's okay. Let's solve this together. I'm here to help you." 