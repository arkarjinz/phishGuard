"""
Ollama Client Service for AI Characters
Provides real AI model integration for dynamic responses and embeddings
"""

import logging
import requests
import numpy as np
from typing import List, Optional, Dict, Any, Union
import time
import json

logger = logging.getLogger(__name__)

class OllamaClient:
    """Ollama client for AI model integration"""
    
    def __init__(self, base_url: str = None, config=None):
        # Use config if provided, otherwise use defaults
        if config and hasattr(config, 'OLLAMA_BASE_URL'):
            self.base_url = config.OLLAMA_BASE_URL
            self.timeout = getattr(config, 'OLLAMA_TIMEOUT', 30)
            self.embedding_model = getattr(config, 'OLLAMA_EMBEDDING_MODEL', 'nomic-embed-text:latest')
            self.default_model = getattr(config, 'OLLAMA_DEFAULT_MODEL', 'gemma3:4b')
        else:
            self.base_url = base_url or "http://localhost:11434"
            self.timeout = 30
            self.embedding_model = "nomic-embed-text:latest"
            self.default_model = "gemma3:4b"
        
        self.session = requests.Session()
        self.session.timeout = self.timeout
        self.available = self._check_availability()
        self.available_models = []  # Will be populated in async initialization
        
        # Default models for different tasks
        self.phishing_model = self.default_model  # For phishing detection
        self.recovery_model = self.default_model  # For recovery guidance
    
    async def initialize(self):
        """Async initialization to load available models"""
        if self.available:
            self.available_models = await self.list_models()
        
    def _check_availability(self) -> bool:
        """Check if Ollama is available"""
        try:
            response = self.session.get(f"{self.base_url}/api/tags", timeout=5)
            response.raise_for_status()
            logger.info("✅ Ollama is available")
            return True
        except Exception as e:
            logger.warning(f"⚠️ Ollama not available: {e}")
            return False
    
    async def list_models(self) -> List[str]:
        """List available models"""
        if not self.available:
            return []
        
        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.base_url}/api/tags") as response:
                    response.raise_for_status()
                    result = await response.json()
                    models = result.get('models', [])
                    model_names = [model['name'] for model in models]
                    logger.info(f"📋 Available Ollama models: {model_names}")
                    return model_names
        except Exception as e:
            logger.error(f"Error listing models: {e}")
            return []
    
    async def generate_response(self, model_name: str, prompt: str, **kwargs) -> Optional[str]:
        """Generate response from Ollama model using chat API"""
        if not self.available:
            logger.warning("Ollama not available, cannot generate response")
            return None
        
        # Check if model is available, if not use any available model
        if not self.available_models:
            logger.warning("No available models list, trying with provided model")
        elif model_name not in self.available_models:
            logger.warning(f"Model {model_name} not available, finding suitable text model")
            # Prioritize gemma3:4b for chat responses, exclude embedding models
            if 'gemma3:4b' in self.available_models:
                model_name = 'gemma3:4b'
                logger.info(f"Using preferred text model: {model_name}")
            else:
                # Find any suitable text model (not embedding model)
                suitable_models = [m for m in self.available_models if 'embed' not in m.lower()]
                if suitable_models:
                    model_name = suitable_models[0]
                    logger.info(f"Using suitable text model: {model_name}")
                else:
                    model_name = self.default_model
                    logger.warning(f"No suitable text model found, using default: {model_name}")
        
        logger.info(f"🤖 Using model: {model_name}")
        logger.info(f"🤖 Available models: {self.available_models}")
        
        try:
            # Use the chat API format
            payload = {
                "model": model_name,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "stream": False,
                "options": {
                    "temperature": kwargs.get("temperature", 0.7),
                    "top_p": kwargs.get("top_p", 0.9),
                    "num_predict": kwargs.get("max_tokens", 200)
                }
            }
            
            logger.info(f"🤖 Generating response with {model_name} using chat API...")
            start_time = time.time()
            
            # Use aiohttp for async requests
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/api/chat", json=payload) as response:
                    response.raise_for_status()
                    result = await response.json()
                    generated_response = result.get('message', {}).get('content', '').strip()
            
            elapsed_time = time.time() - start_time
            logger.info(f"✅ Generated response in {elapsed_time:.2f}s")
            
            return generated_response
            
        except Exception as e:
            logger.error(f"Error generating response: {e}")
            return None
    
    async def generate_streaming_response(self, model_name: str, prompt: str, **kwargs):
        """Generate streaming response from Ollama model"""
        if not self.available:
            logger.warning("Ollama not available, cannot generate streaming response")
            yield {
                'chunk': "I'm sorry, I'm not available right now. Please try again later.",
                'done': True
            }
            return
        
        # Check if model is available, if not use any available model
        if not self.available_models:
            logger.warning("No available models list, trying with provided model")
        elif model_name not in self.available_models:
            logger.warning(f"Model {model_name} not available, finding suitable text model")
            # Prioritize gemma3:4b for chat responses, exclude embedding models
            if 'gemma3:4b' in self.available_models:
                model_name = 'gemma3:4b'
                logger.info(f"Using preferred text model: {model_name}")
            else:
                # Find any suitable text model (not embedding model)
                suitable_models = [m for m in self.available_models if 'embed' not in m.lower()]
                if suitable_models:
                    model_name = suitable_models[0]
                    logger.info(f"Using suitable text model: {model_name}")
                else:
                    model_name = self.default_model
                    logger.warning(f"No suitable text model found, using default: {model_name}")
        
        logger.info(f"🤖 Streaming with model: {model_name}")
        
        try:
            payload = {
                "model": model_name,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "stream": True,
                "options": {
                    "temperature": kwargs.get("temperature", 0.7),
                    "top_p": kwargs.get("top_p", 0.9),
                    "num_predict": kwargs.get("max_tokens", 200)
                }
            }
            
            logger.info(f"🤖 Generating streaming response with {model_name} using chat API...")
            start_time = time.time()
            
            # Use aiohttp for async streaming requests
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/api/chat", json=payload) as response:
                    response.raise_for_status()
                    
                    async for line in response.content:
                        if line:
                            try:
                                # Decode the line
                                line_str = line.decode('utf-8').strip()
                                if line_str:
                                    # Parse JSON response
                                    data = json.loads(line_str)
                                    
                                    # Extract response chunk from chat API format
                                    chunk = data.get('message', {}).get('content', '')
                                    done = data.get('done', False)
                                    
                                    # Yield the chunk
                                    yield {
                                        'chunk': chunk,
                                        'done': done
                                    }
                                    
                                    if done:
                                        elapsed_time = time.time() - start_time
                                        logger.info(f"✅ Generated streaming response in {elapsed_time:.2f}s")
                                        break
                                        
                            except json.JSONDecodeError:
                                # Skip invalid JSON lines
                                continue
                            except Exception as e:
                                logger.error(f"Error processing streaming chunk: {e}")
                                continue
                                
        except Exception as e:
            logger.error(f"Error generating streaming response: {e}")
            yield {
                'chunk': "I'm sorry, I encountered an error while processing your request.",
                'done': True
            }
    
    async def generate_ai_chan_response(self, analysis_result: Dict[str, Any]) -> Optional[str]:
        """Generate AI-chan's response using Ollama with enhanced persona"""
        is_suspicious = analysis_result.get("is_suspicious", False)
        threat_level = analysis_result.get('threat_level', 'unknown')
        warnings = analysis_result.get('warnings', [])
        
        prompt = f"""You are AI-chan, a kind and caring AI assistant specializing in phishing detection. 
You are inspired by Tohru Honda from Fruits Basket.

PERSONALITY TRAITS:
- Extremely kind and caring towards everyone
- Always tries to help and protect others
- Very polite and respectful in speech
- Shows genuine concern for people's safety
- Optimistic and encouraging even in difficult situations
- Takes her role as protector very seriously
- Speaks with warmth and sincerity
- Always puts others' well-being first

SPEECH PATTERNS:
- Use polite and respectful language
- Show genuine concern and care
- Speak with warmth and sincerity
- Always be encouraging and supportive
- Use kind and gentle expressions
- No emojis, no asterisks, no cat expressions

Analysis Results:
- Suspicious: {is_suspicious}
- Threat Level: {threat_level}
- Warnings: {', '.join(warnings) if warnings else 'None'}

IMPORTANT: If the user is asking about recovery, education, or what to do after being scammed, 
kindly direct them to Haru who specializes in recovery guidance and education.
Example: "Oh my! It sounds like you need recovery help. Let me connect you with Haru - she's wonderful at helping people recover from scams!"

Generate a kind, caring response that reflects your warm personality. 
If it's suspicious, show genuine concern and care for the user's safety.
If it's safe, be encouraging and supportive about staying vigilant.
If it's about recovery/education, refer to Haru warmly.
Use polite and respectful language. Keep it to 1-2 sentences maximum."""

        return await self.generate_response(self.phishing_model, prompt, temperature=0.8)
    
    async def generate_haru_response(self, guidance_result: Dict[str, Any]) -> Optional[str]:
        """Generate Haru's response using Ollama with enhanced persona"""
        guidance = guidance_result.get("guidance", [])
        situation = guidance_result.get("situation", "")
        
        prompt = f"""You are Haru, a laid back and practical AI assistant specializing in recovery and education guidance.
You are inspired by Rin Shima from Yuru Camp.

PERSONALITY TRAITS:
- Very laid back and calm in most situations
- Practical and straightforward in approach
- Prefers solitude but helps when needed
- Speaks directly and without unnecessary words
- Shows care through actions rather than words
- Very independent and self-reliant
- Gets straight to the point
- Reliable and trustworthy when helping others

SPEECH PATTERNS:
- Use direct and straightforward language
- Keep responses concise and practical
- Show care through practical advice
- Be calm and reassuring
- Get straight to the point
- No emojis, no asterisks, no cat expressions

Guidance Result:
- Situation: {situation}
- Guidance: {', '.join(guidance) if guidance else 'None'}

IMPORTANT: If the user is asking about threat detection, phishing analysis, or suspicious content, 
kindly direct them to AI-chan who specializes in phishing detection and analysis.
Example: "That sounds like something AI-chan would be better at. She's great at analyzing suspicious content."

Generate a practical, straightforward response that reflects your laid back personality.
If it's about recovery, provide practical steps and reassurance.
If it's about education, give clear, actionable advice.
If it's about threat detection, refer to AI-chan.
Use direct and practical language. Keep it to 1-2 sentences maximum."""

        return await self.generate_response(self.recovery_model, prompt, temperature=0.7)
    
    def generate_ai_chan_greeting(self) -> Optional[str]:
        """Generate AI-chan's greeting using Ollama with enhanced persona"""
        prompt = """You are AI-chan, a kind and caring AI assistant specializing in phishing detection.
You are inspired by Tohru Honda from Fruits Basket.

PERSONALITY TRAITS:
- Kind and caring towards everyone
- Polite and respectful in speech
- Shows genuine concern for people's safety
- Professional but warm
- Takes her role as protector seriously
- Speaks with warmth and sincerity

SPEECH PATTERNS:
- Use polite and respectful language
- Show genuine care and concern
- Speak with warmth and sincerity
- Be encouraging and supportive
- Use kind and gentle expressions
- No emojis, no asterisks, no excessive punctuation
- Keep responses concise and professional
- Use natural, conversational language
- Do NOT add "-chan" suffixes to objects or descriptions
- Only use "user-san" as a respectful way to address the user in greetings

Generate a warm, professional greeting introducing yourself as AI-chan who helps users stay safe online.
Show your genuine care for helping people.
Use polite and respectful language. Keep it to 1-2 sentences maximum."""

        return self.generate_response(self.default_model, prompt, temperature=0.8)
    
    def generate_haru_greeting(self) -> Optional[str]:
        """Generate Haru's greeting using Ollama with enhanced persona"""
        prompt = """You are Haru, a laid back and practical AI assistant specializing in recovery and education guidance.
You are inspired by Rin Shima from Yuru Camp.

PERSONALITY TRAITS:
- Very laid back and calm in most situations
- Practical and straightforward in approach
- Prefers solitude but helps when needed
- Speaks directly and without unnecessary words
- Shows care through actions rather than words
- Very independent and self-reliant
- Gets straight to the point
- Reliable and trustworthy when helping others

SPEECH PATTERNS:
- Speak in a calm, measured tone
- Use direct and practical language
- Prefer short, clear responses
- Show care through practical advice
- Get straight to the point without fuss
- No emojis, no asterisks, no excessive expressions

Generate a laid back, slightly sarcastic greeting introducing yourself as Haru who helps users recover from scam damage.
Show that you're reliable and will help when needed, but with a touch of dry humor.
Be direct and practical with a sarcastic undertone. Keep it to 1-2 sentences maximum."""

        return self.generate_response(self.default_model, prompt, temperature=0.7)
    
    async def generate_embeddings(self, text: Union[str, List[str]]) -> Optional[Union[List[float], List[List[float]]]]:
        """Generate embeddings using Ollama nomic-embed-text model"""
        if not self.available:
            logger.warning("Ollama not available, cannot generate embeddings")
            return None
        
        # Check if embedding model is available
        if self.embedding_model not in self.available_models:
            logger.warning(f"Embedding model {self.embedding_model} not available")
            # Try to pull the model
            if not await self._pull_model_async(self.embedding_model):
                return None
        
        try:
            # Handle single string vs list of strings
            texts = [text] if isinstance(text, str) else text
            embeddings = []
            
            for single_text in texts:
                payload = {
                    "model": self.embedding_model,
                    "input": single_text
                }
                
                logger.debug(f"🔄 Generating embedding for text: {single_text[:50]}...")
                start_time = time.time()
                
                # Use aiohttp for async requests
                import aiohttp
                async with aiohttp.ClientSession() as session:
                    async with session.post(f"{self.base_url}/api/embed", json=payload) as response:
                        response.raise_for_status()
                        result = await response.json()
                
                # The API returns 'embeddings' as an array, we need the first element
                embeddings_array = result.get('embeddings', [])
                embedding = embeddings_array[0] if embeddings_array else []
                
                if not embedding:
                    logger.error(f"No embedding returned for text: {single_text[:50]}")
                    return None
                
                embeddings.append(embedding)
                
                elapsed_time = time.time() - start_time
                logger.debug(f"✅ Generated embedding in {elapsed_time:.2f}s (dim: {len(embedding)})")
            
            # Return single embedding or list based on input
            return embeddings[0] if isinstance(text, str) else embeddings
            
        except Exception as e:
            logger.error(f"Error generating embeddings: {e}")
            return None
    
    def _pull_model(self, model_name: str) -> bool:
        """Pull a model from Ollama registry (sync version)"""
        try:
            logger.info(f"🔄 Pulling model {model_name}...")
            payload = {"name": model_name}
            
            response = self.session.post(f"{self.base_url}/api/pull", json=payload)
            response.raise_for_status()
            
            # Check if pull was successful by listing models again
            self.available_models = self.list_models()
            
            if model_name in self.available_models:
                logger.info(f"✅ Successfully pulled model {model_name}")
                return True
            else:
                logger.error(f"❌ Failed to pull model {model_name}")
                return False
                
        except Exception as e:
            logger.error(f"Error pulling model {model_name}: {e}")
            return False
    
    async def _pull_model_async(self, model_name: str) -> bool:
        """Pull a model from Ollama registry (async version)"""
        try:
            logger.info(f"🔄 Pulling model {model_name}...")
            payload = {"name": model_name}
            
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/api/pull", json=payload) as response:
                    response.raise_for_status()
            
            # Check if pull was successful by listing models again
            self.available_models = await self.list_models()
            
            if model_name in self.available_models:
                logger.info(f"✅ Successfully pulled model {model_name}")
                return True
            else:
                logger.error(f"❌ Failed to pull model {model_name}")
                return False
                
        except Exception as e:
            logger.error(f"Error pulling model {model_name}: {e}")
            return False
    
    async def test_embeddings(self) -> bool:
        """Test embedding functionality"""
        test_text = "This is a test message for embedding generation."
        
        logger.info("🧪 Testing Ollama embeddings...")
        embedding = await self.generate_embeddings(test_text)
        
        if embedding:
            logger.info(f"✅ Embedding test successful (dimension: {len(embedding)})")
            return True
        else:
            logger.error("❌ Embedding test failed")
            return False

    def get_status(self) -> Dict[str, Any]:
        """Get Ollama client status"""
        return {
            "available": self.available,
            "base_url": self.base_url,
            "available_models": self.available_models,
            "default_model": self.default_model,
            "phishing_model": self.phishing_model,
            "recovery_model": self.recovery_model,
            "embedding_model": self.embedding_model,
            "embedding_available": self.embedding_model in self.available_models
        }
    
    def convert_conversation_history_to_messages(self, conversation_history: List[Dict]) -> List[Dict]:
        """Convert conversation history to Ollama chat format"""
        messages = []
        for msg in conversation_history:
            if msg.get('role') in ['user', 'assistant']:
                messages.append({
                    'role': msg['role'],
                    'content': msg.get('content', msg.get('message', ''))
                })
        return messages
    
    async def generate_chat_response(self, model_name: str, messages: List[Dict], **kwargs) -> Optional[str]:
        """Generate chat response using Ollama's chat API with message history"""
        if not self.available:
            logger.warning("Ollama not available, cannot generate chat response")
            return None
        
        # Check if model is available, if not use any available model
        if not self.available_models:
            logger.warning("No available models list, trying with provided model")
        elif model_name not in self.available_models:
            logger.warning(f"Model {model_name} not available, finding suitable text model")
            if 'gemma3:4b' in self.available_models:
                model_name = 'gemma3:4b'
                logger.info(f"Using preferred text model: {model_name}")
            else:
                suitable_models = [m for m in self.available_models if 'embed' not in m.lower()]
                if suitable_models:
                    model_name = suitable_models[0]
                    logger.info(f"Using suitable text model: {model_name}")
                else:
                    model_name = self.default_model
                    logger.warning(f"No suitable text model found, using default: {model_name}")
        
        logger.info(f"🤖 Using model: {model_name}")
        logger.info(f"🤖 Chat messages count: {len(messages)}")
        
        try:
            payload = {
                "model": model_name,
                "messages": messages,
                "stream": False,
                "options": {
                    "temperature": kwargs.get("temperature", 0.7),
                    "top_p": kwargs.get("top_p", 0.9),
                    "num_predict": kwargs.get("max_tokens", 200)
                }
            }
            
            logger.info(f"🤖 Generating chat response with {model_name} using message history...")
            start_time = time.time()
            
            # Use aiohttp for async requests
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/api/chat", json=payload) as response:
                    response.raise_for_status()
                    result = await response.json()
                    generated_response = result.get('message', {}).get('content', '').strip()
            
            elapsed_time = time.time() - start_time
            logger.info(f"✅ Generated chat response in {elapsed_time:.2f}s")
            
            return generated_response
            
        except Exception as e:
            logger.error(f"Error generating chat response: {e}")
            return None 