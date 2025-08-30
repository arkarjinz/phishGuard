#!/usr/bin/env python3
"""
Japanese TTS Integration Module
Integrates Japanese Parler-TTS Mini for voice synthesis in the anime AI system
"""

import os
import sys
import logging
import tempfile
import torch
import soundfile as sf
from pathlib import Path
from typing import Optional, Dict, Any, List
import asyncio
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)

class JapaneseTTSIntegration:
    """Japanese TTS integration using Parler-TTS Mini"""
    
    def __init__(self):
        self.model = None
        self.prompt_tokenizer = None
        self.description_tokenizer = None
        self.device = "cuda:0" if torch.cuda.is_available() else "cpu"
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.is_initialized = False
        
        # Voice descriptions for different characters (Haru with Yuki Nagato style)
        self.voice_descriptions = {
            "ai_chan": "A female speaker with a cheerful and energetic voice, speaking at a moderate pace with clear pronunciation in a well-lit environment, resulting in a bright and engaging audio recording.",
            "haru": "A female speaker with a low, monotone voice, speaking slowly and clearly with minimal emotional variation, delivering words in a calm and methodical manner, creating a soothing but emotionless audio experience like Yuki Nagato.",
            "jsut": "JSUT speaks with an expressive and animated tone in an excellent recording, with a very close-sounding proximity that suggests a private and intimate setting, and delivers her words at a rapid pace.",
            "random": "A female speaker with a slightly high-pitched voice delivers her words at a moderate speed with a quite monotone tone in a confined environment, resulting in a quite clear audio recording."
        }
    
    async def initialize(self) -> bool:
        """Initialize the TTS model asynchronously"""
        try:
            logger.info("🎤 Initializing Japanese TTS model...")
            
            # Run initialization in thread pool to avoid blocking
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(self.executor, self._initialize_model)
            
            self.is_initialized = True
            logger.info("✅ Japanese TTS model initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"❌ Failed to initialize Japanese TTS: {e}")
            return False
    
    def _initialize_model(self):
        """Initialize the TTS model (runs in thread pool)"""
        try:
            from parler_tts import ParlerTTSForConditionalGeneration
            from transformers import AutoTokenizer
            from rubyinserter import add_ruby
            
            # Import successful, store for later use
            self._ParlerTTSForConditionalGeneration = ParlerTTSForConditionalGeneration
            self._AutoTokenizer = AutoTokenizer
            self._add_ruby = add_ruby
            
            # Load model and tokenizers
            self.model = self._ParlerTTSForConditionalGeneration.from_pretrained(
                "2121-8/japanese-parler-tts-mini"
            ).to(self.device)
            
            self.prompt_tokenizer = self._AutoTokenizer.from_pretrained(
                "2121-8/japanese-parler-tts-mini", 
                subfolder="prompt_tokenizer"
            )
            
            self.description_tokenizer = self._AutoTokenizer.from_pretrained(
                "2121-8/japanese-parler-tts-mini", 
                subfolder="description_tokenizer"
            )
            
            logger.info(f"✅ TTS model loaded on device: {self.device}")
            
        except ImportError as e:
            logger.error(f"❌ Required TTS dependencies not installed: {e}")
            logger.info("📦 Install with: pip install git+https://github.com/huggingface/parler-tts.git git+https://github.com/getuka/RubyInserter.git")
            raise
        except Exception as e:
            logger.error(f"❌ Error loading TTS model: {e}")
            raise
    
    async def generate_speech(self, text: str, voice_type: str = "ai_chan", 
                            output_path: Optional[str] = None) -> Optional[str]:
        """Generate speech from Japanese text"""
        if not self.is_initialized:
            logger.error("❌ TTS not initialized")
            return None
        
        try:
            # Get voice description
            description = self.voice_descriptions.get(voice_type, self.voice_descriptions["random"])
            
            # Generate speech in thread pool
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                self.executor, 
                self._generate_speech_sync, 
                text, 
                description, 
                output_path
            )
            
            return result
            
        except Exception as e:
            logger.error(f"❌ Error generating speech: {e}")
            return None
    
    def _generate_speech_sync(self, text: str, description: str, 
                            output_path: Optional[str] = None) -> Optional[str]:
        """Generate speech synchronously (runs in thread pool)"""
        try:
            # Add ruby annotations to text
            prompt = self._add_ruby(text)
            
            # Tokenize inputs
            input_ids = self.description_tokenizer(description, return_tensors="pt").input_ids.to(self.device)
            prompt_input_ids = self.prompt_tokenizer(prompt, return_tensors="pt").input_ids.to(self.device)
            
            # Generate audio
            generation = self.model.generate(input_ids=input_ids, prompt_input_ids=prompt_input_ids)
            audio_arr = generation.cpu().numpy().squeeze()
            
            # Save to file
            if output_path is None:
                output_path = f"voice_files/tts_output_{int(torch.rand(1).item() * 1000000)}.wav"
            
            # Ensure directory exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            # Save audio
            sf.write(output_path, audio_arr, self.model.config.sampling_rate)
            
            logger.info(f"✅ Speech generated: {output_path}")
            return output_path
            
        except Exception as e:
            logger.error(f"❌ Error in speech generation: {e}")
            return None
    
    async def generate_ai_chan_greeting(self) -> Optional[str]:
        """Generate AI-chan's greeting speech"""
        greeting_text = "こんにちは！私はAI-chanです。フィッシングリンクの検出をお手伝いします。URLを送ってくださいね！"
        return await self.generate_speech(greeting_text, "ai_chan")
    
    async def generate_haru_greeting(self) -> Optional[str]:
        """Generate Haru's greeting speech"""
        greeting_text = "こんにちは、私はHaruです。もしフィッシング被害に遭われた場合は、私が復旧のお手伝いをさせていただきます。"
        return await self.generate_speech(greeting_text, "haru")
    
    async def generate_analysis_result(self, is_safe: bool, confidence: float, 
                                     threat_details: Optional[str] = None) -> Optional[str]:
        """Generate speech for analysis results"""
        if is_safe:
            text = f"このURLは安全です。信頼度は{confidence:.1f}パーセントです。安心してアクセスできます。"
        else:
            text = f"警告！このURLは危険です。信頼度は{confidence:.1f}パーセントです。アクセスしないでください。"
            if threat_details:
                text += f" 詳細: {threat_details}"
        
        return await self.generate_speech(text, "ai_chan")
    
    async def generate_recovery_advice(self, advice: str) -> Optional[str]:
        """Generate speech for recovery advice"""
        text = f"復旧のアドバイスです。{advice}"
        return await self.generate_speech(text, "haru")
    
    def get_available_voices(self) -> List[str]:
        """Get list of available voice types"""
        return list(self.voice_descriptions.keys())
    
    def add_custom_voice(self, voice_name: str, description: str):
        """Add a custom voice description"""
        self.voice_descriptions[voice_name] = description
        logger.info(f"✅ Added custom voice: {voice_name}")
    
    async def cleanup(self):
        """Clean up resources"""
        if self.executor:
            self.executor.shutdown(wait=True)
        logger.info("✅ TTS integration cleaned up")

# Global TTS instance
tts_integration: Optional[JapaneseTTSIntegration] = None

async def get_tts_integration() -> Optional[JapaneseTTSIntegration]:
    """Get the global TTS integration instance"""
    global tts_integration
    if tts_integration is None:
        tts_integration = JapaneseTTSIntegration()
        await tts_integration.initialize()
    return tts_integration 