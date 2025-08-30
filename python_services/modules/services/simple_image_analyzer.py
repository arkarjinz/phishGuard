"""
Simple Image Analyzer using Ollama Vision
Uses Ollama's built-in vision models for reliable image analysis
"""

import logging
import base64
import tempfile
import os
import time
from typing import Dict, Any, Optional
import aiohttp
import json

logger = logging.getLogger(__name__)

class SimpleImageAnalyzer:
    """Simple image analysis using Ollama vision models"""
    
    def __init__(self, ollama_base_url: str = "http://localhost:11434"):
        self.base_url = ollama_base_url
        self.vision_models = [
           
            "gemma3:4b",          # Gemma3 vision model
           
        ]
        self.available_vision_model = None
        self._check_vision_models()
    
    def _check_vision_models(self):
        """Check which vision models are available"""
        try:
            import requests
            response = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if response.status_code == 200:
                models = response.json().get('models', [])
                model_names = [model['name'] for model in models]
                
                for vision_model in self.vision_models:
                    if vision_model in model_names:
                        self.available_vision_model = vision_model
                        logger.info(f"✅ Found available vision model: {vision_model}")
                        return
                
                logger.warning("⚠️ No vision models found. Available models: " + ", ".join(model_names))
            else:
                logger.error(f"❌ Failed to get models from Ollama: {response.status_code}")
        except Exception as e:
            logger.error(f"❌ Error checking vision models: {e}")
    
    async def analyze_image(self, image_data: str, context: str = "") -> Dict[str, Any]:
        """
        Analyze image using Ollama vision model
        Args:
            image_data: Base64 encoded image data
            context: Additional context for analysis
        Returns:
            Analysis results
        """
        start_time = time.time()
        
        if not self.available_vision_model:
            return {
                "is_suspicious": False,
                "confidence": 0.0,
                "analysis_details": {
                    "error": "No vision model available",
                    "available_models": self.vision_models
                },
                "ai_chan_response": "I'm sorry, but I don't have access to image analysis capabilities right now. Please try again later or contact support.",
                "using_ollama": False,
                "analysis_time": time.time() - start_time
            }
        
        try:
            # Handle base64 image data
            if image_data.startswith('data:image'):
                image_data = image_data.split(',')[1]
            
            # Decode base64
            try:
                image_bytes = base64.b64decode(image_data)
            except Exception as e:
                logger.error(f"Failed to decode base64 image: {e}")
                return {
                    "is_suspicious": True,
                    "confidence": 0.0,
                    "analysis_details": {"error": "Invalid image data"},
                    "ai_chan_response": "I couldn't process that image. Please make sure it's a valid image file.",
                    "using_ollama": False,
                    "analysis_time": time.time() - start_time
                }
            
            # Create temporary file
            with tempfile.NamedTemporaryFile(delete=False, suffix='.png') as temp_file:
                temp_file.write(image_bytes)
                temp_file_path = temp_file.name
            
            try:
                # Analyze with Ollama vision
                vision_result = await self._analyze_with_ollama_vision(temp_file_path, context)
                
                # Determine if image is suspicious based on vision analysis
                is_suspicious, confidence = self._evaluate_suspicious_content(vision_result)
                
                # Generate AI-chan response
                ai_chan_response = self._generate_ai_chan_response(vision_result, is_suspicious, confidence)
                
                return {
                    "is_suspicious": is_suspicious,
                    "confidence": confidence,
                    "analysis_details": {
                        "vision_analysis": vision_result,
                        "vision_model": self.available_vision_model,
                        "analysis_method": "ollama_vision"
                    },
                    "ai_chan_response": ai_chan_response,
                    "using_ollama": True,
                    "analysis_time": time.time() - start_time
                }
                
            finally:
                # Clean up temporary file
                if os.path.exists(temp_file_path):
                    os.unlink(temp_file_path)
                    
        except Exception as e:
            logger.error(f"Image analysis failed: {e}")
            return {
                "is_suspicious": False,
                "confidence": 0.0,
                "analysis_details": {"error": str(e)},
                "ai_chan_response": "I encountered an error while analyzing the image. Please try again.",
                "using_ollama": False,
                "analysis_time": time.time() - start_time
            }
    
    async def _analyze_with_ollama_vision(self, image_path: str, context: str = "") -> str:
        """Analyze image using Ollama vision model"""
        try:
            # Read image file and encode to base64
            with open(image_path, 'rb') as image_file:
                image_base64 = base64.b64encode(image_file.read()).decode('utf-8')
            
            # Create prompt for security analysis
            prompt = f"""Analyze this image for potential security threats, phishing attempts, or suspicious content. 

Context: {context if context else "General security analysis"}

Please describe:
1. What you see in the image
2. Any suspicious elements (fake login forms, urgent warnings, suspicious URLs, etc.)
3. Potential security risks
4. Whether this appears to be a phishing attempt or legitimate content

Focus on security threats and be thorough in your analysis."""

            # Prepare request payload using the correct /api/chat format
            payload = {
                "model": self.available_vision_model,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt,
                        "images": [image_base64]
                    }
                ],
                "stream": False,
                "options": {
                    "temperature": 0.3,  # Lower temperature for more consistent analysis
                    "top_p": 0.9,
                    "max_tokens": 500
                }
            }
            
            logger.info(f"🤖 Analyzing image with {self.available_vision_model}...")
            
            # Make request to Ollama using /api/chat endpoint
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.base_url}/api/chat",
                    json=payload,
                    timeout=60
                ) as response:
                    if response.status == 200:
                        result = await response.json()
                        vision_analysis = result.get('message', {}).get('content', '')
                        logger.info("✅ Vision analysis completed")
                        return vision_analysis
                    else:
                        error_text = await response.text()
                        logger.error(f"❌ Vision analysis failed: {response.status} - {error_text}")
                        return f"Error: Vision analysis failed with status {response.status}"
                        
        except Exception as e:
            logger.error(f"❌ Vision analysis error: {e}")
            return f"Error: {str(e)}"
    
    def _evaluate_suspicious_content(self, vision_analysis: str) -> tuple[bool, float]:
        """Evaluate if the image contains suspicious content based on vision analysis"""
        if not vision_analysis or "Error:" in vision_analysis:
            return False, 0.0
        
        # Convert to lowercase for easier matching
        analysis_lower = vision_analysis.lower()
        
        # Suspicious indicators
        suspicious_indicators = [
            "phishing", "fake", "suspicious", "malicious", "scam", "fraud",
            "login form", "password", "credit card", "bank account", "social security",
            "urgent", "action required", "verify", "secure", "account suspended",
            "unusual activity", "suspicious link", "fake website", "spoof",
            "malware", "virus", "threat", "dangerous", "warning"
        ]
        
        # Count suspicious indicators
        suspicious_count = sum(1 for indicator in suspicious_indicators if indicator in analysis_lower)
        
        # Calculate confidence based on suspicious indicators
        if suspicious_count >= 3:
            return True, min(0.9, 0.3 + (suspicious_count * 0.1))
        elif suspicious_count >= 1:
            return True, min(0.7, 0.2 + (suspicious_count * 0.1))
        else:
            return False, 0.3  # Low confidence for safe content
    
    def _generate_ai_chan_response(self, vision_analysis: str, is_suspicious: bool, confidence: float) -> str:
        """Generate AI-chan's response based on vision analysis"""
        if "Error:" in vision_analysis:
            return "I'm sorry, but I couldn't analyze that image properly. Please try again with a different image."
        
        if is_suspicious:
            if confidence >= 0.7:
                return f"I've analyzed this image and found it to be suspicious with {confidence:.0%} confidence. The image appears to contain potential security threats. Please be very careful and do not interact with any suspicious elements you see."
            else:
                return f"I've analyzed this image and found some concerning elements with {confidence:.0%} confidence. While not definitively malicious, I recommend being cautious. Please verify the source and be careful with any links or forms."
        else:
            return f"I've analyzed this image and it appears to be safe with {confidence:.0%} confidence. However, always remain vigilant and verify the source of any content before taking action." 