#!/usr/bin/env python3
"""
Install vision models for image analysis
"""

import subprocess
import logging
import requests
import json

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def check_ollama_available():
    """Check if Ollama is running"""
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=5)
        if response.status_code == 200:
            logger.info("✅ Ollama is running")
            return True
        else:
            logger.error("❌ Ollama returned error status")
            return False
    except Exception as e:
        logger.error(f"❌ Ollama not available: {e}")
        return False

def get_available_models():
    """Get list of available models"""
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=10)
        if response.status_code == 200:
            models = response.json().get('models', [])
            return [model['name'] for model in models]
        else:
            logger.error("❌ Failed to get models")
            return []
    except Exception as e:
        logger.error(f"❌ Error getting models: {e}")
        return []

def install_model(model_name):
    """Install a model using ollama pull"""
    try:
        logger.info(f"📥 Installing {model_name}...")
        result = subprocess.run(
            ['ollama', 'pull', model_name],
            capture_output=True,
            text=True,
            timeout=300  # 5 minutes timeout
        )
        
        if result.returncode == 0:
            logger.info(f"✅ Successfully installed {model_name}")
            return True
        else:
            logger.error(f"❌ Failed to install {model_name}: {result.stderr}")
            return False
    except subprocess.TimeoutExpired:
        logger.error(f"❌ Timeout installing {model_name}")
        return False
    except Exception as e:
        logger.error(f"❌ Error installing {model_name}: {e}")
        return False

def main():
    """Main installation function"""
    logger.info("🚀 Installing vision models for image analysis...")
    
    # Check if Ollama is available
    if not check_ollama_available():
        logger.error("❌ Ollama is not running. Please start Ollama first.")
        logger.info("💡 To start Ollama: ollama serve")
        return
    
    # Get available models
    available_models = get_available_models()
    logger.info(f"📋 Currently available models: {available_models}")
    
    # Vision models to install (in order of preference)
    vision_models = [
        "llava:7b",           # LLaVA model (smaller, faster)
        "llava:13b",          # LLaVA model (larger, more accurate)
        "llama3.2-vision:11b", # Llama3.2 vision model
        "gemma3:4b",          # Gemma3 vision model
        "llava:latest"        # Latest LLaVA
    ]
    
    # Check which vision models are already installed
    installed_vision_models = []
    for model in vision_models:
        if model in available_models:
            installed_vision_models.append(model)
            logger.info(f"✅ {model} is already installed")
    
    if installed_vision_models:
        logger.info(f"🎉 Vision models already available: {installed_vision_models}")
        logger.info("💡 You can now use image analysis features!")
        return
    
    # Install the first available vision model
    logger.info("📥 No vision models found. Installing...")
    
    for model in vision_models:
        logger.info(f"🔄 Trying to install {model}...")
        if install_model(model):
            logger.info(f"🎉 Successfully installed {model}")
            logger.info("💡 You can now use image analysis features!")
            return
        else:
            logger.warning(f"⚠️ Failed to install {model}, trying next...")
    
    logger.error("❌ Failed to install any vision models")
    logger.info("💡 Manual installation commands:")
    for model in vision_models:
        logger.info(f"  ollama pull {model}")

if __name__ == "__main__":
    main() 