#!/usr/bin/env python3
"""
Setup script for Ollama RAG embeddings
Helps users set up the nomic-embed-text model and test the system
"""

import asyncio
import logging
import sys
import subprocess
from pathlib import Path

# Add the project root to the path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from modules.services.ollama_client import OllamaClient

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def check_ollama_installed():
    """Check if Ollama is installed"""
    try:
        result = subprocess.run(['ollama', '--version'], capture_output=True, text=True)
        if result.returncode == 0:
            logger.info(f"✅ Ollama is installed: {result.stdout.strip()}")
            return True
        else:
            logger.error("❌ Ollama is not installed")
            return False
    except FileNotFoundError:
        logger.error("❌ Ollama is not installed")
        return False

def start_ollama_service():
    """Start Ollama service"""
    try:
        logger.info("🚀 Starting Ollama service...")
        subprocess.Popen(['ollama', 'serve'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        logger.info("✅ Ollama service started")
        return True
    except Exception as e:
        logger.error(f"❌ Failed to start Ollama service: {e}")
        return False

async def setup_embedding_model():
    """Set up the nomic-embed-text model"""
    logger.info("📦 Setting up nomic-embed-text embedding model...")
    
    ollama_client = OllamaClient()
    
    # Wait for Ollama to be available
    for i in range(10):
        if ollama_client.available:
            break
        logger.info(f"⏳ Waiting for Ollama to be available... ({i+1}/10)")
        await asyncio.sleep(2)
        ollama_client = OllamaClient()  # Refresh the client
    
    if not ollama_client.available:
        logger.error("❌ Ollama is not available after waiting")
        return False
    
    # Check if model is already available
    if "nomic-embed-text" in ollama_client.available_models:
        logger.info("✅ nomic-embed-text model is already available")
        return True
    
    # Pull the model
    logger.info("📥 Pulling nomic-embed-text model (this may take a while)...")
    success = ollama_client._pull_model("nomic-embed-text")
    
    if success:
        logger.info("✅ nomic-embed-text model pulled successfully")
        return True
    else:
        logger.error("❌ Failed to pull nomic-embed-text model")
        return False

async def test_setup():
    """Test the complete setup"""
    logger.info("🧪 Testing Ollama embedding setup...")
    
    ollama_client = OllamaClient()
    
    if not ollama_client.available:
        logger.error("❌ Ollama is not available")
        return False
    
    # Test embedding generation
    test_success = ollama_client.test_embeddings()
    
    if test_success:
        logger.info("✅ Ollama embedding test passed")
        return True
    else:
        logger.error("❌ Ollama embedding test failed")
        return False

def print_installation_instructions():
    """Print installation instructions for Ollama"""
    logger.info("\n📋 Ollama Installation Instructions:")
    logger.info("="*50)
    
    logger.info("\n🖥️  For Linux/macOS:")
    logger.info("curl -fsSL https://ollama.com/install.sh | sh")
    
    logger.info("\n🪟 For Windows:")
    logger.info("Download from: https://ollama.com/download/windows")
    
    logger.info("\n🐳 For Docker:")
    logger.info("docker run -d -v ollama:/root/.ollama -p 11434:11434 --name ollama ollama/ollama")
    
    logger.info("\n📖 After installation, run:")
    logger.info("ollama serve")
    logger.info("python setup_ollama_embeddings.py")

async def main():
    """Main setup function"""
    logger.info("🚀 Setting up Ollama RAG embeddings for PhishGuard...")
    logger.info("="*60)
    
    # Check if Ollama is installed
    if not check_ollama_installed():
        print_installation_instructions()
        sys.exit(1)
    
    # Start Ollama service
    start_ollama_service()
    
    # Wait a moment for service to start
    await asyncio.sleep(3)
    
    # Set up embedding model
    model_setup_success = await setup_embedding_model()
    
    if not model_setup_success:
        logger.error("❌ Failed to set up embedding model")
        sys.exit(1)
    
    # Test the setup
    test_success = await test_setup()
    
    if test_success:
        logger.info("\n🎉 Setup completed successfully!")
        logger.info("="*40)
        logger.info("✅ Ollama is running")
        logger.info("✅ nomic-embed-text model is available")
        logger.info("✅ Embedding generation is working")
        logger.info("\n📋 Next steps:")
        logger.info("1. Run: python test_ollama_rag_embeddings.py")
        logger.info("2. Start your PhishGuard application")
        logger.info("3. The RAG service will now use Ollama embeddings!")
    else:
        logger.error("\n💥 Setup failed!")
        logger.error("Please check the logs above and ensure Ollama is properly installed and running.")
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())
