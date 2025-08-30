#!/usr/bin/env python3
"""
PhishGuard AI Chatbot - Main Application
AI chatbot with phishing detection and guidance featuring AI-chan and Haru
"""

import uvicorn
from modules.api.routes import app
from modules.utils.config import Config

def main():
    """Main application entry point"""
    config = Config()
    
    print("🎌 PhishGuard AI Chatbot - Phishing Detection & Guidance")
    print("=" * 70)
    print("🤖 AI-chan: Phishing detection, chat, and image analysis")
    print("😴 Haru: Recovery guide, educational content, and image analysis")
    print("🧠 RAG system for knowledge retrieval")
    print("🔒 Privacy-first design with GDPR compliance")
    print("=" * 70)
    print(f"🌐 Starting server on http://localhost:{config.PORT}")
    print(f"📚 API docs: http://localhost:{config.PORT}/docs")
    print(f"🔒 Privacy notice: http://localhost:{config.PORT}/privacy")
    print("=" * 70)
    
    uvicorn.run(
        "main:app",
        host=config.HOST,
        port=config.PORT,
        reload=config.DEBUG,
        log_level="info"
    )

if __name__ == "__main__":
    main() 