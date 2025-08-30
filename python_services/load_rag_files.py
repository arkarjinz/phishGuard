#!/usr/bin/env python3
"""
Load RAG files into the knowledge base
Run this script to add your documents to the RAG system
"""

import asyncio
import sys
import os
from pathlib import Path

# Add the project root to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

async def load_rag_files():
    """Load RAG files from the knowledge base directories"""
    try:
        from modules.services.ollama_client import OllamaClient
        from modules.services.rag_service import RAGService
        from modules.utils.config import Config
        
        print("📚 Loading RAG files into knowledge base...")
        
        # Create config and clients
        config = Config()
        ollama_client = OllamaClient(config=config)
        
        # Initialize Ollama client
        await ollama_client.initialize()
        
        # Create RAG service
        rag_service = RAGService(ollama_client, config)
        
        # Define directories to scan
        directories = [
            "data/knowledge_base/phishing_docs",
            "data/knowledge_base/security_guides", 
            "data/knowledge_base/threat_intelligence",
            "datasets/phishing_urls",
            "datasets/phishing_emails",
            "datasets/phishing_techniques",
            "datasets/threat_intelligence",
            "datasets/industry_specific",
            "datasets/user_reports"
        ]
        
        total_loaded = 0
        
        for directory in directories:
            if os.path.exists(directory):
                print(f"\n📁 Scanning directory: {directory}")
                try:
                    loaded_docs = await rag_service.add_documents_from_directory(directory)
                    total_loaded += len(loaded_docs)
                    print(f"✅ Loaded {len(loaded_docs)} documents from {directory}")
                except Exception as e:
                    print(f"❌ Error loading from {directory}: {e}")
            else:
                print(f"ℹ️ Directory not found: {directory}")
        
        # Get collection stats
        stats = rag_service.get_collection_stats()
        print(f"\n📊 Knowledge Base Statistics:")
        print(f"   Total chunks: {stats.get('total_chunks', 0)}")
        print(f"   Total documents: {stats.get('total_documents', 0)}")
        print(f"   Embedding model: {stats.get('embedding_model', 'Unknown')}")
        
        print(f"\n✅ Successfully loaded {total_loaded} documents into RAG knowledge base!")
        
    except Exception as e:
        print(f"❌ Error loading RAG files: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(load_rag_files()) 