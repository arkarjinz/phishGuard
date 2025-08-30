#!/usr/bin/env python3
"""
Fix ChromaDB collection dimension mismatch
"""

import asyncio
import sys
import os

# Add the project root to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

async def fix_rag_collection():
    """Fix the ChromaDB collection dimension mismatch"""
    try:
        from modules.services.ollama_client import OllamaClient
        from modules.services.rag_service import RAGService
        from modules.utils.config import Config
        import chromadb
        from chromadb.config import Settings
        
        print("🔧 Fixing ChromaDB collection dimension mismatch...")
        
        # Create config and clients
        config = Config()
        ollama_client = OllamaClient(config=config)
        
        # Initialize Ollama client
        await ollama_client.initialize()
        
        print(f"Available models: {ollama_client.available_models}")
        print(f"Default model (for chat): {ollama_client.default_model}")
        print(f"Embedding model (for RAG): {ollama_client.embedding_model}")
        
        # Test embedding dimension
        print(f"\n🧪 Testing embedding dimension...")
        test_text = "This is a test document."
        
        import aiohttp
        async with aiohttp.ClientSession() as session:
            payload = {
                "model": "nomic-embed-text:latest",
                "input": test_text
            }
            
            async with session.post("http://localhost:11434/api/embed", json=payload) as response:
                if response.status == 200:
                    result = await response.json()
                    embeddings_array = result.get('embeddings', [])
                    embedding = embeddings_array[0] if embeddings_array else []
                    print(f"✅ Embedding dimension: {len(embedding)}")
                else:
                    print(f"❌ Failed to get embedding")
                    return
        
        # Clear existing collection and recreate
        print(f"\n🗑️ Clearing existing ChromaDB collection...")
        db_path = os.path.join(os.getcwd(), "chroma_db")
        chroma_client = chromadb.PersistentClient(
            path=db_path,
            settings=Settings(
                anonymized_telemetry=False,
                allow_reset=True
            )
        )
        
        collection_name = "phishguard_knowledge"
        
        # Delete existing collection if it exists
        try:
            chroma_client.delete_collection(collection_name)
            print(f"✅ Deleted existing collection: {collection_name}")
        except:
            print(f"ℹ️ Collection {collection_name} didn't exist")
        
        # Create new collection
        collection = chroma_client.create_collection(
            name=collection_name,
            metadata={"description": "PhishGuard knowledge base"}
        )
        print(f"✅ Created new collection: {collection_name}")
        
        # Test RAG service with new collection
        print(f"\n📚 Testing RAG service with new collection...")
        rag_service = RAGService(ollama_client, config)
        
        # Add test documents
        test_docs = [
            "Phishing attacks are fraudulent attempts to steal sensitive information.",
            "Spear phishing targets specific individuals or organizations.",
            "Whaling attacks target high-level executives and CEOs.",
            "Vishing is voice phishing using phone calls.",
            "Smishing is SMS phishing using text messages."
        ]
        
        for i, doc in enumerate(test_docs):
            print(f"Adding document {i+1}: {doc[:50]}...")
            doc_id = await rag_service.add_document(
                doc, 
                metadata={"source": f"test_doc_{i+1}", "type": "phishing_info"}
            )
            print(f"✅ Added with ID: {doc_id}")
        
        # Test search
        print(f"\n🔍 Testing search...")
        search_results = await rag_service.search("phishing attacks", n_results=3)
        print(f"Found {len(search_results)} results")
        
        for i, result in enumerate(search_results):
            print(f"  Result {i+1}: {result['content']}")
        
        # Test RAG response
        if search_results:
            print(f"\n💬 Testing RAG response...")
            response = await rag_service.generate_rag_response(
                "What are the different types of phishing?", 
                search_results
            )
            print(f"RAG Response: {response}")
        
        print(f"\n🎉 RAG collection fixed and working!")
        print(f"✅ Embeddings using: {ollama_client.embedding_model} (768 dimensions)")
        print(f"✅ Chat using: {ollama_client.default_model}")
        
    except Exception as e:
        print(f"❌ Fix failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(fix_rag_collection()) 