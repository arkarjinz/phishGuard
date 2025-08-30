"""
RAG (Retrieval Augmented Generation) Service
Uses Ollama embeddings for semantic search and retrieval
"""

import asyncio
import logging
import os
import json
from typing import List, Dict, Any, Optional
from datetime import datetime
import hashlib
from pathlib import Path

# Import ChromaDB for vector storage
try:
    import chromadb
    from chromadb.config import Settings
    CHROMA_AVAILABLE = True
except ImportError:
    CHROMA_AVAILABLE = False
    logging.warning("ChromaDB not available, RAG features will be limited")

logger = logging.getLogger(__name__)

class RAGService:
    """RAG Service using Ollama embeddings and ChromaDB"""
    
    def __init__(self, ollama_client, config=None):
        self.ollama_client = ollama_client
        self.config = config
        
        # Use embedding model from config or default
        if config and hasattr(config, 'OLLAMA_EMBEDDING_MODEL'):
            self.embedding_model = config.OLLAMA_EMBEDDING_MODEL
        else:
            self.embedding_model = "nomic-embed-text:latest"  # Default embedding model
            
        self.chunk_size = 1000  # Characters per chunk
        self.chunk_overlap = 200  # Overlap between chunks
        
        # Initialize ChromaDB
        self.chroma_client = None
        self.collection = None
        self._initialize_chroma()
        
        # Document cache
        self.document_cache = {}
        
    def _initialize_chroma(self):
        """Initialize ChromaDB client and collection"""
        if not CHROMA_AVAILABLE:
            logger.warning("ChromaDB not available, RAG features disabled")
            return
            
        try:
            # Create ChromaDB client with persistent storage
            db_path = os.path.join(os.getcwd(), "chroma_db")
            self.chroma_client = chromadb.PersistentClient(
                path=db_path,
                settings=Settings(
                    anonymized_telemetry=False,
                    allow_reset=True
                )
            )
            
            # Get or create collection
            collection_name = "phishguard_knowledge"
            try:
                self.collection = self.chroma_client.get_collection(collection_name)
                logger.info(f"✅ Loaded existing ChromaDB collection: {collection_name}")
            except:
                self.collection = self.chroma_client.create_collection(
                    name=collection_name,
                    metadata={"description": "PhishGuard knowledge base"}
                )
                logger.info(f"✅ Created new ChromaDB collection: {collection_name}")
                
        except Exception as e:
            logger.error(f"❌ Failed to initialize ChromaDB: {e}")
            self.chroma_client = None
            self.collection = None
    
    async def add_document(self, content: str, metadata: Dict[str, Any] = None, doc_id: str = None) -> str:
        """Add a document to the knowledge base"""
        try:
            if not self.collection:
                raise Exception("ChromaDB collection not available")
            
            # Generate document ID if not provided
            if not doc_id:
                doc_id = hashlib.md5(content.encode()).hexdigest()
            
            # Chunk the document
            chunks = self._chunk_text(content)
            
            # Generate embeddings for each chunk
            embeddings = []
            chunk_metadatas = []
            chunk_ids = []
            
            for i, chunk in enumerate(chunks):
                chunk_id = f"{doc_id}_chunk_{i}"
                chunk_metadata = {
                    "doc_id": doc_id,
                    "chunk_index": i,
                    "total_chunks": len(chunks),
                    "timestamp": datetime.now().isoformat(),
                    **(metadata or {})
                }
                
                # Generate embedding
                embedding = await self._generate_embedding(chunk)
                if embedding:
                    embeddings.append(embedding)
                    chunk_metadatas.append(chunk_metadata)
                    chunk_ids.append(chunk_id)
            
            # Add to ChromaDB
            if embeddings:
                self.collection.add(
                    embeddings=embeddings,
                    documents=chunks,
                    metadatas=chunk_metadatas,
                    ids=chunk_ids
                )
                
                # Cache document info
                self.document_cache[doc_id] = {
                    "chunks": len(chunks),
                    "metadata": metadata or {},
                    "added_at": datetime.now().isoformat()
                }
                
                logger.info(f"✅ Added document {doc_id} with {len(chunks)} chunks")
                return doc_id
            else:
                raise Exception("Failed to generate embeddings")
                
        except Exception as e:
            logger.error(f"❌ Failed to add document: {e}")
            raise
    
    async def search(self, query: str, n_results: int = 5, filters: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Search the knowledge base"""
        try:
            if not self.collection:
                return []
            
            # Generate query embedding
            query_embedding = await self._generate_embedding(query)
            if not query_embedding:
                return []
            
            # Search ChromaDB
            results = self.collection.query(
                query_embeddings=[query_embedding],
                n_results=n_results,
                where=filters
            )
            
            # Format results
            formatted_results = []
            if results['documents'] and results['documents'][0]:
                for i in range(len(results['documents'][0])):
                    formatted_results.append({
                        "content": results['documents'][0][i],
                        "metadata": results['metadatas'][0][i],
                        "distance": results['distances'][0][i] if results['distances'] else None,
                        "id": results['ids'][0][i]
                    })
            
            logger.info(f"🔍 Found {len(formatted_results)} results for query")
            return formatted_results
            
        except Exception as e:
            logger.error(f"❌ Search failed: {e}")
            return []
    
    async def generate_rag_response(self, query: str, context_results: List[Dict[str, Any]], 
                                  system_prompt: str = None) -> str:
        """Generate response using RAG context as supplementary knowledge"""
        try:
            if not self.ollama_client or not self.ollama_client.available:
                return "I'm sorry, I can't generate responses right now."
            
            # Prepare context from search results
            context_text = self._format_context(context_results)
            
            # Create system prompt that encourages using both knowledge and AI capabilities
            if not system_prompt:
                system_prompt = """You are a knowledgeable AI assistant with expertise in cybersecurity and phishing prevention. 
You have access to both your own knowledge and supplementary context information. 
Use the context as additional information to enhance your response, but don't rely on it entirely.
Combine your knowledge with the context to provide comprehensive, accurate, and helpful answers.
If the context is relevant, incorporate it naturally. If not, rely on your own knowledge."""
            
            # Create user prompt that encourages balanced responses
            user_prompt = f"""User question: {query}

Supplementary context information (use to enhance your response, but don't rely on it entirely):
{context_text}

Please provide a comprehensive answer using your knowledge and any relevant context information above. 
Feel free to add additional insights, examples, or explanations beyond what's in the context."""
            
            # Generate response using Ollama chat
            response = await self.ollama_client.generate_response(
                self.ollama_client.default_model, user_prompt
            )
            
            return response if response else "I'm sorry, I couldn't generate a response."
            
        except Exception as e:
            logger.error(f"❌ RAG response generation failed: {e}")
            return "I'm sorry, I encountered an error while generating a response."
    
    async def _generate_embedding(self, text: str) -> Optional[List[float]]:
        """Generate embedding for text using Ollama"""
        try:
            if not self.ollama_client or not self.ollama_client.available:
                return None
            
            # Use the OllamaClient's embedding model (nomic-embed-text:latest)
            embedding = await self.ollama_client.generate_embeddings(text)
            return embedding
            
        except Exception as e:
            logger.error(f"❌ Embedding generation failed: {e}")
            return None
    
    def _chunk_text(self, text: str) -> List[str]:
        """Split text into chunks for embedding"""
        chunks = []
        start = 0
        
        while start < len(text):
            end = start + self.chunk_size
            
            # Try to break at sentence boundary
            if end < len(text):
                # Look for sentence endings
                for i in range(end, max(start, end - 100), -1):
                    if text[i] in '.!?':
                        end = i + 1
                        break
            
            chunk = text[start:end].strip()
            if chunk:
                chunks.append(chunk)
            
            # Move start position with overlap
            start = end - self.chunk_overlap
            if start >= len(text):
                break
        
        return chunks
    
    def _format_context(self, results: List[Dict[str, Any]]) -> str:
        """Format search results into context text"""
        if not results:
            return "No relevant context found."
        
        context_parts = []
        for i, result in enumerate(results, 1):
            content = result.get("content", "")
            metadata = result.get("metadata", {})
            
            # Add source info if available
            source = metadata.get("source", "Unknown")
            context_parts.append(f"Source {i} ({source}):\n{content}\n")
        
        return "\n".join(context_parts)
    
    async def add_documents_from_directory(self, directory_path: str, file_extensions: List[str] = None) -> List[str]:
        """Add all documents from a directory"""
        if not file_extensions:
            file_extensions = ['.txt', '.md', '.json', '.csv']
        
        added_docs = []
        directory = Path(directory_path)
        
        if not directory.exists():
            logger.warning(f"Directory not found: {directory_path}")
            return added_docs
        
        for file_path in directory.rglob("*"):
            if file_path.is_file() and file_path.suffix.lower() in file_extensions:
                try:
                    # Read file content
                    with open(file_path, 'r', encoding='utf-8') as f:
                        content = f.read()
                    
                    # Add to knowledge base
                    metadata = {
                        "source": str(file_path),
                        "filename": file_path.name,
                        "file_type": file_path.suffix,
                        "added_via": "directory_scan"
                    }
                    
                    doc_id = await self.add_document(content, metadata)
                    added_docs.append(doc_id)
                    
                except Exception as e:
                    logger.error(f"Failed to add file {file_path}: {e}")
        
        logger.info(f"✅ Added {len(added_docs)} documents from directory")
        return added_docs
    
    async def delete_document(self, doc_id: str) -> bool:
        """Delete a document and all its chunks"""
        try:
            if not self.collection:
                return False
            
            # Find all chunks for this document
            results = self.collection.get(
                where={"doc_id": doc_id}
            )
            
            if results['ids']:
                # Delete all chunks
                self.collection.delete(ids=results['ids'])
                
                # Remove from cache
                if doc_id in self.document_cache:
                    del self.document_cache[doc_id]
                
                logger.info(f"✅ Deleted document {doc_id} with {len(results['ids'])} chunks")
                return True
            else:
                logger.warning(f"Document {doc_id} not found")
                return False
                
        except Exception as e:
            logger.error(f"❌ Failed to delete document: {e}")
            return False
    
    def get_collection_stats(self) -> Dict[str, Any]:
        """Get statistics about the knowledge base"""
        try:
            if not self.collection:
                return {"error": "Collection not available"}
            
            count = self.collection.count()
            
            return {
                "total_chunks": count,
                "total_documents": len(self.document_cache),
                "collection_name": self.collection.name,
                "embedding_model": self.embedding_model,
                "chunk_size": self.chunk_size,
                "chunk_overlap": self.chunk_overlap
            }
            
        except Exception as e:
            logger.error(f"❌ Failed to get collection stats: {e}")
            return {"error": str(e)}
    
    async def clear_knowledge_base(self) -> bool:
        """Clear all documents from the knowledge base"""
        try:
            if not self.collection:
                return False
            
            # Delete all documents
            self.collection.delete(where={})
            
            # Clear cache
            self.document_cache.clear()
            
            logger.info("✅ Cleared knowledge base")
            return True
            
        except Exception as e:
            logger.error(f"❌ Failed to clear knowledge base: {e}")
            return False
    
    async def get_relevant_knowledge(self, query: str, n_results: int = 3) -> Dict[str, Any]:
        """
        Get relevant knowledge from the RAG system
        
        Args:
            query (str): The search query
            n_results (int): Number of results to return
            
        Returns:
            Dict containing relevant knowledge
        """
        try:
            # Search the knowledge base
            search_results = await self.search(query, n_results=n_results)
            
            if search_results:
                # Combine all relevant content
                content = "\n".join([result["content"] for result in search_results])
                sources = [result["metadata"].get("source", "unknown") for result in search_results]
                
                return {
                    "content": content,
                    "confidence": 0.8,  # High confidence for RAG results
                    "sources": sources,
                    "results_count": len(search_results)
                }
            else:
                return {
                    "content": "",
                    "confidence": 0.0,
                    "sources": [],
                    "results_count": 0
                }
                
        except Exception as e:
            logger.error(f"❌ Failed to get relevant knowledge: {e}")
            return {
                "content": "",
                "confidence": 0.0,
                "sources": [],
                "results_count": 0,
                "error": str(e)
            }
    
    async def get_enhanced_knowledge_with_threat_intelligence(self, query: str, context: str = None) -> Dict[str, Any]:
        """
        Get enhanced knowledge with threat intelligence context
        
        Args:
            query (str): The search query
            context (str): Additional context (e.g., URL, domain)
            
        Returns:
            Dict containing enhanced knowledge and threat intelligence
        """
        try:
            # Get basic knowledge retrieval
            basic_knowledge = await self.get_relevant_knowledge(query)
            
            # Enhance with threat intelligence if context provided
            threat_intelligence = {}
            if context:
                # Add context-specific threat information
                threat_intelligence = {
                    "context": context,
                    "threat_level": "unknown",
                    "risk_factors": [],
                    "recommendations": []
                }
                
                # Add domain-specific knowledge if it's a URL/domain
                if "http" in context or "." in context:
                    domain_knowledge = await self.get_relevant_knowledge(f"domain security {context}")
                    if domain_knowledge.get("content"):
                        threat_intelligence["domain_knowledge"] = domain_knowledge["content"]
            
            # Combine basic knowledge with threat intelligence
            enhanced_knowledge = {
                "query": query,
                "basic_knowledge": basic_knowledge,
                "threat_intelligence": threat_intelligence,
                "enhanced_content": f"{basic_knowledge.get('content', '')} {threat_intelligence.get('domain_knowledge', '')}".strip(),
                "confidence": basic_knowledge.get("confidence", 0.0),
                "sources": basic_knowledge.get("sources", [])
            }
            
            logger.info(f"✅ Enhanced knowledge retrieved for query: {query}")
            return enhanced_knowledge
            
        except Exception as e:
            logger.error(f"❌ Failed to get enhanced knowledge: {e}")
            return {
                "query": query,
                "basic_knowledge": {"content": "", "confidence": 0.0},
                "threat_intelligence": {},
                "enhanced_content": "",
                "confidence": 0.0,
                "sources": [],
                "error": str(e)
            } 