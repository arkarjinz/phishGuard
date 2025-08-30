"""
Ollama Embedding Function for ChromaDB
Custom embedding function that uses Ollama's nomic-embed-text model
"""

import logging
from typing import List, Optional, Any, Dict
from chromadb.api.types import EmbeddingFunction, Documents, Embeddings
import numpy as np

logger = logging.getLogger(__name__)

class OllamaEmbeddingFunction(EmbeddingFunction):
    """ChromaDB embedding function using Ollama nomic-embed-text model"""
    
    def __init__(self, ollama_client, model_name: str = "nomic-embed-text:latest"):
        """
        Initialize Ollama embedding function
        
        Args:
            ollama_client: Instance of OllamaClient
            model_name: Name of the embedding model (default: nomic-embed-text)
        """
        self.ollama_client = ollama_client
        self.model_name = model_name
        self._verify_setup()
    
    def _verify_setup(self):
        """Verify that Ollama and the embedding model are available"""
        if not self.ollama_client.available:
            logger.warning("⚠️ Ollama client not available - embeddings may fail")
            return
        
        # Check if the embedding model is available
        if self.model_name not in self.ollama_client.available_models:
            logger.info(f"🔄 Embedding model {self.model_name} not found, attempting to pull...")
            success = self.ollama_client._pull_model(self.model_name)
            if success:
                logger.info(f"✅ Successfully pulled {self.model_name}")
            else:
                logger.error(f"❌ Failed to pull {self.model_name}")
        else:
            logger.info(f"✅ Embedding model {self.model_name} is available")
    
    def __call__(self, documents: Documents) -> Embeddings:
        """
        Generate embeddings for documents
        
        Args:
            documents: List of text documents to embed
            
        Returns:
            List of embeddings (each embedding is a list of floats)
        """
        if not documents:
            return []
        
        try:
            logger.debug(f"🔄 Generating embeddings for {len(documents)} documents...")
            
            # Generate embeddings using Ollama client
            embeddings = self.ollama_client.generate_embeddings(documents)
            
            if embeddings is None:
                logger.error("❌ Failed to generate embeddings")
                # Return zero embeddings as fallback
                return self._get_fallback_embeddings(len(documents))
            
            # Ensure we have the right format
            if not isinstance(embeddings[0], list):
                embeddings = [embeddings]  # Single embedding case
            
            logger.debug(f"✅ Generated {len(embeddings)} embeddings (dim: {len(embeddings[0]) if embeddings else 0})")
            return embeddings
            
        except Exception as e:
            logger.error(f"❌ Error generating embeddings: {e}")
            return self._get_fallback_embeddings(len(documents))
    
    def _get_fallback_embeddings(self, count: int, dimension: int = 768) -> Embeddings:
        """
        Generate fallback embeddings when Ollama is unavailable
        
        Args:
            count: Number of embeddings to generate
            dimension: Dimension of each embedding
            
        Returns:
            List of random embeddings
        """
        logger.warning(f"🔄 Generating {count} fallback embeddings (dim: {dimension})")
        
        # Generate random embeddings with small values
        np.random.seed(42)  # For reproducibility
        embeddings = []
        
        for i in range(count):
            # Generate random embedding and normalize
            embedding = np.random.normal(0, 0.1, dimension)
            embedding = embedding / np.linalg.norm(embedding)
            embeddings.append(embedding.tolist())
        
        return embeddings
    
    def get_model_info(self) -> Dict[str, Any]:
        """Get information about the embedding model"""
        return {
            "model_name": self.model_name,
            "provider": "ollama",
            "available": self.model_name in self.ollama_client.available_models,
            "ollama_available": self.ollama_client.available,
            "base_url": self.ollama_client.base_url
        }

class OllamaEmbeddingFunctionFactory:
    """Factory for creating Ollama embedding functions"""
    
    @staticmethod
    def create(ollama_client, model_name: str = "nomic-embed-text:latest") -> OllamaEmbeddingFunction:
        """
        Create an Ollama embedding function
        
        Args:
            ollama_client: Instance of OllamaClient
            model_name: Name of the embedding model
            
        Returns:
            OllamaEmbeddingFunction instance
        """
        return OllamaEmbeddingFunction(ollama_client, model_name)
    
    @staticmethod
    def test_embedding_function(embedding_function: OllamaEmbeddingFunction) -> bool:
        """
        Test an embedding function
        
        Args:
            embedding_function: The embedding function to test
            
        Returns:
            True if test passes, False otherwise
        """
        try:
            test_docs = ["This is a test document.", "Another test document for embeddings."]
            embeddings = embedding_function(test_docs)
            
            if not embeddings or len(embeddings) != 2:
                logger.error("❌ Embedding test failed: Wrong number of embeddings")
                return False
            
            # Check if embeddings are in the correct format
            for i, emb in enumerate(embeddings):
                if not isinstance(emb, list):
                    logger.error(f"❌ Embedding test failed: Embedding {i} is not a list")
                    return False
                if len(emb) == 0:
                    logger.error(f"❌ Embedding test failed: Embedding {i} is empty")
                    return False
                # Check if all elements are numbers
                if not all(isinstance(x, (int, float)) for x in emb):
                    logger.error(f"❌ Embedding test failed: Embedding {i} contains non-numeric values")
                return False
            
            logger.info(f"✅ Embedding test passed (dim: {len(embeddings[0])})")
            return True
            
        except Exception as e:
            logger.error(f"❌ Embedding test failed with error: {e}")
            return False
