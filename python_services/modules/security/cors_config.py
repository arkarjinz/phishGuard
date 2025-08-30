"""
CORS Configuration for PhishGuard
Secure CORS settings for the Python backend
"""

import os
from typing import List, Optional
from fastapi.middleware.cors import CORSMiddleware

class CORSConfig:
    """CORS configuration for secure architecture"""
    
    def __init__(self):
        self.allowed_origins = self._get_allowed_origins()
        self.allowed_methods = self._get_allowed_methods()
        self.allowed_headers = self._get_allowed_headers()
        self.exposed_headers = self._get_exposed_headers()
        self.allow_credentials = True
        self.max_age = 86400  # 24 hours
        
    def _get_allowed_origins(self) -> List[str]:
        """Get allowed origins from environment or defaults"""
        env_origins = os.getenv('ALLOWED_ORIGINS', '')
        
        if env_origins:
            return [origin.strip() for origin in env_origins.split(',')]
        else:
            # Default development origins
            return [
                'http://localhost:3000',    # Frontend
                'http://localhost:3001',    # Frontend alternative
                'http://localhost:8080',    # Node.js backend
                'http://127.0.0.1:3000',
                'http://127.0.0.1:3001',
                'http://127.0.0.1:8080',
                # Add production domains here
                # 'https://yourdomain.com',
                # 'https://www.yourdomain.com'
            ]
    
    def _get_allowed_methods(self) -> List[str]:
        """Get allowed HTTP methods"""
        return [
            'GET',
            'POST',
            'PUT',
            'DELETE',
            'OPTIONS',
            'PATCH'
        ]
    
    def _get_allowed_headers(self) -> List[str]:
        """Get allowed headers"""
        return [
            'Accept',
            'Accept-Language',
            'Content-Language',
            'Content-Type',
            'Authorization',
            'X-Requested-With',
            'X-API-Key',
            'X-CSRF-Token',
            'X-RateLimit-Limit',
            'X-RateLimit-Remaining',
            'X-RateLimit-Reset',
            'Retry-After'
        ]
    
    def _get_exposed_headers(self) -> List[str]:
        """Get exposed headers"""
        return [
            'X-Total-Count',
            'X-Page-Count',
            'X-RateLimit-Limit',
            'X-RateLimit-Remaining',
            'X-RateLimit-Reset',
            'Retry-After',
            'X-Request-ID'
        ]
    
    def get_cors_middleware(self) -> CORSMiddleware:
        """Get configured CORS middleware"""
        return CORSMiddleware(
            allow_origins=self.allowed_origins,
            allow_credentials=self.allow_credentials,
            allow_methods=self.allowed_methods,
            allow_headers=self.allowed_headers,
            expose_headers=self.exposed_headers,
            max_age=self.max_age
        )
    
    def validate_origin(self, origin: str) -> bool:
        """Validate if an origin is allowed"""
        return origin in self.allowed_origins
    
    def add_origin(self, origin: str):
        """Add a new allowed origin"""
        if origin not in self.allowed_origins:
            self.allowed_origins.append(origin)
    
    def remove_origin(self, origin: str):
        """Remove an allowed origin"""
        if origin in self.allowed_origins:
            self.allowed_origins.remove(origin)
    
    def get_config_summary(self) -> dict:
        """Get CORS configuration summary"""
        return {
            'allowed_origins': self.allowed_origins,
            'allowed_methods': self.allowed_methods,
            'allowed_headers': self.allowed_headers,
            'exposed_headers': self.exposed_headers,
            'allow_credentials': self.allow_credentials,
            'max_age': self.max_age
        }

# Production CORS configuration
class ProductionCORSConfig(CORSConfig):
    """Production CORS configuration with stricter settings"""
    
    def _get_allowed_origins(self) -> List[str]:
        """Get production allowed origins"""
        env_origins = os.getenv('ALLOWED_ORIGINS', '')
        
        if not env_origins:
            raise ValueError("ALLOWED_ORIGINS must be set in production")
        
        origins = [origin.strip() for origin in env_origins.split(',')]
        
        # Validate that all origins use HTTPS in production
        for origin in origins:
            if not origin.startswith('https://'):
                raise ValueError(f"Production origins must use HTTPS: {origin}")
        
        return origins
    
    def _get_allowed_methods(self) -> List[str]:
        """Get production allowed methods (more restrictive)"""
        return [
            'GET',
            'POST',
            'PUT',
            'DELETE',
            'OPTIONS'
        ]
    
    def _get_allowed_headers(self) -> List[str]:
        """Get production allowed headers (more restrictive)"""
        return [
            'Accept',
            'Content-Type',
            'Authorization',
            'X-Requested-With',
            'X-RateLimit-Limit',
            'X-RateLimit-Remaining',
            'X-RateLimit-Reset'
        ]

# Development CORS configuration
class DevelopmentCORSConfig(CORSConfig):
    """Development CORS configuration with relaxed settings"""
    
    def _get_allowed_origins(self) -> List[str]:
        """Get development allowed origins (more permissive)"""
        return [
            'http://localhost:3000',
            'http://localhost:3001',
            'http://localhost:8080',
            'http://127.0.0.1:3000',
            'http://127.0.0.1:3001',
            'http://127.0.0.1:8080',
            'http://localhost:8000',
            'http://127.0.0.1:8000'
        ]
    
    def _get_allowed_methods(self) -> List[str]:
        """Get development allowed methods (more permissive)"""
        return [
            'GET',
            'POST',
            'PUT',
            'DELETE',
            'OPTIONS',
            'PATCH',
            'HEAD'
        ]
    
    def _get_allowed_headers(self) -> List[str]:
        """Get development allowed headers (more permissive)"""
        return [
            'Accept',
            'Accept-Language',
            'Content-Language',
            'Content-Type',
            'Authorization',
            'X-Requested-With',
            'X-API-Key',
            'X-CSRF-Token',
            'X-RateLimit-Limit',
            'X-RateLimit-Remaining',
            'X-RateLimit-Reset',
            'Retry-After',
            'User-Agent',
            'Origin',
            'Referer'
        ]

def get_cors_config() -> CORSConfig:
    """Get appropriate CORS configuration based on environment"""
    environment = os.getenv('NODE_ENV', 'development').lower()
    
    if environment == 'production':
        return ProductionCORSConfig()
    else:
        return DevelopmentCORSConfig() 