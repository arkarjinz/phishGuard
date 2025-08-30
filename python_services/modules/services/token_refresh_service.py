"""
Token Refresh Service for PhishGuard
Handles expired tokens and token refresh logic
"""

import logging
import requests
import time
from typing import Optional, Dict, Any
import os

logger = logging.getLogger(__name__)

class TokenRefreshService:
    """Handles token refresh and expired token management"""
    
    def __init__(self):
        self.nodejs_base_url = os.getenv('NODEJS_BASE_URL', 'http://localhost:8080')
        self.refresh_threshold = int(os.getenv('TOKEN_REFRESH_THRESHOLD_MINUTES', '30')) * 60  # 30 minutes
        self.max_refresh_attempts = int(os.getenv('MAX_TOKEN_REFRESH_ATTEMPTS', '3'))
        
        # Track refresh attempts to prevent abuse
        self.refresh_attempts = {}
        
    def is_token_expiring_soon(self, token: str) -> bool:
        """Check if token is expiring soon (within threshold)"""
        try:
            import jwt
            
            # Decode token without verification to check expiration
            payload = jwt.decode(token, options={"verify_signature": False})
            
            if 'exp' in payload:
                exp_timestamp = payload['exp']
                current_timestamp = time.time()
                time_until_expiry = exp_timestamp - current_timestamp
                
                return time_until_expiry <= self.refresh_threshold
            else:
                return False
                
        except Exception as e:
            logger.error(f"❌ Error checking token expiration: {e}")
            return False
    
    def refresh_token(self, token: str) -> Optional[str]:
        """Attempt to refresh the token via Node.js backend"""
        try:
            # Check if we've exceeded refresh attempts
            if self._has_exceeded_refresh_attempts(token):
                logger.warning(f"⚠️ Max refresh attempts exceeded for token")
                return None
            
            # Call Node.js refresh endpoint
            response = requests.post(
                f"{self.nodejs_base_url}/auth/refresh-token",
                headers={
                    'Authorization': f'Bearer {token}',
                    'Content-Type': 'application/json'
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                new_token = data.get('token')
                if new_token:
                    logger.info("✅ Token refreshed successfully")
                    self._clear_refresh_attempts(token)
                    return new_token
                else:
                    logger.warning("⚠️ No new token in refresh response")
                    return None
            else:
                logger.warning(f"⚠️ Token refresh failed: {response.status_code}")
                self._increment_refresh_attempts(token)
                return None
                
        except requests.RequestException as e:
            logger.error(f"❌ Token refresh request failed: {e}")
            self._increment_refresh_attempts(token)
            return None
        except Exception as e:
            logger.error(f"❌ Token refresh error: {e}")
            self._increment_refresh_attempts(token)
            return None
    
    def _has_exceeded_refresh_attempts(self, token: str) -> bool:
        """Check if token has exceeded max refresh attempts"""
        token_hash = hash(token) % 1000000  # Simple hash for tracking
        
        if token_hash in self.refresh_attempts:
            attempts, timestamp = self.refresh_attempts[token_hash]
            
            # Reset attempts if more than 1 hour has passed
            if time.time() - timestamp > 3600:
                self.refresh_attempts[token_hash] = (0, time.time())
                return False
            
            return attempts >= self.max_refresh_attempts
        else:
            return False
    
    def _increment_refresh_attempts(self, token: str):
        """Increment refresh attempts for a token"""
        token_hash = hash(token) % 1000000
        
        if token_hash in self.refresh_attempts:
            attempts, timestamp = self.refresh_attempts[token_hash]
            self.refresh_attempts[token_hash] = (attempts + 1, timestamp)
        else:
            self.refresh_attempts[token_hash] = (1, time.time())
    
    def _clear_refresh_attempts(self, token: str):
        """Clear refresh attempts for a token"""
        token_hash = hash(token) % 1000000
        if token_hash in self.refresh_attempts:
            del self.refresh_attempts[token_hash]
    
    def validate_and_refresh_if_needed(self, token: str) -> Optional[str]:
        """Validate token and refresh if expiring soon"""
        try:
            # First, try to validate the current token
            response = requests.get(
                f"{self.nodejs_base_url}/api/integration/validate-token",
                headers={
                    'Authorization': f'Bearer {token}',
                    'Content-Type': 'application/json'
                },
                timeout=10
            )
            
            if response.status_code == 200:
                # Token is valid, check if it's expiring soon
                if self.is_token_expiring_soon(token):
                    logger.info("ℹ️ Token is expiring soon, attempting refresh")
                    return self.refresh_token(token)
                else:
                    return token  # Token is valid and not expiring soon
            elif response.status_code == 401:
                # Token is expired or invalid, try to refresh
                logger.info("ℹ️ Token is expired, attempting refresh")
                return self.refresh_token(token)
            else:
                logger.warning(f"⚠️ Token validation failed: {response.status_code}")
                return None
                
        except requests.RequestException as e:
            logger.error(f"❌ Token validation request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ Token validation error: {e}")
            return None
    
    def cleanup_expired_attempts(self):
        """Clean up expired refresh attempt records"""
        current_time = time.time()
        expired_tokens = []
        
        for token_hash, (attempts, timestamp) in self.refresh_attempts.items():
            if current_time - timestamp > 3600:  # 1 hour
                expired_tokens.append(token_hash)
        
        for token_hash in expired_tokens:
            del self.refresh_attempts[token_hash]
        
        if expired_tokens:
            logger.info(f"🧹 Cleaned up {len(expired_tokens)} expired refresh attempt records") 