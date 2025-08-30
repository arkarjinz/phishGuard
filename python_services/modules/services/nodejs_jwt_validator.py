"""
Node.js JWT Token Validator for PhishGuard
Validates JWT tokens by calling Node.js backend (SECURE APPROACH)
"""
import requests
import logging
from typing import Optional, Dict, Any
import os

logger = logging.getLogger(__name__)

class NodeJSJWTValidator:
    """Validates JWT tokens by calling Node.js backend (SECURE)"""
    
    def __init__(self):
        # Node.js backend URL - NO JWT_SECRET!
        self.nodejs_base_url = os.getenv('NODEJS_BASE_URL', 'http://localhost:8080')
        
    def validate_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Validate JWT token by calling Node.js backend"""
        try:
            headers = {
                'Authorization': f'Bearer {token}',
                'Content-Type': 'application/json'
            }
            
            # Call Node.js backend to validate token
            response = requests.get(
                f"{self.nodejs_base_url}/api/integration/validate-token",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                user_data = response.json()
                logger.info(f"✅ Token validated via Node.js for user: {user_data.get('email')}")
                return user_data
            else:
                logger.warning(f"❌ Token validation failed: {response.status_code}")
                return None
                
        except requests.RequestException as e:
            logger.error(f"❌ Token validation request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ Token validation error: {e}")
            return None
    
    def extract_user_id(self, token: str) -> Optional[str]:
        """Extract user ID from validated token"""
        user_data = self.validate_token(token)
        if user_data:
            return user_data.get('_id')
        return None
    
    def is_token_valid(self, token: str) -> bool:
        """Check if token is valid"""
        return self.validate_token(token) is not None 