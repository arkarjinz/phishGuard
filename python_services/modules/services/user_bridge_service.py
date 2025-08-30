"""
User Bridge Service for PhishGuard
Handles user authentication and data synchronization between Node.js and Python systems
"""
import logging
import requests
from typing import Optional, Dict, Any, List
import os

logger = logging.getLogger(__name__)

class UserBridgeService:
    """Bridge service for user authentication between Node.js and Python"""
    
    def __init__(self):
        # Node.js backend configuration
        self.nodejs_base_url = os.getenv('NODEJS_BASE_URL', 'http://localhost:8080')
        self.auth_endpoint = f"{self.nodejs_base_url}/auth"
        
        # User cache for performance
        self.user_cache = {}
        self.cache_ttl = 300  # 5 minutes
        
    def validate_user_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Validate user token with Node.js backend"""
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
                logger.info(f"✅ User token validated: {user_data.get('email')}")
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
    
    def get_user_by_id(self, user_id: str, token: str = None) -> Optional[Dict[str, Any]]:
        """Get user data by ID from Node.js backend"""
        try:
            # Check cache first
            if user_id in self.user_cache:
                cached_data = self.user_cache[user_id]
                if self._is_cache_valid(cached_data):
                    return cached_data['user_data']
            
            # Prepare headers
            headers = {'Content-Type': 'application/json'}
            if token:
                headers['Authorization'] = f'Bearer {token}'
            
            # Fetch from Node.js backend
            response = requests.get(
                f"{self.nodejs_base_url}/api/integration/user/{user_id}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                user_data = response.json()
                
                # Cache the user data
                self.user_cache[user_id] = {
                    'user_data': user_data,
                    'timestamp': self._get_current_timestamp()
                }
                
                logger.info(f"✅ User data retrieved: {user_data.get('email')}")
                return user_data
            else:
                logger.warning(f"❌ User data retrieval failed: {response.status_code}")
                return None
                
        except requests.RequestException as e:
            logger.error(f"❌ User data request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ User data retrieval error: {e}")
            return None
    
    def get_user_by_email(self, email: str, token: str = None) -> Optional[Dict[str, Any]]:
        """Get user data by email from Node.js backend"""
        try:
            # Prepare headers
            headers = {'Content-Type': 'application/json'}
            if token:
                headers['Authorization'] = f'Bearer {token}'
            
            response = requests.get(
                f"{self.nodejs_base_url}/api/integration/user/email/{email}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                user_data = response.json()
                logger.info(f"✅ User data retrieved by email: {email}")
                return user_data
            else:
                logger.warning(f"❌ User data retrieval by email failed: {response.status_code}")
                return None
                
        except requests.RequestException as e:
            logger.error(f"❌ User data by email request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ User data by email retrieval error: {e}")
            return None
    
    def create_user_session(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a user session for Python system"""
        return {
            'user_id': user_data.get('_id'),
            'email': user_data.get('email'),
            'userName': user_data.get('userName'),
            'firstName': user_data.get('firstName'),
            'lastName': user_data.get('lastName'),
            'role': 'user',  # Default role for Node.js users
            'created_at': user_data.get('createdAt'),
            'session_id': self._generate_session_id(),
            'permissions': self._get_user_permissions(user_data)
        }
    
    def _get_user_permissions(self, user_data: Dict[str, Any]) -> List[str]:
        """Get user permissions based on user data"""
        permissions = ['read', 'analyze_url', 'upload_file']
        
        # Add admin permissions if user is admin (you can customize this logic)
        if user_data.get('userName') == 'admin':
            permissions.extend(['admin', 'manage_users', 'view_logs'])
        
        return permissions
    
    def _generate_session_id(self) -> str:
        """Generate a unique session ID"""
        import uuid
        return str(uuid.uuid4())
    
    def _get_current_timestamp(self) -> float:
        """Get current timestamp"""
        import time
        return time.time()
    
    def _is_cache_valid(self, cached_data: Dict[str, Any]) -> bool:
        """Check if cached data is still valid"""
        current_time = self._get_current_timestamp()
        cached_time = cached_data.get('timestamp', 0)
        return (current_time - cached_time) < self.cache_ttl
    
    def clear_cache(self):
        """Clear user cache"""
        self.user_cache.clear()
        logger.info("✅ User cache cleared") 