"""
Access Control Service for PhishGuard
Provides JWT authentication, authorization, and role-based access control
"""

import os
import jwt
import time
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
from enum import Enum
import hashlib
import secrets
from fastapi import HTTPException, Depends
from fastapi.security import HTTPBearer

logger = logging.getLogger(__name__)

class UserRole(Enum):
    """User roles for access control"""
    GUEST = "guest"
    USER = "user"
    ANALYST = "analyst"
    ADMIN = "admin"
    SYSTEM = "system"

class AccessControlService:
    """
    Advanced access control service for PhishGuard
    Provides JWT authentication and role-based authorization
    """
    
    def __init__(self, config, encryption_service):
        self.config = config
        self.encryption_service = encryption_service
        # SECURE: No JWT_SECRET in Python - only use Node.js validation
        self.jwt_secret = None  # Python should not have JWT_SECRET
        self.jwt_algorithm = "HS256"
        self.token_expiry = timedelta(hours=24)
        
        # In-memory user store (in production, use database)
        self.users = {}
        self.sessions = {}
        
        # Node.js integration
        self.nodejs_jwt_validator = None
        self.user_bridge_service = None
        
        # Initialize Node.js integration if available
        self._initialize_nodejs_integration()
        
        # Role permissions
        self.role_permissions = {
            UserRole.GUEST: {
                'can_analyze_urls': True,
                'can_upload_files': False,
                'can_view_reports': False,
                'can_manage_users': False,
                'can_access_admin': False,
                'rate_limit': 10  # requests per minute
            },
            UserRole.USER: {
                'can_analyze_urls': True,
                'can_upload_files': True,
                'can_view_reports': True,
                'can_manage_users': False,
                'can_access_admin': False,
                'rate_limit': 30
            },
            UserRole.ANALYST: {
                'can_analyze_urls': True,
                'can_upload_files': True,
                'can_view_reports': True,
                'can_manage_users': False,
                'can_access_admin': True,
                'rate_limit': 60
            },
            UserRole.ADMIN: {
                'can_analyze_urls': True,
                'can_upload_files': True,
                'can_view_reports': True,
                'can_manage_users': True,
                'can_access_admin': True,
                'rate_limit': 100
            },
            UserRole.SYSTEM: {
                'can_analyze_urls': True,
                'can_upload_files': True,
                'can_view_reports': True,
                'can_manage_users': True,
                'can_access_admin': True,
                'rate_limit': 1000
            }
        }
        
        # Initialize default users
        self._initialize_default_users()
        
        logger.info("🔐 Access control service initialized")
    
    def _initialize_nodejs_integration(self):
        """Initialize Node.js integration services"""
        try:
            from modules.services.nodejs_jwt_validator import NodeJSJWTValidator
            from modules.services.user_bridge_service import UserBridgeService
            
            self.nodejs_jwt_validator = NodeJSJWTValidator()
            self.user_bridge_service = UserBridgeService()
            
            logger.info("✅ Node.js integration initialized")
            
        except ImportError as e:
            logger.warning(f"⚠️ Node.js integration not available: {e}")
        except Exception as e:
            logger.warning(f"⚠️ Node.js integration initialization failed: {e}")
    
    def _initialize_default_users(self):
        """Initialize default users for testing"""
        try:
            # Create default admin user
            admin_password = os.getenv('ADMIN_PASSWORD', 'admin123')
            self.create_user(
                username="admin",
                password=admin_password,
                email="admin@phishguard.local",
                role=UserRole.ADMIN
            )
            
            # Create default analyst user
            analyst_password = os.getenv('ANALYST_PASSWORD', 'analyst123')
            self.create_user(
                username="analyst",
                password=analyst_password,
                email="analyst@phishguard.local",
                role=UserRole.ANALYST
            )
            
            # Create default user
            user_password = os.getenv('USER_PASSWORD', 'user123')
            self.create_user(
                username="user",
                password=user_password,
                email="user@phishguard.local",
                role=UserRole.USER
            )
            
            logger.info("👥 Default users initialized")
            
        except Exception as e:
            logger.error(f"❌ Failed to initialize default users: {e}")
    
    def create_user(self, username: str, password: str, email: str, role: UserRole = UserRole.USER) -> Dict[str, Any]:
        """Create a new user"""
        try:
            if username in self.users:
                raise ValueError("Username already exists")
            
            # Hash password
            hashed_password = self.encryption_service.hash_password(password)
            
            # Create user
            user = {
                'id': self._generate_user_id(),
                'username': username,
                'email': email,
                'password_hash': hashed_password,
                'role': role,
                'created_at': datetime.now(),
                'last_login': None,
                'is_active': True,
                'failed_attempts': 0,
                'locked_until': None
            }
            
            self.users[username] = user
            logger.info(f"👤 Created user: {username} with role: {role.value}")
            
            return {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'role': user['role'].value,
                'created_at': user['created_at']
            }
            
        except Exception as e:
            logger.error(f"❌ Failed to create user: {e}")
            raise
    
    def authenticate_user(self, username: str, password: str) -> Optional[str]:
        """Authenticate user and return JWT token if successful"""
        try:
            if username not in self.users:
                return None
            
            user = self.users[username]
            
            # Check if account is locked
            if user['locked_until'] and datetime.now() < user['locked_until']:
                logger.warning(f"🔒 Account locked for user: {username}")
                return None
            
            # Verify password
            if not self.encryption_service.verify_password(password, user['password_hash']):
                # Increment failed attempts
                user['failed_attempts'] += 1
                
                # Lock account after 5 failed attempts
                if user['failed_attempts'] >= 5:
                    user['locked_until'] = datetime.now() + timedelta(minutes=30)
                    logger.warning(f"🔒 Account locked for 30 minutes: {username}")
                
                return None
            
            # Reset failed attempts on successful login
            user['failed_attempts'] = 0
            user['locked_until'] = None
            user['last_login'] = datetime.now()
            
            # Generate user info for token
            user_info = {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'role': user['role'].value,
                'permissions': self.role_permissions[user['role']]
            }
            
            # Generate JWT token
            token = self.generate_token(user_info)
            
            logger.info(f"✅ User authenticated: {username}")
            return token
            
        except Exception as e:
            logger.error(f"❌ Authentication failed: {e}")
            return None
    
    def generate_token(self, user_info: Dict[str, Any]) -> str:
        """Generate JWT token for user"""
        try:
            payload = {
                'user_id': user_info['id'],
                'username': user_info['username'],
                'role': user_info['role'],
                'permissions': user_info['permissions'],
                'exp': datetime.utcnow() + self.token_expiry,
                'iat': datetime.utcnow(),
                'jti': secrets.token_urlsafe(16)  # JWT ID for uniqueness
            }
            
            token = jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
            
            # Store session
            session_id = secrets.token_urlsafe(32)
            self.sessions[session_id] = {
                'user_id': user_info['id'],
                'username': user_info['username'],
                'token': token,
                'created_at': datetime.now(),
                'last_activity': datetime.now()
            }
            
            logger.info(f"🎫 Generated token for user: {user_info['username']}")
            return token
            
        except Exception as e:
            logger.error(f"❌ Token generation failed: {e}")
            raise
    
    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify JWT token and return user info (supports both internal and Node.js tokens)"""
        try:
            # First try to verify as internal token
            user_info = self._verify_internal_token(token)
            if user_info:
                return user_info
            
            # If internal verification fails, try Node.js token
            if self.nodejs_jwt_validator:
                user_info = self._verify_nodejs_token(token)
                if user_info:
                    return user_info
            
            logger.warning("❌ Token verification failed: Invalid token")
            return None
            
        except Exception as e:
            logger.error(f"❌ Token verification error: {e}")
            return None
    
    def _verify_internal_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify internal JWT token (DISABLED - SECURE APPROACH)"""
        # SECURE: Disable internal JWT validation - use Node.js only
        logger.warning("❌ Internal JWT validation disabled for security")
        return None
    
    def _verify_nodejs_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify Node.js JWT token"""
        try:
            if not self.nodejs_jwt_validator or not self.user_bridge_service:
                return None
            
            # Validate token with Node.js validator
            payload = self.nodejs_jwt_validator.validate_token(token)
            if not payload:
                return None
            
            user_id = payload.get('id')
            if not user_id:
                return None
            
            # Get user data from Node.js backend
            user_data = self.user_bridge_service.get_user_by_id(user_id)
            if not user_data:
                return None
            
            # Create user session
            session_data = self.user_bridge_service.create_user_session(user_data)
            
            logger.info(f"✅ Node.js token verified for user: {user_data.get('email')}")
            
            return {
                'user_id': user_id,
                'username': user_data.get('userName'),
                'email': user_data.get('email'),
                'firstName': user_data.get('firstName'),
                'lastName': user_data.get('lastName'),
                'role': session_data['role'],
                'permissions': session_data['permissions'],
                'auth_source': 'nodejs'
            }
            
        except Exception as e:
            logger.error(f"❌ Node.js token verification error: {e}")
            return None
            
        except jwt.ExpiredSignatureError:
            logger.warning("⏰ Token expired")
            return None
        except jwt.InvalidTokenError as e:
            logger.warning(f"❌ Invalid token: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ Token verification failed: {e}")
            return None
    
    def check_permission(self, user_info: Dict[str, Any], permission: str) -> bool:
        """Check if user has specific permission"""
        try:
            if not user_info or 'permissions' not in user_info:
                return False
            
            permissions = user_info['permissions']
            return permissions.get(permission, False)
            
        except Exception as e:
            logger.error(f"❌ Permission check failed: {e}")
            return False
    
    def get_user_role(self, username: str) -> Optional[UserRole]:
        """Get user role"""
        try:
            if username in self.users:
                return self.users[username]['role']
            return None
        except Exception as e:
            logger.error(f"❌ Failed to get user role: {e}")
            return None
    
    def update_user_role(self, username: str, new_role: UserRole) -> bool:
        """Update user role (admin only)"""
        try:
            if username in self.users:
                self.users[username]['role'] = new_role
                logger.info(f"👤 Updated role for {username}: {new_role.value}")
                return True
            return False
        except Exception as e:
            logger.error(f"❌ Failed to update user role: {e}")
            return False
    
    def deactivate_user(self, username: str) -> bool:
        """Deactivate user account"""
        try:
            if username in self.users:
                self.users[username]['is_active'] = False
                logger.info(f"👤 Deactivated user: {username}")
                return True
            return False
        except Exception as e:
            logger.error(f"❌ Failed to deactivate user: {e}")
            return False
    
    def get_user_info(self, username: str) -> Optional[Dict[str, Any]]:
        """Get user information (without sensitive data)"""
        try:
            if username in self.users:
                user = self.users[username]
                return {
                    'id': user['id'],
                    'username': user['username'],
                    'email': user['email'],
                    'role': user['role'].value,
                    'created_at': user['created_at'],
                    'last_login': user['last_login'],
                    'is_active': user['is_active']
                }
            return None
        except Exception as e:
            logger.error(f"❌ Failed to get user info: {e}")
            return None
    
    def list_users(self) -> List[Dict[str, Any]]:
        """List all users (admin only)"""
        try:
            users = []
            for username, user in self.users.items():
                users.append({
                    'username': username,
                    'email': user['email'],
                    'role': user['role'].value,
                    'created_at': user['created_at'],
                    'last_login': user['last_login'],
                    'is_active': user['is_active']
                })
            return users
        except Exception as e:
            logger.error(f"❌ Failed to list users: {e}")
            return []
    
    def cleanup_expired_sessions(self):
        """Clean up expired sessions"""
        try:
            current_time = datetime.now()
            expired_sessions = []
            
            for session_id, session in self.sessions.items():
                # Remove sessions older than 24 hours
                if current_time - session['created_at'] > timedelta(hours=24):
                    expired_sessions.append(session_id)
            
            for session_id in expired_sessions:
                del self.sessions[session_id]
            
            if expired_sessions:
                logger.info(f"🧹 Cleaned up {len(expired_sessions)} expired sessions")
                
        except Exception as e:
            logger.error(f"❌ Session cleanup failed: {e}")
    
    def _generate_user_id(self) -> str:
        """Generate unique user ID"""
        return hashlib.sha256(f"{time.time()}{secrets.token_urlsafe(16)}".encode()).hexdigest()[:16] 

# FastAPI dependency function for getting current user
def get_current_user(token: str = Depends(HTTPBearer())) -> Dict[str, Any]:
    """
    FastAPI dependency to get current user from JWT token
    Returns user information or raises HTTPException
    """
    try:
        from fastapi import HTTPException, Depends
        from fastapi.security import HTTPBearer
        
        # Create access control service instance
        from modules.utils.config import Config
        from modules.security.encryption_service import EncryptionService
        
        config = Config()
        encryption_service = EncryptionService(config)
        access_control = AccessControlService(config, encryption_service)
        
        # Verify token
        user_info = access_control.verify_token(token.credentials)
        
        if not user_info:
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired token"
            )
        
        return user_info
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"❌ get_current_user failed: {e}")
        raise HTTPException(
            status_code=401,
            detail="Authentication failed"
        ) 