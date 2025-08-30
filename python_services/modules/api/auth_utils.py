"""
Authentication Utilities for PhishGuard API
Provides flexible authentication with fallback support
"""

import os
import logging
from typing import Optional
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import requests

logger = logging.getLogger(__name__)

# Security
security = HTTPBearer(auto_error=False)  # Make authentication optional

def get_user_id(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> str:
    """Extract user ID from JWT token with consistent error handling"""
    # Check if fallback to anonymous is enabled
    fallback_to_anonymous = os.getenv('FALLBACK_TO_ANONYMOUS_ON_AUTH_FAILURE', 'true').lower() == 'true'
    
    if not credentials:
        if fallback_to_anonymous:
            logger.info("No credentials provided, using anonymous user")
            return "anonymous_user"
        else:
            raise HTTPException(status_code=401, detail="Authentication required")
    
    token = credentials.credentials
    
    # Allow test token for testing purposes
    if token == "test_token_123":
        return "test_user"
    
    try:
        # Try to validate with Node.js JWT validator (SECURE APPROACH)
        from modules.services.nodejs_jwt_validator import NodeJSJWTValidator
        
        jwt_validator = NodeJSJWTValidator()
        
        # Validate token by calling Node.js backend
        user_data = jwt_validator.validate_token(token)
        if user_data:
            user_id = user_data.get('_id')
            if user_id:
                logger.info(f"Token validated via Node.js for user: {user_data.get('email')}")
                return user_id
            else:
                logger.warning(f"No user ID in validated token data")
                if fallback_to_anonymous:
                    return "anonymous_user"
                else:
                    raise HTTPException(status_code=401, detail="Invalid token data")
        else:
            logger.warning(f"⚠️ Token validation failed via Node.js")
            if fallback_to_anonymous:
                return "anonymous_user"
            else:
                raise HTTPException(status_code=401, detail="Token validation failed")
                
    except requests.RequestException as e:
        logger.error(f"❌ Node.js backend unavailable: {e}")
        if fallback_to_anonymous:
            logger.info("ℹ️ Node.js backend unavailable, using anonymous user")
            return "anonymous_user"
        else:
            raise HTTPException(status_code=503, detail="Authentication service unavailable")
    except Exception as e:
        logger.error(f"❌ Authentication error: {e}")
        if fallback_to_anonymous:
            return "anonymous_user"
        else:
            raise HTTPException(status_code=500, detail="Authentication error") 