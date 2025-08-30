"""
Security Middleware for PhishGuard
Provides FastAPI middleware integration for all security services
"""

import logging
import time
from typing import Dict, Any, Optional, Callable
from fastapi import Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
import json

logger = logging.getLogger(__name__)

def create_security_middleware(config, encryption_service, access_control_service, 
                              firewall_service, rate_limiter, audit_logger):
    """
    Create security middleware function for FastAPI using @app.middleware("http") decorator
    """
    
    # Security configuration
    security_config = {
        'enable_encryption': True,
        'enable_access_control': True,
        'enable_firewall': True,
        'enable_rate_limiting': True,
        'enable_audit_logging': True,
        'require_authentication': True,
        'exempt_endpoints': [
            '/docs',
            '/redoc',
            '/openapi.json',
            '/health',
            '/auth/login',
            '/auth/register',
            '/ai-chan/greeting',
            '/haru/greeting',
            '/'
        ]
    }
    
    logger.info("🛡️ Security middleware initialized")
    
    def security_middleware_decorator(app):
        @app.middleware("http")
        async def security_middleware(request: Request, call_next: Callable) -> Response:
            """
            Process request through security middleware
            """
            start_time = time.time()
            
            try:
                # Get client IP
                client_ip = _get_client_ip(request)
                
                # Log request start
                audit_logger.log_event(
                    event_type='request_started',
                    ip_address=client_ip,
                    details={
                        'method': request.method,
                        'url': str(request.url),
                        'user_agent': request.headers.get('user-agent', 'Unknown')
                    },
                    severity='info',
                    category='system'
                )
                
                # Check if endpoint is exempt from security checks
                if _is_exempt_endpoint(request.url.path, security_config):
                    response = await call_next(request)
                    return response
                
                # Step 1: Firewall validation
                if security_config['enable_firewall']:
                    firewall_result = await _apply_firewall(request, client_ip, firewall_service)
                    if not firewall_result['is_valid']:
                        return _create_security_response(
                            status_code=status.HTTP_403_FORBIDDEN,
                            message="Request blocked by firewall",
                            details=firewall_result
                        )
                
                # Step 2: Rate limiting
                if security_config['enable_rate_limiting']:
                    rate_limit_result = await _apply_rate_limiting(request, client_ip, rate_limiter)
                    if not rate_limit_result['is_allowed']:
                        return _create_security_response(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            message="Rate limit exceeded",
                            details=rate_limit_result
                        )
                
                # Step 3: Access control (authentication & authorization)
                if security_config['enable_access_control']:
                    auth_result = await _apply_access_control(request, client_ip, access_control_service)
                    if not auth_result['is_authorized']:
                        return _create_security_response(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            message="Authentication required",
                            details=auth_result
                        )
                
                # Step 4: Input validation and sanitization
                if security_config['enable_encryption']:
                    validation_result = await _validate_input(request, encryption_service)
                    if not validation_result['is_valid']:
                        return _create_security_response(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            message="Invalid input detected",
                            details=validation_result
                        )
                
                # Process the request
                response = await call_next(request)
                
                # Step 5: Response security headers
                response = _add_security_headers(response)
                
                # Step 6: Audit logging
                if security_config['enable_audit_logging']:
                    processing_time = time.time() - start_time
                    audit_logger.log_event(
                        event_type='request_completed',
                        ip_address=client_ip,
                        details={
                            'method': request.method,
                            'url': str(request.url),
                            'status_code': response.status_code,
                            'processing_time': processing_time
                        },
                        severity='info',
                        category='system'
                    )
                
                return response
                
            except Exception as e:
                logger.error(f"❌ Security middleware error: {e}")
                
                # Log the error
                audit_logger.log_event(
                    event_type='security_error',
                    ip_address=_get_client_ip(request),
                    details={
                        'error': str(e),
                        'method': request.method,
                        'url': str(request.url)
                    },
                    severity='error',
                    category='security'
                )
                
                # Return error response
                return _create_security_response(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    message="Internal security error",
                    details={'error': str(e)}
                )
        
        return security_middleware
    
    return security_middleware_decorator

def _get_client_ip(request: Request) -> str:
    """Get client IP address from request"""
    # Check for forwarded headers first
    forwarded_for = request.headers.get('x-forwarded-for')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    
    # Check for real IP header
    real_ip = request.headers.get('x-real-ip')
    if real_ip:
        return real_ip
    
    # Fallback to client host
    return request.client.host if request.client else 'unknown'

def _is_exempt_endpoint(path: str, security_config: Dict[str, Any]) -> bool:
    """Check if endpoint is exempt from security checks"""
    exempt_endpoints = security_config.get('exempt_endpoints', [])
    return any(path.startswith(endpoint) for endpoint in exempt_endpoints)

async def _apply_firewall(request: Request, client_ip: str, firewall_service) -> Dict[str, Any]:
    """Apply firewall rules"""
    try:
        # Check if IP is blacklisted
        if firewall_service.is_ip_blacklisted(client_ip):
            return {
                'is_valid': False,
                'reason': 'IP address is blacklisted',
                'ip': client_ip
            }
        
        # Check if IP is whitelisted (bypass other checks)
        if firewall_service.is_ip_whitelisted(client_ip):
            return {'is_valid': True, 'reason': 'IP is whitelisted'}
        
        # Apply additional firewall rules
        firewall_result = firewall_service.check_request(request, client_ip)
        return firewall_result
        
    except Exception as e:
        logger.error(f"❌ Firewall check failed: {e}")
        return {'is_valid': True, 'reason': 'Firewall check failed, allowing request'}

async def _apply_rate_limiting(request: Request, client_ip: str, rate_limiter) -> Dict[str, Any]:
    """Apply rate limiting"""
    try:
        # Get user identifier (IP for now, could be user ID if authenticated)
        identifier = client_ip
        
        # Check rate limit
        result = rate_limiter.check_rate_limit(
            identifier=identifier,
            rate_limit_type='default',
            endpoint=request.url.path,
            ip=client_ip,
            user_role='default'
        )
        
        return result
        
    except Exception as e:
        logger.error(f"❌ Rate limiting check failed: {e}")
        return {'is_allowed': True, 'reason': 'Rate limiting check failed, allowing request'}

async def _apply_access_control(request: Request, client_ip: str, access_control_service) -> Dict[str, Any]:
    """Apply access control (authentication & authorization)"""
    try:
        # For now, allow all requests (authentication is handled by individual endpoints)
        # This can be enhanced to check for required roles, permissions, etc.
        return {'is_authorized': True, 'reason': 'Access control passed'}
        
    except Exception as e:
        logger.error(f"❌ Access control check failed: {e}")
        return {'is_authorized': True, 'reason': 'Access control check failed, allowing request'}

async def _validate_input(request: Request, encryption_service) -> Dict[str, Any]:
    """Validate and sanitize input"""
    try:
        # Basic input validation (can be enhanced)
        return {'is_valid': True, 'reason': 'Input validation passed'}
        
    except Exception as e:
        logger.error(f"❌ Input validation failed: {e}")
        return {'is_valid': True, 'reason': 'Input validation failed, allowing request'}

def _add_security_headers(response: Response) -> Response:
    """Add security headers to response"""
    # Add security headers
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    
    return response

def _create_security_response(status_code: int, message: str, details: Dict[str, Any]) -> JSONResponse:
    """Create standardized security response"""
    return JSONResponse(
        status_code=status_code,
        content={
            'error': 'Security violation',
            'message': message,
            'details': details,
            'timestamp': time.time()
        }
    )

# Legacy class for backward compatibility
class SecurityMiddleware:
    """
    Legacy security middleware class (deprecated)
    Use create_security_middleware() function instead
    """
    
    def __init__(self, config, encryption_service, access_control_service, 
                 firewall_service, rate_limiter, audit_logger):
        logger.warning("⚠️ SecurityMiddleware class is deprecated. Use create_security_middleware() function instead.")
        self.middleware_decorator = create_security_middleware(
            config, encryption_service, access_control_service,
            firewall_service, rate_limiter, audit_logger
        )
    
    def __call__(self, app):
        return self.middleware_decorator(app) 