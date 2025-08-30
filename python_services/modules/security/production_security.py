"""
Production Security for PhishGuard
HTTPS enforcement, request timeouts, logging, and monitoring
"""

import os
import logging
import time
import json
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
from collections import defaultdict
import threading
import requests
from fastapi import Request, Response, HTTPException, status
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

class ProductionSecurity:
    """Production security features for PhishGuard"""
    
    def __init__(self, config):
        self.config = config
        self.environment = os.getenv('NODE_ENV', 'development').lower()
        self.is_production = self.environment == 'production'
        
        # Security monitoring
        self.auth_failures = defaultdict(int)
        self.rate_limit_violations = defaultdict(int)
        self.security_events = []
        self.monitoring_lock = threading.Lock()
        
        # Request timeout configuration
        self.request_timeout = int(os.getenv('REQUEST_TIMEOUT_SECONDS', '30'))
        self.nodejs_timeout = int(os.getenv('NODEJS_TIMEOUT_SECONDS', '10'))
        
        # Security thresholds
        self.max_auth_failures_per_hour = int(os.getenv('MAX_AUTH_FAILURES_PER_HOUR', '100'))
        self.max_rate_limit_violations_per_hour = int(os.getenv('MAX_RATE_LIMIT_VIOLATIONS_PER_HOUR', '50'))
        
        # Cleanup thread
        self.cleanup_thread = None
        self.running = True
        self._start_cleanup_thread()
        
        logger.info(f"🛡️ Production security initialized for {self.environment} environment")
    
    def _start_cleanup_thread(self):
        """Start background cleanup thread"""
        def cleanup_worker():
            while self.running:
                try:
                    time.sleep(3600)  # Run every hour
                    self._cleanup_old_records()
                except Exception as e:
                    logger.error(f"❌ Cleanup thread error: {e}")
        
        self.cleanup_thread = threading.Thread(target=cleanup_worker, daemon=True)
        self.cleanup_thread.start()
    
    def enforce_https(self, request: Request) -> bool:
        """Enforce HTTPS in production"""
        if not self.is_production:
            return True
        
        # Check if request is using HTTPS
        if request.url.scheme != 'https':
            logger.warning(f"⚠️ HTTPS enforcement: Request from {request.client.host} not using HTTPS")
            return False
        
        # Check for secure headers
        forwarded_proto = request.headers.get('X-Forwarded-Proto')
        if forwarded_proto and forwarded_proto != 'https':
            logger.warning(f"⚠️ HTTPS enforcement: X-Forwarded-Proto is not HTTPS")
            return False
        
        return True
    
    def validate_request_timeout(self, request: Request) -> bool:
        """Validate request timeout settings"""
        # Check if request has been running too long
        if hasattr(request, 'start_time'):
            elapsed = time.time() - request.start_time
            if elapsed > self.request_timeout:
                logger.warning(f"⚠️ Request timeout exceeded: {elapsed}s")
                return False
        
        return True
    
    def log_security_event(self, event_type: str, details: Dict[str, Any], severity: str = 'info'):
        """Log security events with structured logging"""
        event = {
            'timestamp': datetime.utcnow().isoformat(),
            'event_type': event_type,
            'severity': severity,
            'details': details,
            'environment': self.environment
        }
        
        with self.monitoring_lock:
            self.security_events.append(event)
            
            # Keep only last 1000 events
            if len(self.security_events) > 1000:
                self.security_events = self.security_events[-1000:]
        
        # Log to standard logging
        log_message = f"🔒 Security Event: {event_type} - {json.dumps(details)}"
        if severity == 'error':
            logger.error(log_message)
        elif severity == 'warning':
            logger.warning(log_message)
        else:
            logger.info(log_message)
    
    def record_auth_failure(self, user_id: str, ip_address: str, reason: str):
        """Record authentication failure"""
        key = f"{ip_address}:{user_id}"
        
        with self.monitoring_lock:
            self.auth_failures[key] += 1
        
        self.log_security_event('auth_failure', {
            'user_id': user_id,
            'ip_address': ip_address,
            'reason': reason,
            'failure_count': self.auth_failures[key]
        }, 'warning')
        
        # Check if threshold exceeded
        if self.auth_failures[key] >= self.max_auth_failures_per_hour:
            self.log_security_event('auth_failure_threshold_exceeded', {
                'user_id': user_id,
                'ip_address': ip_address,
                'failure_count': self.auth_failures[key],
                'threshold': self.max_auth_failures_per_hour
            }, 'error')
    
    def record_rate_limit_violation(self, user_id: str, ip_address: str, endpoint: str):
        """Record rate limit violation"""
        key = f"{ip_address}:{user_id}:{endpoint}"
        
        with self.monitoring_lock:
            self.rate_limit_violations[key] += 1
        
        self.log_security_event('rate_limit_violation', {
            'user_id': user_id,
            'ip_address': ip_address,
            'endpoint': endpoint,
            'violation_count': self.rate_limit_violations[key]
        }, 'warning')
        
        # Check if threshold exceeded
        if self.rate_limit_violations[key] >= self.max_rate_limit_violations_per_hour:
            self.log_security_event('rate_limit_threshold_exceeded', {
                'user_id': user_id,
                'ip_address': ip_address,
                'endpoint': endpoint,
                'violation_count': self.rate_limit_violations[key],
                'threshold': self.max_rate_limit_violations_per_hour
            }, 'error')
    
    def monitor_nodejs_health(self) -> Dict[str, Any]:
        """Monitor Node.js backend health"""
        try:
            start_time = time.time()
            response = requests.get(
                f"{os.getenv('NODEJS_BASE_URL', 'http://localhost:8080')}/health",
                timeout=self.nodejs_timeout
            )
            response_time = time.time() - start_time
            
            health_status = {
                'status': 'healthy' if response.status_code == 200 else 'unhealthy',
                'response_time': response_time,
                'status_code': response.status_code,
                'timestamp': datetime.utcnow().isoformat()
            }
            
            if response.status_code != 200:
                self.log_security_event('nodejs_health_check_failed', health_status, 'error')
            elif response_time > self.nodejs_timeout:
                self.log_security_event('nodejs_slow_response', health_status, 'warning')
            
            return health_status
            
        except Exception as e:
            health_status = {
                'status': 'unreachable',
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat()
            }
            self.log_security_event('nodejs_unreachable', health_status, 'error')
            return health_status
    
    def get_security_metrics(self) -> Dict[str, Any]:
        """Get security metrics for monitoring"""
        with self.monitoring_lock:
            # Calculate metrics for last hour
            one_hour_ago = datetime.utcnow() - timedelta(hours=1)
            recent_events = [
                event for event in self.security_events
                if datetime.fromisoformat(event['timestamp']) > one_hour_ago
            ]
            
            auth_failures = sum(1 for event in recent_events if event['event_type'] == 'auth_failure')
            rate_limit_violations = sum(1 for event in recent_events if event['event_type'] == 'rate_limit_violation')
            security_alerts = sum(1 for event in recent_events if event['severity'] == 'error')
            
            return {
                'auth_failures_last_hour': auth_failures,
                'rate_limit_violations_last_hour': rate_limit_violations,
                'security_alerts_last_hour': security_alerts,
                'total_security_events': len(self.security_events),
                'active_auth_failures': len(self.auth_failures),
                'active_rate_limit_violations': len(self.rate_limit_violations),
                'environment': self.environment,
                'is_production': self.is_production,
                'timestamp': datetime.utcnow().isoformat()
            }
    
    def _cleanup_old_records(self):
        """Clean up old security records"""
        one_hour_ago = time.time() - 3600
        
        with self.monitoring_lock:
            # Clean up old auth failures
            expired_auth_failures = [
                key for key in self.auth_failures.keys()
                if self.auth_failures[key] < 1  # Reset counters
            ]
            for key in expired_auth_failures:
                del self.auth_failures[key]
            
            # Clean up old rate limit violations
            expired_rate_limit_violations = [
                key for key in self.rate_limit_violations.keys()
                if self.rate_limit_violations[key] < 1  # Reset counters
            ]
            for key in expired_rate_limit_violations:
                del self.rate_limit_violations[key]
            
            # Clean up old security events (keep last 24 hours)
            one_day_ago = datetime.utcnow() - timedelta(days=1)
            self.security_events = [
                event for event in self.security_events
                if datetime.fromisoformat(event['timestamp']) > one_day_ago
            ]
        
        logger.info(f"🧹 Cleaned up {len(expired_auth_failures)} auth failures and {len(expired_rate_limit_violations)} rate limit violations")
    
    def shutdown(self):
        """Shutdown production security"""
        self.running = False
        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=5)
        logger.info("🛡️ Production security shutdown")

class SecurityMiddleware:
    """Security middleware for production"""
    
    def __init__(self, production_security: ProductionSecurity):
        self.production_security = production_security
    
    async def __call__(self, request: Request, call_next):
        """Process request through security middleware"""
        # Record request start time
        request.start_time = time.time()
        
        # Enforce HTTPS in production
        if not self.production_security.enforce_https(request):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"error": "HTTPS required in production"}
            )
        
        # Validate request timeout
        if not self.production_security.validate_request_timeout(request):
            return JSONResponse(
                status_code=status.HTTP_408_REQUEST_TIMEOUT,
                content={"error": "Request timeout"}
            )
        
        # Process request
        response = await call_next(request)
        
        # Add security headers
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        return response 