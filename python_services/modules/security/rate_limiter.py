"""
Rate Limiter Service for PhishGuard
Provides rate limiting per user, IP, and endpoint
"""

import time
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
from collections import defaultdict, deque
import threading

logger = logging.getLogger(__name__)

class RateLimiter:
    """
    Advanced rate limiter for PhishGuard
    Provides per-user, per-IP, and per-endpoint rate limiting
    """
    
    def __init__(self, config):
        self.config = config
        
        # Rate limit configurations
        self.rate_limits = {
            'default': {
                'requests_per_minute': 60,
                'requests_per_hour': 1000,
                'requests_per_day': 10000
            },
            'guest': {
                'requests_per_minute': 10,
                'requests_per_hour': 100,
                'requests_per_day': 1000
            },
            'user': {
                'requests_per_minute': 30,
                'requests_per_hour': 500,
                'requests_per_day': 5000
            },
            'analyst': {
                'requests_per_minute': 60,
                'requests_per_hour': 1000,
                'requests_per_day': 10000
            },
            'admin': {
                'requests_per_minute': 100,
                'requests_per_hour': 2000,
                'requests_per_day': 20000
            },
            'system': {
                'requests_per_minute': 1000,
                'requests_per_hour': 10000,
                'requests_per_day': 100000
            }
        }
        
        # Request tracking
        self.request_history = defaultdict(lambda: {
            'minute': deque(),
            'hour': deque(),
            'day': deque()
        })
        
        # IP-based rate limiting
        self.ip_limits = defaultdict(lambda: {
            'minute': deque(),
            'hour': deque(),
            'day': deque()
        })
        
        # Endpoint-based rate limiting
        self.endpoint_limits = defaultdict(lambda: {
            'minute': deque(),
            'hour': deque(),
            'day': deque()
        })
        
        # Thread lock for thread safety
        self.lock = threading.Lock()
        
        # Cleanup thread
        self.cleanup_thread = None
        self.running = True
        self._start_cleanup_thread()
        
        logger.info("⏱️ Rate limiter initialized")
    
    def _start_cleanup_thread(self):
        """Start background cleanup thread"""
        def cleanup_worker():
            while self.running:
                try:
                    time.sleep(60)  # Run every minute
                    self._cleanup_expired_entries()
                except Exception as e:
                    logger.error(f"❌ Cleanup thread error: {e}")
        
        self.cleanup_thread = threading.Thread(target=cleanup_worker, daemon=True)
        self.cleanup_thread.start()
    
    def check_rate_limit(self, identifier: str, rate_limit_type: str = 'default', 
                        endpoint: Optional[str] = None, ip: Optional[str] = None, 
                        user_role: Optional[str] = None) -> Dict[str, Any]:
        """
        Check rate limit for a given identifier
        
        Args:
            identifier: User ID or username
            rate_limit_type: Type of rate limit (guest, user, analyst, admin, system)
            endpoint: API endpoint being accessed
            ip: Client IP address
            
        Returns:
            Dict with rate limit status
        """
        try:
            with self.lock:
                current_time = time.time()
                
                # Get rate limit configuration based on user role
                if user_role and user_role in self.rate_limits:
                    limits = self.rate_limits[user_role]
                else:
                    limits = self.rate_limits.get(rate_limit_type, self.rate_limits['default'])
                
                # Check user-based rate limit
                user_result = self._check_user_rate_limit(identifier, limits, current_time)
                
                # Check IP-based rate limit
                ip_result = None
                if ip:
                    ip_result = self._check_ip_rate_limit(ip, limits, current_time)
                
                # Check endpoint-based rate limit
                endpoint_result = None
                if endpoint:
                    endpoint_result = self._check_endpoint_rate_limit(endpoint, limits, current_time)
                
                # Determine overall result
                is_allowed = user_result['is_allowed']
                if ip_result and not ip_result['is_allowed']:
                    is_allowed = False
                if endpoint_result and not endpoint_result['is_allowed']:
                    is_allowed = False
                
                # Calculate remaining requests
                remaining = min(
                    user_result['remaining'],
                    ip_result['remaining'] if ip_result else float('inf'),
                    endpoint_result['remaining'] if endpoint_result else float('inf')
                )
                
                # Generate response
                result = {
                    'is_allowed': is_allowed,
                    'remaining': int(remaining),
                    'reset_time': user_result['reset_time'],
                    'rate_limit_type': rate_limit_type,
                    'details': {
                        'user': user_result,
                        'ip': ip_result,
                        'endpoint': endpoint_result
                    }
                }
                
                if not is_allowed:
                    result['reason'] = self._get_rate_limit_reason(user_result, ip_result, endpoint_result)
                
                return result
                
        except Exception as e:
            logger.error(f"❌ Rate limit check failed: {e}")
            return {
                'is_allowed': True,  # Allow on error
                'remaining': 999,
                'reset_time': time.time() + 60,
                'error': str(e)
            }
    
    def _check_user_rate_limit(self, identifier: str, limits: Dict[str, int], current_time: float) -> Dict[str, Any]:
        """Check user-based rate limit"""
        history = self.request_history[identifier]
        
        # Clean old entries
        self._cleanup_history(history, current_time)
        
        # Count requests in each time window
        minute_count = len(history['minute'])
        hour_count = len(history['hour'])
        day_count = len(history['day'])
        
        # Check limits
        minute_allowed = minute_count < limits['requests_per_minute']
        hour_allowed = hour_count < limits['requests_per_hour']
        day_allowed = day_count < limits['requests_per_day']
        
        is_allowed = minute_allowed and hour_allowed and day_allowed
        
        # Add current request if allowed
        if is_allowed:
            history['minute'].append(current_time)
            history['hour'].append(current_time)
            history['day'].append(current_time)
        
        # Calculate remaining requests
        remaining = min(
            limits['requests_per_minute'] - minute_count,
            limits['requests_per_hour'] - hour_count,
            limits['requests_per_day'] - day_count
        )
        
        # Calculate reset time (next minute)
        reset_time = current_time + 60
        
        return {
            'is_allowed': is_allowed,
            'remaining': max(0, remaining),
            'reset_time': reset_time,
            'current_usage': {
                'minute': minute_count,
                'hour': hour_count,
                'day': day_count
            },
            'limits': limits
        }
    
    def _check_ip_rate_limit(self, ip: str, limits: Dict[str, int], current_time: float) -> Dict[str, Any]:
        """Check IP-based rate limit"""
        history = self.ip_limits[ip]
        
        # Clean old entries
        self._cleanup_history(history, current_time)
        
        # Count requests in each time window
        minute_count = len(history['minute'])
        hour_count = len(history['hour'])
        day_count = len(history['day'])
        
        # Check limits (use more restrictive limits for IP)
        ip_limits = {
            'requests_per_minute': limits['requests_per_minute'] // 2,
            'requests_per_hour': limits['requests_per_hour'] // 2,
            'requests_per_day': limits['requests_per_day'] // 2
        }
        
        minute_allowed = minute_count < ip_limits['requests_per_minute']
        hour_allowed = hour_count < ip_limits['requests_per_hour']
        day_allowed = day_count < ip_limits['requests_per_day']
        
        is_allowed = minute_allowed and hour_allowed and day_allowed
        
        # Add current request if allowed
        if is_allowed:
            history['minute'].append(current_time)
            history['hour'].append(current_time)
            history['day'].append(current_time)
        
        # Calculate remaining requests
        remaining = min(
            ip_limits['requests_per_minute'] - minute_count,
            ip_limits['requests_per_hour'] - hour_count,
            ip_limits['requests_per_day'] - day_count
        )
        
        return {
            'is_allowed': is_allowed,
            'remaining': max(0, remaining),
            'current_usage': {
                'minute': minute_count,
                'hour': hour_count,
                'day': day_count
            },
            'limits': ip_limits
        }
    
    def _check_endpoint_rate_limit(self, endpoint: str, limits: Dict[str, int], current_time: float) -> Dict[str, Any]:
        """Check endpoint-based rate limit"""
        history = self.endpoint_limits[endpoint]
        
        # Clean old entries
        self._cleanup_history(history, current_time)
        
        # Count requests in each time window
        minute_count = len(history['minute'])
        hour_count = len(history['hour'])
        day_count = len(history['day'])
        
        # Check limits (use more restrictive limits for endpoints)
        endpoint_limits = {
            'requests_per_minute': limits['requests_per_minute'] // 3,
            'requests_per_hour': limits['requests_per_hour'] // 3,
            'requests_per_day': limits['requests_per_day'] // 3
        }
        
        minute_allowed = minute_count < endpoint_limits['requests_per_minute']
        hour_allowed = hour_count < endpoint_limits['requests_per_hour']
        day_allowed = day_count < endpoint_limits['requests_per_day']
        
        is_allowed = minute_allowed and hour_allowed and day_allowed
        
        # Add current request if allowed
        if is_allowed:
            history['minute'].append(current_time)
            history['hour'].append(current_time)
            history['day'].append(current_time)
        
        # Calculate remaining requests
        remaining = min(
            endpoint_limits['requests_per_minute'] - minute_count,
            endpoint_limits['requests_per_hour'] - hour_count,
            endpoint_limits['requests_per_day'] - day_count
        )
        
        return {
            'is_allowed': is_allowed,
            'remaining': max(0, remaining),
            'current_usage': {
                'minute': minute_count,
                'hour': hour_count,
                'day': day_count
            },
            'limits': endpoint_limits
        }
    
    def _cleanup_history(self, history: Dict[str, deque], current_time: float):
        """Clean up expired entries from history"""
        # Remove entries older than 1 minute
        while history['minute'] and current_time - history['minute'][0] > 60:
            history['minute'].popleft()
        
        # Remove entries older than 1 hour
        while history['hour'] and current_time - history['hour'][0] > 3600:
            history['hour'].popleft()
        
        # Remove entries older than 1 day
        while history['day'] and current_time - history['day'][0] > 86400:
            history['day'].popleft()
    
    def _cleanup_expired_entries(self):
        """Clean up expired entries from all histories"""
        try:
            current_time = time.time()
            
            with self.lock:
                # Clean up user histories
                for identifier in list(self.request_history.keys()):
                    self._cleanup_history(self.request_history[identifier], current_time)
                    # Remove empty histories
                    if (not self.request_history[identifier]['minute'] and 
                        not self.request_history[identifier]['hour'] and 
                        not self.request_history[identifier]['day']):
                        del self.request_history[identifier]
                
                # Clean up IP histories
                for ip in list(self.ip_limits.keys()):
                    self._cleanup_history(self.ip_limits[ip], current_time)
                    if (not self.ip_limits[ip]['minute'] and 
                        not self.ip_limits[ip]['hour'] and 
                        not self.ip_limits[ip]['day']):
                        del self.ip_limits[ip]
                
                # Clean up endpoint histories
                for endpoint in list(self.endpoint_limits.keys()):
                    self._cleanup_history(self.endpoint_limits[endpoint], current_time)
                    if (not self.endpoint_limits[endpoint]['minute'] and 
                        not self.endpoint_limits[endpoint]['hour'] and 
                        not self.endpoint_limits[endpoint]['day']):
                        del self.endpoint_limits[endpoint]
            
            logger.debug("🧹 Cleaned up expired rate limit entries")
            
        except Exception as e:
            logger.error(f"❌ Cleanup failed: {e}")
    
    def _get_rate_limit_reason(self, user_result: Dict, ip_result: Optional[Dict], 
                              endpoint_result: Optional[Dict]) -> str:
        """Get reason for rate limit rejection"""
        reasons = []
        
        if not user_result['is_allowed']:
            reasons.append("User rate limit exceeded")
        
        if ip_result and not ip_result['is_allowed']:
            reasons.append("IP rate limit exceeded")
        
        if endpoint_result and not endpoint_result['is_allowed']:
            reasons.append("Endpoint rate limit exceeded")
        
        return "; ".join(reasons)
    
    def get_rate_limit_status(self, identifier: str) -> Dict[str, Any]:
        """Get current rate limit status for an identifier"""
        try:
            with self.lock:
                if identifier not in self.request_history:
                    return {
                        'identifier': identifier,
                        'has_history': False,
                        'current_usage': {'minute': 0, 'hour': 0, 'day': 0}
                    }
                
                current_time = time.time()
                history = self.request_history[identifier]
                
                # Clean old entries
                self._cleanup_history(history, current_time)
                
                return {
                    'identifier': identifier,
                    'has_history': True,
                    'current_usage': {
                        'minute': len(history['minute']),
                        'hour': len(history['hour']),
                        'day': len(history['day'])
                    },
                    'last_request': history['minute'][-1] if history['minute'] else None
                }
                
        except Exception as e:
            logger.error(f"❌ Failed to get rate limit status: {e}")
            return {'error': str(e)}
    
    def reset_rate_limit(self, identifier: str) -> bool:
        """Reset rate limit for an identifier"""
        try:
            with self.lock:
                if identifier in self.request_history:
                    del self.request_history[identifier]
                    logger.info(f"🔄 Reset rate limit for: {identifier}")
                    return True
                return False
        except Exception as e:
            logger.error(f"❌ Failed to reset rate limit: {e}")
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get rate limiter statistics"""
        try:
            with self.lock:
                return {
                    'active_users': len(self.request_history),
                    'active_ips': len(self.ip_limits),
                    'active_endpoints': len(self.endpoint_limits),
                    'total_requests_tracked': sum(
                        len(history['minute']) + len(history['hour']) + len(history['day'])
                        for history in self.request_history.values()
                    )
                }
        except Exception as e:
            logger.error(f"❌ Failed to get statistics: {e}")
            return {}
    
    def shutdown(self):
        """Shutdown the rate limiter"""
        self.running = False
        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=5)
        logger.info("⏱️ Rate limiter shutdown") 