"""
Audit Logger Service for PhishGuard
Provides comprehensive security event logging and audit trails
"""

import json
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
from pathlib import Path
import threading
from collections import deque
import hashlib

logger = logging.getLogger(__name__)

class AuditLogger:
    """
    Advanced audit logger for PhishGuard
    Provides comprehensive security event logging and audit trails
    """
    
    def __init__(self, config):
        self.config = config
        
        # Audit log file
        self.log_dir = Path(config.BASE_DIR) / "logs"
        self.log_dir.mkdir(exist_ok=True)
        self.audit_log_file = self.log_dir / "audit.log"
        self.security_log_file = self.log_dir / "security.log"
        
        # In-memory audit trail (for real-time access)
        self.audit_trail = deque(maxlen=10000)  # Keep last 10,000 events
        self.security_events = deque(maxlen=5000)  # Keep last 5,000 security events
        
        # Thread lock for thread safety
        self.lock = threading.Lock()
        
        # Event categories
        self.event_categories = {
            'authentication': ['login', 'logout', 'failed_login', 'password_change', 'account_lock'],
            'authorization': ['permission_denied', 'role_change', 'access_granted', 'access_revoked'],
            'data_access': ['file_upload', 'file_download', 'url_analysis', 'report_generated'],
            'security': ['threat_detected', 'rate_limit_exceeded', 'suspicious_activity', 'ip_blocked'],
            'system': ['service_start', 'service_stop', 'configuration_change', 'backup_created'],
            'user_management': ['user_created', 'user_deleted', 'user_modified', 'session_created']
        }
        
        # Initialize logger
        self._setup_logging()
        
        logger.info("📊 Audit logger initialized")
    
    def _setup_logging(self):
        """Setup file logging for audit events"""
        try:
            # Create formatters
            audit_formatter = logging.Formatter(
                '%(asctime)s | %(levelname)s | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            # Setup audit file handler
            audit_handler = logging.FileHandler(self.audit_log_file)
            audit_handler.setFormatter(audit_formatter)
            audit_handler.setLevel(logging.INFO)
            
            # Setup security file handler
            security_handler = logging.FileHandler(self.security_log_file)
            security_handler.setFormatter(audit_formatter)
            security_handler.setLevel(logging.WARNING)
            
            # Create audit logger
            self.audit_logger = logging.getLogger('audit')
            self.audit_logger.addHandler(audit_handler)
            self.audit_logger.setLevel(logging.INFO)
            self.audit_logger.propagate = False
            
            # Create security logger
            self.security_logger = logging.getLogger('security')
            self.security_logger.addHandler(security_handler)
            self.security_logger.setLevel(logging.WARNING)
            self.security_logger.propagate = False
            
        except Exception as e:
            logger.error(f"❌ Failed to setup audit logging: {e}")
    
    def log_event(self, event_type: str, user_id: Optional[str] = None, 
                  username: Optional[str] = None, ip_address: Optional[str] = None,
                  details: Optional[Dict[str, Any]] = None, severity: str = 'info',
                  category: str = 'system') -> str:
        """
        Log an audit event
        
        Args:
            event_type: Type of event
            user_id: User ID (if applicable)
            username: Username (if applicable)
            ip_address: Client IP address (if applicable)
            details: Additional event details
            severity: Event severity (info, warning, error, critical)
            category: Event category
            
        Returns:
            Event ID
        """
        try:
            # Generate event ID
            event_id = self._generate_event_id()
            
            # Create event record
            event = {
                'event_id': event_id,
                'timestamp': datetime.now().isoformat(),
                'event_type': event_type,
                'category': category,
                'severity': severity,
                'user_id': user_id,
                'username': username,
                'ip_address': ip_address,
                'details': details or {},
                'session_id': self._get_session_id()
            }
            
            # Add to in-memory trail
            with self.lock:
                self.audit_trail.append(event)
                
                # Add to security events if security-related
                if category == 'security' or severity in ['warning', 'error', 'critical']:
                    self.security_events.append(event)
            
            # Log to file
            log_message = self._format_log_message(event)
            
            if severity == 'info':
                self.audit_logger.info(log_message)
            elif severity == 'warning':
                self.audit_logger.warning(log_message)
                self.security_logger.warning(log_message)
            elif severity == 'error':
                self.audit_logger.error(log_message)
                self.security_logger.error(log_message)
            elif severity == 'critical':
                self.audit_logger.critical(log_message)
                self.security_logger.critical(log_message)
            
            logger.debug(f"📝 Logged event: {event_type} (ID: {event_id})")
            
            return event_id
            
        except Exception as e:
            logger.error(f"❌ Failed to log event: {e}")
            return None
    
    def log_authentication_event(self, event_type: str, username: str, 
                                ip_address: str, success: bool, 
                                details: Optional[Dict[str, Any]] = None) -> str:
        """Log authentication-related events"""
        severity = 'info' if success else 'warning'
        
        event_details = {
            'success': success,
            'event_type': event_type,
            **(details or {})
        }
        
        return self.log_event(
            event_type=event_type,
            username=username,
            ip_address=ip_address,
            details=event_details,
            severity=severity,
            category='authentication'
        )
    
    def log_security_event(self, event_type: str, threat_level: str,
                          ip_address: str, details: Optional[Dict[str, Any]] = None) -> str:
        """Log security-related events"""
        severity_map = {
            'low': 'info',
            'medium': 'warning',
            'high': 'error',
            'critical': 'critical'
        }
        
        severity = severity_map.get(threat_level, 'warning')
        
        event_details = {
            'threat_level': threat_level,
            'event_type': event_type,
            **(details or {})
        }
        
        return self.log_event(
            event_type=event_type,
            ip_address=ip_address,
            details=event_details,
            severity=severity,
            category='security'
        )
    
    def log_data_access_event(self, event_type: str, user_id: str, username: str,
                             resource_type: str, resource_id: str,
                             details: Optional[Dict[str, Any]] = None) -> str:
        """Log data access events"""
        event_details = {
            'resource_type': resource_type,
            'resource_id': resource_id,
            'event_type': event_type,
            **(details or {})
        }
        
        return self.log_event(
            event_type=event_type,
            user_id=user_id,
            username=username,
            details=event_details,
            severity='info',
            category='data_access'
        )
    
    def log_user_management_event(self, event_type: str, admin_user: str,
                                 target_user: str, details: Optional[Dict[str, Any]] = None) -> str:
        """Log user management events"""
        event_details = {
            'admin_user': admin_user,
            'target_user': target_user,
            'event_type': event_type,
            **(details or {})
        }
        
        return self.log_event(
            event_type=event_type,
            username=admin_user,
            details=event_details,
            severity='info',
            category='user_management'
        )
    
    def get_audit_trail(self, start_time: Optional[datetime] = None,
                       end_time: Optional[datetime] = None,
                       category: Optional[str] = None,
                       username: Optional[str] = None,
                       limit: int = 100) -> List[Dict[str, Any]]:
        """Get audit trail with filters"""
        try:
            with self.lock:
                events = list(self.audit_trail)
            
            # Apply filters
            filtered_events = []
            
            for event in events:
                event_time = datetime.fromisoformat(event['timestamp'])
                
                # Time filter
                if start_time and event_time < start_time:
                    continue
                if end_time and event_time > end_time:
                    continue
                
                # Category filter
                if category and event['category'] != category:
                    continue
                
                # Username filter
                if username and event.get('username') != username:
                    continue
                
                filtered_events.append(event)
            
            # Sort by timestamp (newest first)
            filtered_events.sort(key=lambda x: x['timestamp'], reverse=True)
            
            # Apply limit
            return filtered_events[:limit]
            
        except Exception as e:
            logger.error(f"❌ Failed to get audit trail: {e}")
            return []
    
    def get_security_events(self, start_time: Optional[datetime] = None,
                           end_time: Optional[datetime] = None,
                           severity: Optional[str] = None,
                           limit: int = 50) -> List[Dict[str, Any]]:
        """Get security events with filters"""
        try:
            with self.lock:
                events = list(self.security_events)
            
            # Apply filters
            filtered_events = []
            
            for event in events:
                event_time = datetime.fromisoformat(event['timestamp'])
                
                # Time filter
                if start_time and event_time < start_time:
                    continue
                if end_time and event_time > end_time:
                    continue
                
                # Severity filter
                if severity and event['severity'] != severity:
                    continue
                
                filtered_events.append(event)
            
            # Sort by timestamp (newest first)
            filtered_events.sort(key=lambda x: x['timestamp'], reverse=True)
            
            # Apply limit
            return filtered_events[:limit]
            
        except Exception as e:
            logger.error(f"❌ Failed to get security events: {e}")
            return []
    
    def get_user_activity(self, username: str, days: int = 7) -> List[Dict[str, Any]]:
        """Get user activity for the specified number of days"""
        try:
            start_time = datetime.now() - timedelta(days=days)
            
            return self.get_audit_trail(
                start_time=start_time,
                username=username,
                limit=1000
            )
            
        except Exception as e:
            logger.error(f"❌ Failed to get user activity: {e}")
            return []
    
    def get_security_statistics(self, days: int = 7) -> Dict[str, Any]:
        """Get security statistics for the specified number of days"""
        try:
            start_time = datetime.now() - timedelta(days=days)
            
            security_events = self.get_security_events(start_time=start_time, limit=10000)
            
            # Calculate statistics
            stats = {
                'total_security_events': len(security_events),
                'events_by_severity': {},
                'events_by_category': {},
                'events_by_type': {},
                'top_ips': {},
                'top_users': {}
            }
            
            for event in security_events:
                # Severity breakdown
                severity = event['severity']
                stats['events_by_severity'][severity] = stats['events_by_severity'].get(severity, 0) + 1
                
                # Category breakdown
                category = event['category']
                stats['events_by_category'][category] = stats['events_by_category'].get(category, 0) + 1
                
                # Event type breakdown
                event_type = event['event_type']
                stats['events_by_type'][event_type] = stats['events_by_type'].get(event_type, 0) + 1
                
                # Top IPs
                if event.get('ip_address'):
                    ip = event['ip_address']
                    stats['top_ips'][ip] = stats['top_ips'].get(ip, 0) + 1
                
                # Top users
                if event.get('username'):
                    username = event['username']
                    stats['top_users'][username] = stats['top_users'].get(username, 0) + 1
            
            # Sort top lists
            stats['top_ips'] = dict(sorted(stats['top_ips'].items(), key=lambda x: x[1], reverse=True)[:10])
            stats['top_users'] = dict(sorted(stats['top_users'].items(), key=lambda x: x[1], reverse=True)[:10])
            
            return stats
            
        except Exception as e:
            logger.error(f"❌ Failed to get security statistics: {e}")
            return {}
    
    def export_audit_log(self, start_time: Optional[datetime] = None,
                        end_time: Optional[datetime] = None,
                        format: str = 'json') -> str:
        """Export audit log to file"""
        try:
            events = self.get_audit_trail(start_time=start_time, end_time=end_time, limit=10000)
            
            if format == 'json':
                export_file = self.log_dir / f"audit_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(export_file, 'w') as f:
                    json.dump(events, f, indent=2)
            else:
                export_file = self.log_dir / f"audit_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
                with open(export_file, 'w') as f:
                    for event in events:
                        f.write(f"{event['timestamp']} | {event['event_type']} | {event.get('username', 'N/A')} | {event.get('ip_address', 'N/A')}\n")
            
            logger.info(f"📤 Exported audit log to: {export_file}")
            return str(export_file)
            
        except Exception as e:
            logger.error(f"❌ Failed to export audit log: {e}")
            return None
    
    def cleanup_old_logs(self, days: int = 30):
        """Clean up old log files"""
        try:
            cutoff_time = datetime.now() - timedelta(days=days)
            
            # Clean up export files
            for log_file in self.log_dir.glob("audit_export_*.json"):
                file_time = datetime.fromtimestamp(log_file.stat().st_mtime)
                if file_time < cutoff_time:
                    log_file.unlink()
                    logger.info(f"🗑️ Deleted old export file: {log_file}")
            
            for log_file in self.log_dir.glob("audit_export_*.txt"):
                file_time = datetime.fromtimestamp(log_file.stat().st_mtime)
                if file_time < cutoff_time:
                    log_file.unlink()
                    logger.info(f"🗑️ Deleted old export file: {log_file}")
            
        except Exception as e:
            logger.error(f"❌ Failed to cleanup old logs: {e}")
    
    def _generate_event_id(self) -> str:
        """Generate unique event ID"""
        timestamp = datetime.now().isoformat()
        random_suffix = hashlib.md5(f"{timestamp}{threading.get_ident()}".encode()).hexdigest()[:8]
        return f"{timestamp.replace(':', '').replace('-', '').replace('.', '')}_{random_suffix}"
    
    def _format_log_message(self, event: Dict[str, Any]) -> str:
        """Format event for logging"""
        parts = [
            f"EVENT_ID={event['event_id']}",
            f"TYPE={event['event_type']}",
            f"CATEGORY={event['category']}",
            f"SEVERITY={event['severity']}"
        ]
        
        if event.get('username'):
            parts.append(f"USER={event['username']}")
        
        if event.get('ip_address'):
            parts.append(f"IP={event['ip_address']}")
        
        if event.get('details'):
            details_str = json.dumps(event['details'])
            parts.append(f"DETAILS={details_str}")
        
        return " | ".join(parts)
    
    def _get_session_id(self) -> Optional[str]:
        """Get current session ID (if available)"""
        # This would be implemented based on your session management
        return None 