"""
Enterprise Features Service
Multi-tenant support, compliance, and enterprise-grade features
"""

import logging
import time
import json
import hashlib
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from enum import Enum
import uuid

logger = logging.getLogger(__name__)

class ComplianceStandard(Enum):
    """Compliance standards"""
    GDPR = "gdpr"
    HIPAA = "hipaa"
    SOX = "sox"
    PCI_DSS = "pci_dss"
    ISO_27001 = "iso_27001"

class TenantRole(Enum):
    """Tenant roles"""
    SUPER_ADMIN = "super_admin"
    TENANT_ADMIN = "tenant_admin"
    SECURITY_ANALYST = "security_analyst"
    USER = "user"
    READ_ONLY = "read_only"

class EnterpriseFeatures:
    """Enterprise features for multi-tenant and compliance"""
    
    def __init__(self):
        self.tenants = {}
        self.compliance_reports = {}
        self.audit_logs = []
        self.data_retention_policies = {}
        
        # Initialize default compliance policies
        self._initialize_compliance_policies()
    
    def _initialize_compliance_policies(self):
        """Initialize default compliance policies"""
        self.compliance_policies = {
            ComplianceStandard.GDPR: {
                "data_retention_days": 2555,  # 7 years
                "encryption_required": True,
                "audit_logging": True,
                "data_processing_consent": True,
                "right_to_forget": True
            },
            ComplianceStandard.HIPAA: {
                "data_retention_days": 2555,  # 7 years
                "encryption_required": True,
                "audit_logging": True,
                "access_controls": True,
                "breach_notification": True
            },
            ComplianceStandard.SOX: {
                "data_retention_days": 2555,  # 7 years
                "audit_logging": True,
                "change_management": True,
                "access_reviews": True
            },
            ComplianceStandard.PCI_DSS: {
                "data_retention_days": 1095,  # 3 years
                "encryption_required": True,
                "audit_logging": True,
                "vulnerability_scanning": True,
                "penetration_testing": True
            }
        }
    
    async def create_tenant(self, tenant_info: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new tenant"""
        try:
            tenant_id = str(uuid.uuid4())
            
            tenant = {
                "id": tenant_id,
                "name": tenant_info.get("name", "Unknown Tenant"),
                "domain": tenant_info.get("domain"),
                "admin_email": tenant_info.get("admin_email"),
                "compliance_standards": tenant_info.get("compliance_standards", []),
                "max_users": tenant_info.get("max_users", 100),
                "storage_limit_gb": tenant_info.get("storage_limit_gb", 10),
                "created_at": datetime.now().isoformat(),
                "status": "active",
                "users": {},
                "settings": {
                    "data_retention_days": 2555,
                    "encryption_enabled": True,
                    "audit_logging": True,
                    "mfa_required": True,
                    "session_timeout_minutes": 30
                }
            }
            
            self.tenants[tenant_id] = tenant
            
            # Log tenant creation
            self._log_audit_event(
                tenant_id=tenant_id,
                event_type="tenant_created",
                user_id="system",
                details=tenant_info
            )
            
            return {
                "status": "success",
                "tenant_id": tenant_id,
                "message": "Tenant created successfully"
            }
            
        except Exception as e:
            logger.error(f"Tenant creation failed: {e}")
            return {"status": "error", "message": str(e)}
    
    async def add_user_to_tenant(self, tenant_id: str, user_info: Dict[str, Any]) -> Dict[str, Any]:
        """Add user to tenant"""
        try:
            if tenant_id not in self.tenants:
                return {"status": "error", "message": "Tenant not found"}
            
            tenant = self.tenants[tenant_id]
            
            # Check user limit
            if len(tenant["users"]) >= tenant["max_users"]:
                return {"status": "error", "message": "User limit reached"}
            
            user_id = str(uuid.uuid4())
            
            user = {
                "id": user_id,
                "email": user_info.get("email"),
                "name": user_info.get("name"),
                "role": user_info.get("role", TenantRole.USER.value),
                "created_at": datetime.now().isoformat(),
                "status": "active",
                "last_login": None,
                "permissions": self._get_role_permissions(user_info.get("role", TenantRole.USER.value))
            }
            
            tenant["users"][user_id] = user
            
            # Log user addition
            self._log_audit_event(
                tenant_id=tenant_id,
                event_type="user_added",
                user_id="admin",
                details={"user_email": user_info.get("email")}
            )
            
            return {
                "status": "success",
                "user_id": user_id,
                "message": "User added successfully"
            }
            
        except Exception as e:
            logger.error(f"User addition failed: {e}")
            return {"status": "error", "message": str(e)}
    
    def _get_role_permissions(self, role: str) -> List[str]:
        """Get permissions for a role"""
        permissions = {
            TenantRole.SUPER_ADMIN.value: [
                "manage_tenants", "manage_users", "view_all_data", "manage_compliance",
                "generate_reports", "system_configuration", "audit_logs"
            ],
            TenantRole.TENANT_ADMIN.value: [
                "manage_users", "view_tenant_data", "manage_compliance", "generate_reports",
                "audit_logs", "tenant_configuration"
            ],
            TenantRole.SECURITY_ANALYST.value: [
                "view_tenant_data", "analyze_threats", "generate_reports", "view_audit_logs"
            ],
            TenantRole.USER.value: [
                "analyze_urls", "upload_files", "view_own_data"
            ],
            TenantRole.READ_ONLY.value: [
                "view_own_data"
            ]
        }
        
        return permissions.get(role, [])
    
    async def generate_compliance_report(self, tenant_id: str, 
                                       standard: ComplianceStandard,
                                       start_date: str = None,
                                       end_date: str = None) -> Dict[str, Any]:
        """Generate compliance report for tenant"""
        try:
            if tenant_id not in self.tenants:
                return {"status": "error", "message": "Tenant not found"}
            
            tenant = self.tenants[tenant_id]
            
            # Set date range
            if not start_date:
                start_date = (datetime.now() - timedelta(days=30)).isoformat()
            if not end_date:
                end_date = datetime.now().isoformat()
            
            # Get audit logs for tenant
            tenant_logs = [log for log in self.audit_logs 
                          if log.get("tenant_id") == tenant_id and
                          start_date <= log.get("timestamp", "") <= end_date]
            
            # Generate compliance metrics
            compliance_metrics = self._calculate_compliance_metrics(
                tenant, standard, tenant_logs
            )
            
            # Create report
            report_id = str(uuid.uuid4())
            report = {
                "id": report_id,
                "tenant_id": tenant_id,
                "standard": standard.value,
                "start_date": start_date,
                "end_date": end_date,
                "generated_at": datetime.now().isoformat(),
                "metrics": compliance_metrics,
                "status": "compliant" if compliance_metrics["compliance_score"] >= 0.9 else "non_compliant"
            }
            
            self.compliance_reports[report_id] = report
            
            # Log report generation
            self._log_audit_event(
                tenant_id=tenant_id,
                event_type="compliance_report_generated",
                user_id="system",
                details={"report_id": report_id, "standard": standard.value}
            )
            
            return {
                "status": "success",
                "report_id": report_id,
                "report": report
            }
            
        except Exception as e:
            logger.error(f"Compliance report generation failed: {e}")
            return {"status": "error", "message": str(e)}
    
    def _calculate_compliance_metrics(self, tenant: Dict[str, Any], 
                                    standard: ComplianceStandard,
                                    logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate compliance metrics"""
        policy = self.compliance_policies.get(standard, {})
        
        metrics = {
            "compliance_score": 0.0,
            "data_retention_compliance": True,
            "encryption_compliance": True,
            "audit_logging_compliance": True,
            "access_control_compliance": True,
            "total_events": len(logs),
            "security_events": len([log for log in logs if log.get("event_type", "").startswith("security")]),
            "user_events": len([log for log in logs if log.get("event_type", "").startswith("user")]),
            "data_events": len([log for log in logs if log.get("event_type", "").startswith("data")])
        }
        
        # Check data retention compliance
        if policy.get("data_retention_days"):
            retention_days = policy["data_retention_days"]
            cutoff_date = datetime.now() - timedelta(days=retention_days)
            old_logs = [log for log in logs 
                       if datetime.fromisoformat(log.get("timestamp", "")) < cutoff_date]
            metrics["data_retention_compliance"] = len(old_logs) == 0
        
        # Check encryption compliance
        metrics["encryption_compliance"] = tenant["settings"].get("encryption_enabled", False)
        
        # Check audit logging compliance
        metrics["audit_logging_compliance"] = tenant["settings"].get("audit_logging", False)
        
        # Check access control compliance
        mfa_enabled = tenant["settings"].get("mfa_required", False)
        session_timeout = tenant["settings"].get("session_timeout_minutes", 0)
        metrics["access_control_compliance"] = mfa_enabled and session_timeout <= 30
        
        # Calculate overall compliance score
        compliance_checks = [
            metrics["data_retention_compliance"],
            metrics["encryption_compliance"],
            metrics["audit_logging_compliance"],
            metrics["access_control_compliance"]
        ]
        
        metrics["compliance_score"] = sum(compliance_checks) / len(compliance_checks)
        
        return metrics
    
    def _log_audit_event(self, tenant_id: str, event_type: str, 
                        user_id: str, details: Dict[str, Any]):
        """Log audit event"""
        event = {
            "id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "event_type": event_type,
            "user_id": user_id,
            "timestamp": datetime.now().isoformat(),
            "details": details,
            "hash": self._calculate_event_hash(tenant_id, event_type, user_id, details)
        }
        
        self.audit_logs.append(event)
        
        # Maintain audit log size (keep last 10000 events)
        if len(self.audit_logs) > 10000:
            self.audit_logs = self.audit_logs[-10000:]
    
    def _calculate_event_hash(self, tenant_id: str, event_type: str, 
                            user_id: str, details: Dict[str, Any]) -> str:
        """Calculate hash for audit event integrity"""
        event_string = f"{tenant_id}:{event_type}:{user_id}:{json.dumps(details, sort_keys=True)}"
        return hashlib.sha256(event_string.encode()).hexdigest()
    
    async def get_tenant_dashboard(self, tenant_id: str) -> Dict[str, Any]:
        """Get tenant dashboard data"""
        try:
            if tenant_id not in self.tenants:
                return {"status": "error", "message": "Tenant not found"}
            
            tenant = self.tenants[tenant_id]
            
            # Get recent audit logs
            recent_logs = [log for log in self.audit_logs 
                          if log.get("tenant_id") == tenant_id][-100:]
            
            # Calculate dashboard metrics
            dashboard = {
                "tenant_info": {
                    "name": tenant["name"],
                    "domain": tenant["domain"],
                    "status": tenant["status"],
                    "created_at": tenant["created_at"]
                },
                "user_metrics": {
                    "total_users": len(tenant["users"]),
                    "active_users": len([u for u in tenant["users"].values() 
                                       if u.get("status") == "active"]),
                    "recent_logins": len([u for u in tenant["users"].values() 
                                        if u.get("last_login")])
                },
                "security_metrics": {
                    "total_events": len(recent_logs),
                    "security_events": len([log for log in recent_logs 
                                          if log.get("event_type", "").startswith("security")]),
                    "compliance_score": self._calculate_tenant_compliance_score(tenant_id)
                },
                "recent_activity": recent_logs[-10:],
                "compliance_status": self._get_tenant_compliance_status(tenant_id)
            }
            
            return {
                "status": "success",
                "dashboard": dashboard
            }
            
        except Exception as e:
            logger.error(f"Dashboard generation failed: {e}")
            return {"status": "error", "message": str(e)}
    
    def _calculate_tenant_compliance_score(self, tenant_id: str) -> float:
        """Calculate overall compliance score for tenant"""
        try:
            tenant = self.tenants.get(tenant_id)
            if not tenant:
                return 0.0
            
            # Get compliance standards
            standards = tenant.get("compliance_standards", [])
            if not standards:
                return 1.0  # No compliance requirements
            
            # Calculate average compliance score across all standards
            total_score = 0.0
            for standard in standards:
                try:
                    standard_enum = ComplianceStandard(standard)
                    # Generate temporary report for scoring
                    logs = [log for log in self.audit_logs 
                           if log.get("tenant_id") == tenant_id]
                    metrics = self._calculate_compliance_metrics(tenant, standard_enum, logs)
                    total_score += metrics["compliance_score"]
                except:
                    continue
            
            return total_score / len(standards) if standards else 1.0
            
        except Exception as e:
            logger.error(f"Compliance score calculation failed: {e}")
            return 0.0
    
    def _get_tenant_compliance_status(self, tenant_id: str) -> Dict[str, Any]:
        """Get compliance status for tenant"""
        try:
            tenant = self.tenants.get(tenant_id)
            if not tenant:
                return {}
            
            standards = tenant.get("compliance_standards", [])
            status = {}
            
            for standard in standards:
                try:
                    standard_enum = ComplianceStandard(standard)
                    logs = [log for log in self.audit_logs 
                           if log.get("tenant_id") == tenant_id]
                    metrics = self._calculate_compliance_metrics(tenant, standard_enum, logs)
                    status[standard] = {
                        "compliant": metrics["compliance_score"] >= 0.9,
                        "score": metrics["compliance_score"],
                        "last_checked": datetime.now().isoformat()
                    }
                except:
                    status[standard] = {
                        "compliant": False,
                        "score": 0.0,
                        "last_checked": datetime.now().isoformat()
                    }
            
            return status
            
        except Exception as e:
            logger.error(f"Compliance status check failed: {e}")
            return {}
    
    async def export_audit_logs(self, tenant_id: str, 
                               start_date: str = None,
                               end_date: str = None,
                               format: str = "json") -> Dict[str, Any]:
        """Export audit logs for tenant"""
        try:
            if tenant_id not in self.tenants:
                return {"status": "error", "message": "Tenant not found"}
            
            # Filter logs by date range
            tenant_logs = [log for log in self.audit_logs 
                          if log.get("tenant_id") == tenant_id]
            
            if start_date:
                tenant_logs = [log for log in tenant_logs 
                              if log.get("timestamp", "") >= start_date]
            
            if end_date:
                tenant_logs = [log for log in tenant_logs 
                              if log.get("timestamp", "") <= end_date]
            
            # Export in requested format
            if format.lower() == "json":
                export_data = json.dumps(tenant_logs, indent=2)
            elif format.lower() == "csv":
                # Convert to CSV format
                import csv
                import io
                
                output = io.StringIO()
                if tenant_logs:
                    writer = csv.DictWriter(output, fieldnames=tenant_logs[0].keys())
                    writer.writeheader()
                    writer.writerows(tenant_logs)
                export_data = output.getvalue()
            else:
                return {"status": "error", "message": "Unsupported format"}
            
            # Log export
            self._log_audit_event(
                tenant_id=tenant_id,
                event_type="audit_logs_exported",
                user_id="system",
                details={"format": format, "record_count": len(tenant_logs)}
            )
            
            return {
                "status": "success",
                "format": format,
                "record_count": len(tenant_logs),
                "data": export_data
            }
            
        except Exception as e:
            logger.error(f"Audit log export failed: {e}")
            return {"status": "error", "message": str(e)} 