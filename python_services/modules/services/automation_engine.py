"""
Advanced Automation Engine
Custom rules, workflows, and automated threat response
"""

import logging
import time
import json
import asyncio
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime, timedelta
from enum import Enum
import re

logger = logging.getLogger(__name__)

class RuleType(Enum):
    """Rule types"""
    CONDITION = "condition"
    ACTION = "action"
    WORKFLOW = "workflow"
    SCHEDULE = "schedule"

class ActionType(Enum):
    """Action types"""
    BLOCK_IP = "block_ip"
    QUARANTINE_FILE = "quarantine_file"
    SEND_ALERT = "send_alert"
    UPDATE_FIREWALL = "update_firewall"
    ISOLATE_DEVICE = "isolate_device"
    ESCALATE_INCIDENT = "escalate_incident"
    CUSTOM_SCRIPT = "custom_script"

class AutomationEngine:
    """Advanced automation engine for custom rules and workflows"""
    
    def __init__(self):
        self.rules = {}
        self.workflows = {}
        self.schedules = {}
        self.action_handlers = {}
        self.execution_history = []
        
        # Initialize default action handlers
        self._initialize_action_handlers()
        
        # Rule execution statistics
        self.stats = {
            "total_executions": 0,
            "successful_executions": 0,
            "failed_executions": 0,
            "last_execution": None
        }
    
    def _initialize_action_handlers(self):
        """Initialize default action handlers"""
        self.action_handlers = {
            ActionType.BLOCK_IP.value: self._block_ip,
            ActionType.QUARANTINE_FILE.value: self._quarantine_file,
            ActionType.SEND_ALERT.value: self._send_alert,
            ActionType.UPDATE_FIREWALL.value: self._update_firewall,
            ActionType.ISOLATE_DEVICE.value: self._isolate_device,
            ActionType.ESCALATE_INCIDENT.value: self._escalate_incident,
            ActionType.CUSTOM_SCRIPT.value: self._execute_custom_script
        }
    
    async def create_rule(self, rule_config: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new automation rule"""
        try:
            rule_id = f"rule_{int(time.time())}"
            
            rule = {
                "id": rule_id,
                "name": rule_config.get("name", "Unnamed Rule"),
                "description": rule_config.get("description", ""),
                "type": rule_config.get("type", RuleType.CONDITION.value),
                "enabled": rule_config.get("enabled", True),
                "priority": rule_config.get("priority", 1),
                "conditions": rule_config.get("conditions", []),
                "actions": rule_config.get("actions", []),
                "created_at": datetime.now().isoformat(),
                "last_modified": datetime.now().isoformat(),
                "execution_count": 0,
                "success_count": 0
            }
            
            # Validate rule configuration
            validation_result = self._validate_rule(rule)
            if not validation_result["valid"]:
                return {"status": "error", "message": validation_result["message"]}
            
            self.rules[rule_id] = rule
            
            logger.info(f"✅ Rule created: {rule_id} - {rule['name']}")
            
            return {
                "status": "success",
                "rule_id": rule_id,
                "message": "Rule created successfully"
            }
            
        except Exception as e:
            logger.error(f"Rule creation failed: {e}")
            return {"status": "error", "message": str(e)}
    
    def _validate_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Validate rule configuration"""
        try:
            # Check required fields
            required_fields = ["name", "type", "conditions", "actions"]
            for field in required_fields:
                if field not in rule:
                    return {"valid": False, "message": f"Missing required field: {field}"}
            
            # Validate conditions
            for condition in rule["conditions"]:
                if not self._validate_condition(condition):
                    return {"valid": False, "message": f"Invalid condition: {condition}"}
            
            # Validate actions
            for action in rule["actions"]:
                if not self._validate_action(action):
                    return {"valid": False, "message": f"Invalid action: {action}"}
            
            return {"valid": True, "message": "Rule validation successful"}
            
        except Exception as e:
            return {"valid": False, "message": f"Validation error: {str(e)}"}
    
    def _validate_condition(self, condition: Dict[str, Any]) -> bool:
        """Validate condition configuration"""
        required_fields = ["field", "operator", "value"]
        return all(field in condition for field in required_fields)
    
    def _validate_action(self, action: Dict[str, Any]) -> bool:
        """Validate action configuration"""
        required_fields = ["type", "parameters"]
        if not all(field in action for field in required_fields):
            return False
        
        # Check if action type is supported
        return action["type"] in self.action_handlers
    
    async def create_workflow(self, workflow_config: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new automation workflow"""
        try:
            workflow_id = f"workflow_{int(time.time())}"
            
            workflow = {
                "id": workflow_id,
                "name": workflow_config.get("name", "Unnamed Workflow"),
                "description": workflow_config.get("description", ""),
                "enabled": workflow_config.get("enabled", True),
                "steps": workflow_config.get("steps", []),
                "triggers": workflow_config.get("triggers", []),
                "created_at": datetime.now().isoformat(),
                "last_modified": datetime.now().isoformat(),
                "execution_count": 0,
                "success_count": 0
            }
            
            # Validate workflow
            validation_result = self._validate_workflow(workflow)
            if not validation_result["valid"]:
                return {"status": "error", "message": validation_result["message"]}
            
            self.workflows[workflow_id] = workflow
            
            logger.info(f"✅ Workflow created: {workflow_id} - {workflow['name']}")
            
            return {
                "status": "success",
                "workflow_id": workflow_id,
                "message": "Workflow created successfully"
            }
            
        except Exception as e:
            logger.error(f"Workflow creation failed: {e}")
            return {"status": "error", "message": str(e)}
    
    def _validate_workflow(self, workflow: Dict[str, Any]) -> Dict[str, Any]:
        """Validate workflow configuration"""
        try:
            # Check required fields
            if "name" not in workflow:
                return {"valid": False, "message": "Missing workflow name"}
            
            if "steps" not in workflow or not workflow["steps"]:
                return {"valid": False, "message": "Workflow must have at least one step"}
            
            # Validate steps
            for i, step in enumerate(workflow["steps"]):
                if not self._validate_workflow_step(step):
                    return {"valid": False, "message": f"Invalid step {i}: {step}"}
            
            return {"valid": True, "message": "Workflow validation successful"}
            
        except Exception as e:
            return {"valid": False, "message": f"Validation error: {str(e)}"}
    
    def _validate_workflow_step(self, step: Dict[str, Any]) -> bool:
        """Validate workflow step"""
        required_fields = ["name", "type", "action"]
        return all(field in step for field in required_fields)
    
    async def execute_rules(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Execute rules against event data"""
        try:
            execution_results = {
                "executed_rules": [],
                "triggered_actions": [],
                "execution_time": time.time(),
                "success_count": 0,
                "error_count": 0
            }
            
            # Sort rules by priority (higher priority first)
            sorted_rules = sorted(self.rules.values(), 
                                key=lambda x: x.get("priority", 1), reverse=True)
            
            for rule in sorted_rules:
                if not rule.get("enabled", True):
                    continue
                
                # Check if rule conditions are met
                if await self._evaluate_conditions(rule["conditions"], event_data):
                    # Execute rule actions
                    rule_result = await self._execute_rule_actions(rule, event_data)
                    
                    execution_results["executed_rules"].append({
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "result": rule_result
                    })
                    
                    if rule_result["success"]:
                        execution_results["success_count"] += 1
                        rule["success_count"] += 1
                    else:
                        execution_results["error_count"] += 1
                    
                    rule["execution_count"] += 1
                    execution_results["triggered_actions"].extend(rule_result["actions"])
            
            # Update statistics
            self.stats["total_executions"] += 1
            self.stats["successful_executions"] += execution_results["success_count"]
            self.stats["failed_executions"] += execution_results["error_count"]
            self.stats["last_execution"] = datetime.now().isoformat()
            
            # Log execution
            self._log_execution(execution_results)
            
            return execution_results
            
        except Exception as e:
            logger.error(f"Rule execution failed: {e}")
            return {
                "executed_rules": [],
                "triggered_actions": [],
                "execution_time": time.time(),
                "success_count": 0,
                "error_count": 1,
                "error": str(e)
            }
    
    async def _evaluate_conditions(self, conditions: List[Dict[str, Any]], 
                                 event_data: Dict[str, Any]) -> bool:
        """Evaluate rule conditions"""
        try:
            for condition in conditions:
                field = condition.get("field")
                operator = condition.get("operator")
                value = condition.get("value")
                
                if field not in event_data:
                    return False
                
                event_value = event_data[field]
                
                if not self._evaluate_condition(event_value, operator, value):
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Condition evaluation failed: {e}")
            return False
    
    def _evaluate_condition(self, event_value: Any, operator: str, value: Any) -> bool:
        """Evaluate single condition"""
        try:
            if operator == "equals":
                return event_value == value
            elif operator == "not_equals":
                return event_value != value
            elif operator == "contains":
                return str(value) in str(event_value)
            elif operator == "not_contains":
                return str(value) not in str(event_value)
            elif operator == "greater_than":
                return float(event_value) > float(value)
            elif operator == "less_than":
                return float(event_value) < float(value)
            elif operator == "greater_than_or_equal":
                return float(event_value) >= float(value)
            elif operator == "less_than_or_equal":
                return float(event_value) <= float(value)
            elif operator == "regex":
                return bool(re.search(str(value), str(event_value)))
            elif operator == "in":
                return event_value in value if isinstance(value, list) else False
            elif operator == "not_in":
                return event_value not in value if isinstance(value, list) else False
            else:
                logger.warning(f"Unknown operator: {operator}")
                return False
                
        except Exception as e:
            logger.error(f"Condition evaluation error: {e}")
            return False
    
    async def _execute_rule_actions(self, rule: Dict[str, Any], 
                                  event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Execute rule actions"""
        try:
            result = {
                "success": True,
                "actions": [],
                "errors": []
            }
            
            for action in rule["actions"]:
                action_result = await self._execute_action(action, event_data)
                result["actions"].append(action_result)
                
                if not action_result["success"]:
                    result["success"] = False
                    result["errors"].append(action_result["error"])
            
            return result
            
        except Exception as e:
            logger.error(f"Action execution failed: {e}")
            return {
                "success": False,
                "actions": [],
                "errors": [str(e)]
            }
    
    async def _execute_action(self, action: Dict[str, Any], 
                            event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Execute single action"""
        try:
            action_type = action.get("type")
            parameters = action.get("parameters", {})
            
            if action_type not in self.action_handlers:
                return {
                    "success": False,
                    "action_type": action_type,
                    "error": f"Unknown action type: {action_type}"
                }
            
            # Execute action handler
            handler = self.action_handlers[action_type]
            result = await handler(parameters, event_data)
            
            return {
                "success": True,
                "action_type": action_type,
                "result": result
            }
            
        except Exception as e:
            logger.error(f"Action execution error: {e}")
            return {
                "success": False,
                "action_type": action.get("type", "unknown"),
                "error": str(e)
            }
    
    # Action handlers
    async def _block_ip(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Block IP address"""
        ip_address = parameters.get("ip_address") or event_data.get("ip_address")
        if not ip_address:
            return {"error": "No IP address provided"}
        
        # Simulate IP blocking
        logger.info(f"🚫 Blocking IP: {ip_address}")
        return {"status": "blocked", "ip": ip_address}
    
    async def _quarantine_file(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Quarantine file"""
        file_path = parameters.get("file_path") or event_data.get("file_path")
        if not file_path:
            return {"error": "No file path provided"}
        
        # Simulate file quarantine
        logger.info(f"📁 Quarantining file: {file_path}")
        return {"status": "quarantined", "file": file_path}
    
    async def _send_alert(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Send alert"""
        message = parameters.get("message", "Security alert triggered")
        recipients = parameters.get("recipients", ["admin@company.com"])
        
        # Simulate alert sending
        logger.info(f"🚨 Sending alert: {message} to {recipients}")
        return {"status": "sent", "message": message, "recipients": recipients}
    
    async def _update_firewall(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update firewall rules"""
        rule_type = parameters.get("rule_type", "block")
        target = parameters.get("target") or event_data.get("ip_address")
        
        # Simulate firewall update
        logger.info(f"🔥 Updating firewall: {rule_type} {target}")
        return {"status": "updated", "rule_type": rule_type, "target": target}
    
    async def _isolate_device(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Isolate device"""
        device_id = parameters.get("device_id") or event_data.get("device_id")
        
        # Simulate device isolation
        logger.info(f"🔒 Isolating device: {device_id}")
        return {"status": "isolated", "device_id": device_id}
    
    async def _escalate_incident(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Escalate incident"""
        severity = parameters.get("severity", "high")
        description = parameters.get("description", "Automated escalation")
        
        # Simulate incident escalation
        logger.info(f"📞 Escalating incident: {severity} - {description}")
        return {"status": "escalated", "severity": severity, "description": description}
    
    async def _execute_custom_script(self, parameters: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Execute custom script"""
        script_path = parameters.get("script_path")
        script_args = parameters.get("script_args", [])
        
        if not script_path:
            return {"error": "No script path provided"}
        
        # Simulate script execution
        logger.info(f"📜 Executing script: {script_path} with args {script_args}")
        return {"status": "executed", "script": script_path, "args": script_args}
    
    def _log_execution(self, execution_results: Dict[str, Any]):
        """Log execution results"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "execution_id": f"exec_{int(time.time())}",
            "results": execution_results
        }
        
        self.execution_history.append(log_entry)
        
        # Maintain history size (keep last 1000 executions)
        if len(self.execution_history) > 1000:
            self.execution_history = self.execution_history[-1000:]
    
    async def get_automation_stats(self) -> Dict[str, Any]:
        """Get automation statistics"""
        return {
            "rules": {
                "total": len(self.rules),
                "enabled": len([r for r in self.rules.values() if r.get("enabled", True)]),
                "disabled": len([r for r in self.rules.values() if not r.get("enabled", True)])
            },
            "workflows": {
                "total": len(self.workflows),
                "enabled": len([w for w in self.workflows.values() if w.get("enabled", True)]),
                "disabled": len([w for w in self.workflows.values() if not w.get("enabled", True)])
            },
            "execution_stats": self.stats,
            "recent_executions": self.execution_history[-10:] if self.execution_history else []
        }
    
    async def export_rules(self, format: str = "json") -> Dict[str, Any]:
        """Export automation rules"""
        try:
            if format.lower() == "json":
                export_data = json.dumps(self.rules, indent=2)
            else:
                return {"status": "error", "message": "Unsupported format"}
            
            return {
                "status": "success",
                "format": format,
                "rule_count": len(self.rules),
                "data": export_data
            }
            
        except Exception as e:
            logger.error(f"Rule export failed: {e}")
            return {"status": "error", "message": str(e)} 