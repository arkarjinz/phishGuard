"""
Analytics Service for Dashboard Data Collection
Tracks user activity, threats, and system usage for dashboard analytics
"""

import logging
import json
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import uuid

logger = logging.getLogger(__name__)

class AnalyticsService:
    """Service for collecting and analyzing user activity data"""
    
    def __init__(self, config=None):
        self.config = config
        self.analytics_file = "analytics_data.json"
        self.load_analytics_data()
    
    def load_analytics_data(self):
        """Load analytics data from file"""
        try:
            with open(self.analytics_file, 'r') as f:
                self.analytics_data = json.load(f)
                
            # Convert users lists back to sets in daily_stats (JSON doesn't support sets)
            for date_str, daily_stats in self.analytics_data.get("daily_stats", {}).items():
                if "users" in daily_stats and isinstance(daily_stats["users"], list):
                    daily_stats["users"] = set(daily_stats["users"])
                    
        except FileNotFoundError:
            self.analytics_data = {
                "users": {},
                "system_stats": {
                    "total_analyses": 0,
                    "total_threats": 0,
                    "total_files": 0,
                    "start_date": datetime.now().isoformat()
                },
                "daily_stats": {},
                "threat_types": {
                    "phishing_emails": 0,
                    "suspicious_urls": 0,
                    "malicious_files": 0,
                    "social_engineering": 0
                }
            }
            self.save_analytics_data()
    
    def save_analytics_data(self):
        """Save analytics data to file"""
        try:
            # Create a copy of analytics data for serialization
            data_to_save = {}
            for key, value in self.analytics_data.items():
                if key == "daily_stats":
                    # Convert sets to lists for JSON serialization
                    daily_stats_copy = {}
                    for date_str, daily_stats in value.items():
                        daily_stats_copy[date_str] = daily_stats.copy()
                        if "users" in daily_stats_copy[date_str] and isinstance(daily_stats_copy[date_str]["users"], set):
                            daily_stats_copy[date_str]["users"] = list(daily_stats_copy[date_str]["users"])
                    data_to_save[key] = daily_stats_copy
                else:
                    data_to_save[key] = value
            
            with open(self.analytics_file, 'w') as f:
                json.dump(data_to_save, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Error saving analytics data: {e}")
    
    def track_user_activity(self, user_id: str, activity_type: str, metadata: Dict[str, Any] = None):
        """Track user activity for analytics"""
        try:
            if user_id not in self.analytics_data["users"]:
                self.analytics_data["users"][user_id] = {
                    "total_analyses": 0,
                    "threats_detected": 0,
                    "files_scanned": 0,
                    "last_activity": datetime.now().isoformat(),
                    "activities": []
                }
            
            user_data = self.analytics_data["users"][user_id]
            user_data["last_activity"] = datetime.now().isoformat()
            
            # Track activity
            activity = {
                "id": str(uuid.uuid4()),
                "type": activity_type,
                "timestamp": datetime.now().isoformat(),
                "metadata": metadata or {}
            }
            user_data["activities"].append(activity)
            
            # Update user stats
            if activity_type == "analysis":
                user_data["total_analyses"] += 1
                self.analytics_data["system_stats"]["total_analyses"] += 1
            
            if activity_type == "threat_detected":
                user_data["threats_detected"] += 1
                self.analytics_data["system_stats"]["total_threats"] += 1
                
                # Track threat type
                threat_type = metadata.get("threat_type", "unknown")
                if threat_type in self.analytics_data["threat_types"]:
                    self.analytics_data["threat_types"][threat_type] += 1
            
            if activity_type == "file_upload":
                user_data["files_scanned"] += 1
                self.analytics_data["system_stats"]["total_files"] += 1
            
            # Update daily stats
            today = datetime.now().strftime("%Y-%m-%d")
            if today not in self.analytics_data["daily_stats"]:
                self.analytics_data["daily_stats"][today] = {
                    "analyses": 0,
                    "threats": 0,
                    "files": 0,
                    "users": set()
                }
            
            daily_stats = self.analytics_data["daily_stats"][today]
            daily_stats["users"].add(user_id)
            
            if activity_type == "analysis":
                daily_stats["analyses"] += 1
            elif activity_type == "threat_detected":
                daily_stats["threats"] += 1
            elif activity_type == "file_upload":
                daily_stats["files"] += 1
            
            # Keep users as a set for operations, only convert to list when needed for serialization
            # daily_stats["users"] = list(daily_stats["users"])  # Removed this line
            
            self.save_analytics_data()
            logger.info(f"📊 Tracked activity for user {user_id}: {activity_type}")
            
        except Exception as e:
            logger.error(f"Error tracking user activity: {e}")
    
    def get_user_summary(self, user_id: str) -> Dict[str, Any]:
        """Get summary statistics for a specific user"""
        try:
            if user_id not in self.analytics_data["users"]:
                return {
                    "total_analyses": 0,
                    "threats_detected": 0,
                    "files_scanned": 0,
                    "active_sessions": 0,
                    "last_activity": None
                }
            
            user_data = self.analytics_data["users"][user_id]
            
            # Calculate active sessions (activities in last hour)
            active_sessions = 0
            try:
                last_activity = datetime.fromisoformat(user_data["last_activity"])
                if (datetime.now() - last_activity).total_seconds() < 3600:
                    active_sessions = 1
            except Exception as e:
                logger.warning(f"Could not calculate active sessions for user {user_id}: {e}")
                active_sessions = 0
            
            return {
                "total_analyses": user_data["total_analyses"],
                "threats_detected": user_data["threats_detected"],
                "files_scanned": user_data["files_scanned"],
                "active_sessions": active_sessions,
                "last_activity": user_data["last_activity"]
            }
            
        except Exception as e:
            logger.error(f"Error getting user summary: {e}")
            return {}
    
    def get_user_activity(self, user_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Get recent activity for a specific user"""
        try:
            if user_id not in self.analytics_data["users"]:
                return []
            
            user_data = self.analytics_data["users"][user_id]
            activities = user_data["activities"]
            
            # Sort by timestamp (most recent first)
            activities.sort(key=lambda x: x["timestamp"], reverse=True)
            
            return activities[:limit]
            
        except Exception as e:
            logger.error(f"Error getting user activity: {e}")
            return []
    
    def get_analytics(self, period: str = "30d") -> Dict[str, Any]:
        """Get analytics data for charts"""
        try:
            # Calculate date range
            end_date = datetime.now()
            if period == "7d":
                start_date = end_date - timedelta(days=7)
            elif period == "30d":
                start_date = end_date - timedelta(days=30)
            else:  # 90d
                start_date = end_date - timedelta(days=90)
            
            # Filter daily stats by date range
            filtered_stats = {}
            for date_str, stats in self.analytics_data["daily_stats"].items():
                date = datetime.strptime(date_str, "%Y-%m-%d")
                if start_date <= date <= end_date:
                    filtered_stats[date_str] = stats
            
            # Prepare chart data
            threat_trends = {
                "labels": list(filtered_stats.keys()),
                "datasets": [{
                    "label": "Threats Detected",
                    "data": [stats["threats"] for stats in filtered_stats.values()],
                    "borderColor": "rgb(239, 68, 68)",
                    "backgroundColor": "rgba(239, 68, 68, 0.1)"
                }]
            }
            
            threat_types = {
                "labels": ["Phishing Emails", "Suspicious URLs", "Malicious Files", "Social Engineering"],
                "datasets": [{
                    "data": [
                        self.analytics_data["threat_types"]["phishing_emails"],
                        self.analytics_data["threat_types"]["suspicious_urls"],
                        self.analytics_data["threat_types"]["malicious_files"],
                        self.analytics_data["threat_types"]["social_engineering"]
                    ],
                    "backgroundColor": ["#ef4444", "#f59e0b", "#10b981", "#8b5cf6"]
                }]
            }
            
            return {
                "threat_trends": threat_trends,
                "threat_types": threat_types,
                "period": period,
                "total_threats": self.analytics_data["system_stats"]["total_threats"]
            }
            
        except Exception as e:
            logger.error(f"Error getting analytics: {e}")
            return {}
    
    def get_system_stats(self) -> Dict[str, Any]:
        """Get overall system statistics"""
        try:
            return {
                "total_analyses": self.analytics_data["system_stats"]["total_analyses"],
                "total_threats": self.analytics_data["system_stats"]["total_threats"],
                "total_files": self.analytics_data["system_stats"]["total_files"],
                "total_users": len(self.analytics_data["users"]),
                "start_date": self.analytics_data["system_stats"]["start_date"],
                "threat_types": self.analytics_data["threat_types"]
            }
            
        except Exception as e:
            logger.error(f"Error getting system stats: {e}")
            return {} 