"""
Predictive Analytics Service
Threat prediction and trend analysis
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
import logging
import time
from typing import Dict, Any, List, Optional
import json
from datetime import datetime, timedelta
import pickle
import os

logger = logging.getLogger(__name__)

class PredictiveAnalytics:
    """Predictive analytics for threat detection and trend analysis"""
    
    def __init__(self, ollama_integration=None, model_path: str = "models/"):
        self.ollama_integration = ollama_integration
        self.model_path = model_path
        self.scaler = StandardScaler()
        self.threat_classifier = None
        self.anomaly_detector = None
        self.trend_analyzer = None
        
        # Ensure model directory exists
        os.makedirs(model_path, exist_ok=True)
        
        # Load or initialize models
        self._load_models()
        
        # Feature names for threat classification
        self.feature_names = [
            'url_length', 'domain_age', 'suspicious_keywords',
            'redirect_count', 'ssl_score', 'reputation_score',
            'geographic_risk', 'asn_risk', 'content_risk',
            'header_anomalies', 'link_density', 'urgency_score'
        ]
    
    def _load_models(self):
        """Load pre-trained models or initialize new ones"""
        try:
            # Load threat classifier
            classifier_path = os.path.join(self.model_path, "threat_classifier.pkl")
            if os.path.exists(classifier_path):
                with open(classifier_path, 'rb') as f:
                    self.threat_classifier = pickle.load(f)
                logger.info("✅ Loaded pre-trained threat classifier")
            else:
                self.threat_classifier = RandomForestClassifier(n_estimators=100, random_state=42)
                logger.info("🆕 Initialized new threat classifier")
            
            # Load anomaly detector
            anomaly_path = os.path.join(self.model_path, "anomaly_detector.pkl")
            if os.path.exists(anomaly_path):
                with open(anomaly_path, 'rb') as f:
                    self.anomaly_detector = pickle.load(f)
                logger.info("✅ Loaded pre-trained anomaly detector")
            else:
                self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
                logger.info("🆕 Initialized new anomaly detector")
            
            # Load scaler
            scaler_path = os.path.join(self.model_path, "scaler.pkl")
            if os.path.exists(scaler_path):
                with open(scaler_path, 'rb') as f:
                    self.scaler = pickle.load(f)
                logger.info("✅ Loaded pre-trained scaler")
            
        except Exception as e:
            logger.error(f"Model loading failed: {e}")
            self._initialize_models()
    
    def _initialize_models(self):
        """Initialize new models"""
        self.threat_classifier = RandomForestClassifier(n_estimators=100, random_state=42)
        self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
    
    async def predict_threat_level(self, target: str, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Predict threat level for a target based on analysis result"""
        try:
            # Extract features from analysis result
            features = {
                'url_length': len(target),
                'suspicious_keywords': len(analysis_result.get('warnings', [])),
                'threat_level_score': self._get_threat_level_score(analysis_result.get('threat_level', 'low')),
                'confidence': analysis_result.get('confidence', 0.5),
                'detection_methods_count': len(analysis_result.get('detection_methods', []))
            }
            
            # Use existing predict_threat method
            prediction = await self.predict_threat(features)
            
            return {
                "target": target,
                "predicted_threat_level": prediction.get('threat_level', 'unknown'),
                "prediction_confidence": prediction.get('confidence', 0.5),
                "risk_factors": prediction.get('risk_factors', []),
                "analysis_method": "enhanced_predictive_analysis",
                "confidence": prediction.get('confidence', 0.5)  # Add this for compatibility
            }
            
        except Exception as e:
            logger.error(f"Predictive threat analysis failed: {e}")
            return {
                "target": target,
                "predicted_threat_level": "unknown",
                "prediction_confidence": 0.5,
                "risk_factors": [],
                "analysis_method": "error_fallback"
            }
    
    def _get_threat_level_score(self, threat_level: str) -> float:
        """Convert threat level to numeric score"""
        threat_scores = {
            'safe': 0.0,
            'low': 0.25,
            'medium': 0.5,
            'high': 0.75,
            'critical': 1.0
        }
        return threat_scores.get(threat_level.lower(), 0.5)
    
    async def predict_threat(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Predict threat probability for given features"""
        try:
            # Check if models are trained
            if not hasattr(self.scaler, 'mean_') or self.scaler.mean_ is None:
                logger.warning("⚠️ Models not trained yet, using fallback prediction")
                return self._fallback_prediction(features)
            
            # Extract features
            feature_vector = self._extract_features(features)
            
            # Scale features
            scaled_features = self.scaler.transform([feature_vector])
            
            # Predict threat probability
            threat_probability = self.threat_classifier.predict_proba(scaled_features)[0]
            
            # Detect anomalies
            anomaly_score = self.anomaly_detector.decision_function(scaled_features)[0]
            is_anomaly = self.anomaly_detector.predict(scaled_features)[0] == -1
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(threat_probability, anomaly_score)
            
            return {
                "threat_probability": float(threat_probability[1]),  # Probability of being malicious
                "anomaly_score": float(anomaly_score),
                "is_anomaly": bool(is_anomaly),
                "risk_score": float(risk_score),
                "threat_level": self._get_threat_level(risk_score),
                "confidence": self._calculate_confidence(threat_probability, anomaly_score),
                "prediction_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"Threat prediction failed: {e}")
            return self._fallback_prediction(features)
    
    def _fallback_prediction(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Fallback prediction when models are not trained"""
        try:
            # Simple heuristic-based prediction
            url_length = features.get('url_length', 0)
            suspicious_keywords = features.get('suspicious_keywords', 0)
            threat_level_score = features.get('threat_level_score', 0.5)
            
            # Calculate simple risk score
            risk_score = 0.0
            risk_factors = []
            
            if url_length > 100:
                risk_score += 0.2
                risk_factors.append("long_url")
            
            if suspicious_keywords > 2:
                risk_score += 0.3
                risk_factors.append("suspicious_keywords")
            
            if threat_level_score > 0.7:
                risk_score += 0.4
                risk_factors.append("high_threat_level")
            
            # Cap risk score
            risk_score = min(risk_score, 1.0)
            
            return {
                "threat_probability": risk_score,
                "anomaly_score": 0.0,
                "is_anomaly": risk_score > 0.5,
                "risk_score": risk_score,
                "threat_level": self._get_threat_level(risk_score),
                "confidence": 0.6,
                "prediction_time": time.time(),
                "risk_factors": risk_factors,
                "method": "fallback_heuristic"
            }
            
        except Exception as e:
            logger.error(f"Fallback prediction failed: {e}")
            return {
                "threat_probability": 0.5,
                "anomaly_score": 0.0,
                "is_anomaly": False,
                "risk_score": 0.5,
                "threat_level": "unknown",
                "confidence": 0.0,
                "prediction_time": time.time(),
                "error": str(e)
            }
    
    def _extract_features(self, features: Dict[str, Any]) -> List[float]:
        """Extract and normalize features for prediction"""
        feature_vector = []
        
        # URL features
        feature_vector.append(features.get('url_length', 0) / 1000.0)  # Normalize URL length
        feature_vector.append(features.get('domain_age', 365) / 365.0)  # Normalize domain age
        
        # Content features
        feature_vector.append(features.get('suspicious_keywords', 0) / 10.0)  # Normalize keyword count
        feature_vector.append(features.get('redirect_count', 0) / 5.0)  # Normalize redirect count
        
        # Security features
        feature_vector.append(features.get('ssl_score', 0) / 100.0)  # Normalize SSL score
        feature_vector.append(features.get('reputation_score', 50) / 100.0)  # Normalize reputation
        
        # Geographic features
        feature_vector.append(features.get('geographic_risk', 0) / 10.0)  # Normalize geographic risk
        feature_vector.append(features.get('asn_risk', 0) / 10.0)  # Normalize ASN risk
        
        # Content analysis features
        feature_vector.append(features.get('content_risk', 0) / 10.0)  # Normalize content risk
        feature_vector.append(features.get('header_anomalies', 0) / 5.0)  # Normalize header anomalies
        feature_vector.append(features.get('link_density', 0) / 100.0)  # Normalize link density
        feature_vector.append(features.get('urgency_score', 0) / 10.0)  # Normalize urgency score
        
        return feature_vector
    
    def _calculate_risk_score(self, threat_probability: np.ndarray, anomaly_score: float) -> float:
        """Calculate combined risk score"""
        # Combine threat probability and anomaly score
        threat_weight = 0.7
        anomaly_weight = 0.3
        
        # Normalize anomaly score to 0-1 range
        normalized_anomaly = max(0, min(1, (anomaly_score + 0.5) / 1.0))
        
        risk_score = (threat_probability[1] * threat_weight + 
                     normalized_anomaly * anomaly_weight)
        
        return min(1.0, max(0.0, risk_score))
    
    def _get_threat_level(self, risk_score: float) -> str:
        """Convert risk score to threat level"""
        if risk_score >= 0.8:
            return "critical"
        elif risk_score >= 0.6:
            return "high"
        elif risk_score >= 0.4:
            return "medium"
        elif risk_score >= 0.2:
            return "low"
        else:
            return "safe"
    
    def _calculate_confidence(self, threat_probability: np.ndarray, anomaly_score: float) -> float:
        """Calculate prediction confidence"""
        # Better confidence calculation that works for both safe and suspicious predictions
        threat_prob = threat_probability[1]
        
        # For safe predictions (low probability), use different logic
        if threat_prob < 0.3:
            # High confidence for clearly safe predictions
            threat_confidence = 0.8 + (0.3 - threat_prob) * 0.5  # 0.8-0.95 range for safe
        elif threat_prob > 0.7:
            # High confidence for clearly suspicious predictions
            threat_confidence = 0.8 + (threat_prob - 0.7) * 0.5  # 0.8-0.95 range for suspicious
        else:
            # Moderate confidence for uncertain predictions
            threat_confidence = 0.6 + abs(threat_prob - 0.5) * 0.4  # 0.6-0.8 range
        
        # Anomaly confidence
        anomaly_confidence = min(1.0, abs(anomaly_score) / 0.5)  # Normalize to 0-1
        
        # Combine confidences
        confidence = (threat_confidence * 0.7 + anomaly_confidence * 0.3)
        return min(1.0, max(0.0, confidence))
    
    async def analyze_trends(self, historical_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze threat trends from historical data"""
        try:
            if not historical_data:
                return {"error": "No historical data provided"}
            
            # Convert to DataFrame
            df = pd.DataFrame(historical_data)
            
            # Time-based analysis
            if 'timestamp' in df.columns:
                df['timestamp'] = pd.to_datetime(df['timestamp'])
                df['date'] = df['timestamp'].dt.date
                
                # Daily threat counts
                daily_threats = df[df['is_suspicious'] == True].groupby('date').size()
                
                # Trend analysis
                trend_analysis = self._analyze_time_trends(daily_threats)
            else:
                trend_analysis = {"error": "No timestamp data available"}
            
            # Feature importance analysis
            feature_importance = self._analyze_feature_importance(df)
            
            # Threat pattern analysis
            pattern_analysis = self._analyze_threat_patterns(df)
            
            return {
                "trend_analysis": trend_analysis,
                "feature_importance": feature_importance,
                "pattern_analysis": pattern_analysis,
                "summary": self._generate_trend_summary(trend_analysis, feature_importance)
            }
            
        except Exception as e:
            logger.error(f"Trend analysis failed: {e}")
            return {"error": f"Trend analysis failed: {str(e)}"}
    
    def _analyze_time_trends(self, daily_threats: pd.Series) -> Dict[str, Any]:
        """Analyze time-based trends"""
        if len(daily_threats) < 2:
            return {"error": "Insufficient data for trend analysis"}
        
        # Calculate trend
        x = np.arange(len(daily_threats))
        y = daily_threats.values
        
        # Linear regression for trend
        slope = np.polyfit(x, y, 1)[0]
        
        # Calculate moving average
        window_size = min(7, len(daily_threats) // 2)
        moving_avg = daily_threats.rolling(window=window_size, center=True).mean()
        
        return {
            "trend_direction": "increasing" if slope > 0 else "decreasing",
            "trend_strength": abs(slope),
            "average_threats_per_day": float(daily_threats.mean()),
            "peak_threats": int(daily_threats.max()),
            "moving_average": moving_avg.dropna().tolist(),
            "volatility": float(daily_threats.std())
        }
    
    def _analyze_feature_importance(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze feature importance for threat detection"""
        try:
            # Prepare features for importance analysis
            feature_columns = [col for col in self.feature_names if col in df.columns]
            
            if not feature_columns or 'is_suspicious' not in df.columns:
                return {"error": "Insufficient feature data"}
            
            # Calculate correlation with threat detection
            correlations = {}
            for feature in feature_columns:
                if feature in df.columns:
                    correlation = df[feature].corr(df['is_suspicious'])
                    correlations[feature] = float(correlation) if not pd.isna(correlation) else 0.0
            
            # Sort by absolute correlation
            sorted_features = sorted(correlations.items(), 
                                   key=lambda x: abs(x[1]), reverse=True)
            
            return {
                "top_features": sorted_features[:5],
                "all_correlations": correlations,
                "most_important": sorted_features[0][0] if sorted_features else None
            }
            
        except Exception as e:
            logger.error(f"Feature importance analysis failed: {e}")
            return {"error": str(e)}
    
    def _analyze_threat_patterns(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze patterns in threat data"""
        try:
            patterns = {
                "threat_types": {},
                "geographic_distribution": {},
                "time_patterns": {},
                "common_indicators": {}
            }
            
            # Analyze threat types
            if 'threat_level' in df.columns:
                threat_counts = df['threat_level'].value_counts()
                patterns["threat_types"] = threat_counts.to_dict()
            
            # Analyze geographic distribution
            if 'country' in df.columns:
                geo_counts = df[df['is_suspicious'] == True]['country'].value_counts()
                patterns["geographic_distribution"] = geo_counts.head(10).to_dict()
            
            # Analyze time patterns
            if 'timestamp' in df.columns:
                df['hour'] = pd.to_datetime(df['timestamp']).dt.hour
                hour_counts = df[df['is_suspicious'] == True]['hour'].value_counts()
                patterns["time_patterns"] = {
                    "peak_hours": hour_counts.head(3).index.tolist(),
                    "hourly_distribution": hour_counts.to_dict()
                }
            
            return patterns
            
        except Exception as e:
            logger.error(f"Pattern analysis failed: {e}")
            return {"error": str(e)}
    
    def _generate_trend_summary(self, trend_analysis: Dict[str, Any], 
                               feature_importance: Dict[str, Any]) -> str:
        """Generate human-readable trend summary"""
        summary_parts = []
        
        # Trend summary
        if "trend_direction" in trend_analysis:
            direction = trend_analysis["trend_direction"]
            strength = trend_analysis.get("trend_strength", 0)
            summary_parts.append(f"📈 Threat trend: {direction} (strength: {strength:.2f})")
        
        # Feature importance
        if "top_features" in feature_importance:
            top_feature = feature_importance["top_features"][0]
            summary_parts.append(f"🎯 Most important indicator: {top_feature[0]}")
        
        # Average threats
        if "average_threats_per_day" in trend_analysis:
            avg_threats = trend_analysis["average_threats_per_day"]
            summary_parts.append(f"📊 Average threats per day: {avg_threats:.1f}")
        
        return " | ".join(summary_parts)
    
    async def train_models(self, training_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Train models with new data"""
        try:
            if not training_data:
                return {"error": "No training data provided"}
            
            # Prepare training data
            X = []
            y = []
            
            for item in training_data:
                features = self._extract_features(item)
                X.append(features)
                y.append(1 if item.get('is_suspicious', False) else 0)
            
            X = np.array(X)
            y = np.array(y)
            
            # Fit scaler
            self.scaler.fit(X)
            X_scaled = self.scaler.transform(X)
            
            # Train threat classifier
            self.threat_classifier.fit(X_scaled, y)
            
            # Train anomaly detector
            self.anomaly_detector.fit(X_scaled)
            
            # Save models
            self._save_models()
            
            return {
                "status": "success",
                "training_samples": len(training_data),
                "model_accuracy": self.threat_classifier.score(X_scaled, y),
                "training_time": time.time()
            }
            
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return {"error": f"Training failed: {str(e)}"}
    
    def _save_models(self):
        """Save trained models"""
        try:
            # Save threat classifier
            with open(os.path.join(self.model_path, "threat_classifier.pkl"), 'wb') as f:
                pickle.dump(self.threat_classifier, f)
            
            # Save anomaly detector
            with open(os.path.join(self.model_path, "anomaly_detector.pkl"), 'wb') as f:
                pickle.dump(self.anomaly_detector, f)
            
            # Save scaler
            with open(os.path.join(self.model_path, "scaler.pkl"), 'wb') as f:
                pickle.dump(self.scaler, f)
            
            logger.info("✅ Models saved successfully")
            
        except Exception as e:
            logger.error(f"Model saving failed: {e}")
    
    async def get_prediction_explanation(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Get explanation for prediction"""
        try:
            feature_vector = self._extract_features(features)
            scaled_features = self.scaler.transform([feature_vector])
            
            # Get feature importance for this prediction
            if hasattr(self.threat_classifier, 'feature_importances_'):
                importances = self.threat_classifier.feature_importances_
                
                # Create feature importance mapping
                feature_importance = {}
                for i, feature_name in enumerate(self.feature_names):
                    if i < len(importances):
                        feature_importance[feature_name] = float(importances[i])
                
                # Sort by importance
                sorted_features = sorted(feature_importance.items(), 
                                       key=lambda x: x[1], reverse=True)
                
                return {
                    "top_contributing_factors": sorted_features[:3],
                    "feature_values": dict(zip(self.feature_names, feature_vector)),
                    "explanation": self._generate_explanation(sorted_features, features)
                }
            else:
                return {"error": "Model not trained yet"}
                
        except Exception as e:
            logger.error(f"Prediction explanation failed: {e}")
            return {"error": str(e)}
    
    def _generate_explanation(self, sorted_features: List[tuple], 
                             original_features: Dict[str, Any]) -> str:
        """Generate human-readable explanation"""
        explanations = []
        
        for feature_name, importance in sorted_features[:3]:
            if feature_name in original_features:
                value = original_features[feature_name]
                explanations.append(f"{feature_name}: {value} (importance: {importance:.3f})")
        
        return " | ".join(explanations) 