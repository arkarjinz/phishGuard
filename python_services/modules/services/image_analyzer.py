"""
Enhanced Image Analyzer with Ollama Vision Integration
Combines traditional image analysis with AI-powered vision insights
"""

import cv2
import numpy as np
import logging
import base64
import io
from PIL import Image, ImageDraw, ImageFont
import pytesseract
from typing import Dict, Any, List, Optional, Tuple
import time
import asyncio
import json
import re

logger = logging.getLogger(__name__)

class EnhancedImageAnalyzer:
    """Enhanced image analysis with Ollama vision integration"""
    
    def __init__(self, ollama_integration=None):
        self.ollama_integration = ollama_integration
        self.suspicious_colors = [
            (255, 0, 0),    # Red - urgency
            (255, 165, 0),  # Orange - warning
            (255, 255, 0),  # Yellow - caution
        ]
        
        self.suspicious_patterns = [
            r'login',
            r'password',
            r'account',
            r'verify',
            r'secure',
            r'bank',
            r'paypal',
            r'credit.*card',
            r'social.*security',
            r'urgent',
            r'action.*required'
        ]
        
        # Initialize OCR if available
        try:
            pytesseract.get_tesseract_version()
            self.ocr_available = True
            logger.info("✅ Tesseract OCR available")
        except:
            self.ocr_available = False
            logger.warning("⚠️ Tesseract OCR not available")
    
    async def analyze_image_comprehensive(self, image_data: str, context: str = "") -> Dict[str, Any]:
        """Comprehensive image analysis with AI vision integration"""
        try:
            # Handle base64 image data
            if image_data.startswith('data:image') or len(image_data) > 1000:  # Likely base64
                # Decode base64 to temporary file
                import base64
                import tempfile
                import os
                
                # Remove data URL prefix if present
                if image_data.startswith('data:image'):
                    image_data = image_data.split(',')[1]
                
                # Decode base64
                try:
                    image_bytes = base64.b64decode(image_data)
                except Exception as e:
                    logger.error(f"Failed to decode base64 image: {e}")
                    return {
                        "is_suspicious": True,
                        "threat_level": "unknown",
                        "confidence": 0.0,
                        "warnings": ["Invalid image data"],
                        "detection_methods": ["error_fallback"],
                        "analysis_time": time.time()
                    }
                
                # Create temporary file
                with tempfile.NamedTemporaryFile(delete=False, suffix='.png') as temp_file:
                    temp_file.write(image_bytes)
                    temp_file_path = temp_file.name
                
                try:
                    # Traditional analysis
                    traditional_analysis = await self._perform_traditional_analysis(temp_file_path)
                    
                    # AI vision analysis (if Ollama is available)
                    vision_analysis = {}
                    if self.ollama_integration and self.ollama_integration.available:
                        try:
                            vision_analysis = await self.ollama_integration.analyze_image_with_vision(temp_file_path, context)
                            logger.info("✅ AI vision analysis completed")
                        except Exception as e:
                            logger.warning(f"⚠️ AI vision analysis failed: {e}")
                    
                    # Combine results
                    combined_result = self._combine_analysis_results(traditional_analysis, vision_analysis)
                    
                    return combined_result
                    
                finally:
                    # Clean up temporary file
                    try:
                        os.unlink(temp_file_path)
                    except:
                        pass
            else:
                # Treat as file path
                traditional_analysis = await self._perform_traditional_analysis(image_data)
                
                # AI vision analysis (if Ollama is available)
                vision_analysis = {}
                if self.ollama_integration and self.ollama_integration.available:
                    try:
                        vision_analysis = await self.ollama_integration.analyze_image_with_vision(image_data, context)
                        logger.info("✅ AI vision analysis completed")
                    except Exception as e:
                        logger.warning(f"⚠️ AI vision analysis failed: {e}")
                
                # Combine results
                combined_result = self._combine_analysis_results(traditional_analysis, vision_analysis)
                
                return combined_result
            
        except Exception as e:
            logger.error(f"Comprehensive image analysis failed: {e}")
            return {
                "is_suspicious": True,
                "threat_level": "unknown",
                "confidence": 0.0,
                "warnings": ["Analysis error"],
                "detection_methods": ["error_fallback"],
                "analysis_time": time.time()
            }
    
    async def _perform_traditional_analysis(self, image_path: str) -> Dict[str, Any]:
        """Perform traditional image analysis"""
        analysis_result = {
            "is_suspicious": False,
            "threat_level": "low",
            "confidence": 0.0,
            "warnings": [],
            "detection_methods": [],
            "visual_analysis": {},
            "text_analysis": {},
            "color_analysis": {},
            "layout_analysis": {},
            "analysis_time": time.time()
        }
        
        try:
            # Load image
            image = cv2.imread(image_path)
            if image is None:
                raise ValueError("Failed to load image")
            
            # Visual analysis
            visual_analysis = self._analyze_visual_elements(image)
            analysis_result["visual_analysis"] = visual_analysis
            
            if visual_analysis.get("suspicious_elements"):
                analysis_result["is_suspicious"] = True
                analysis_result["threat_level"] = "medium"
                analysis_result["warnings"].extend(visual_analysis["suspicious_elements"])
                analysis_result["detection_methods"].append("visual_analysis")
            
            # Text analysis (OCR)
            if self.ocr_available:
                text_analysis = self._analyze_text_content(image_path)
                analysis_result["text_analysis"] = text_analysis
                
                if text_analysis.get("suspicious_text"):
                    analysis_result["is_suspicious"] = True
                    analysis_result["threat_level"] = max(analysis_result["threat_level"], "medium")
                    analysis_result["warnings"].extend(text_analysis["suspicious_text"])
                    analysis_result["detection_methods"].append("text_analysis")
            
            # Color analysis
            color_analysis = self._analyze_colors(image)
            analysis_result["color_analysis"] = color_analysis
            
            if color_analysis.get("suspicious_colors"):
                analysis_result["warnings"].extend(color_analysis["suspicious_colors"])
                analysis_result["detection_methods"].append("color_analysis")
            
            # Layout analysis
            layout_analysis = self._analyze_layout(image)
            analysis_result["layout_analysis"] = layout_analysis
            
            if layout_analysis.get("suspicious_layout"):
                analysis_result["warnings"].extend(layout_analysis["suspicious_layout"])
                analysis_result["detection_methods"].append("layout_analysis")
            
            # Calculate confidence
            analysis_result["confidence"] = self._calculate_confidence(analysis_result)
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"Traditional image analysis failed: {e}")
            analysis_result["warnings"].append(f"Analysis error: {str(e)}")
            return analysis_result
    
    def _combine_analysis_results(self, traditional: Dict[str, Any], vision: Dict[str, Any]) -> Dict[str, Any]:
        """Combine traditional and AI vision analysis results"""
        combined = traditional.copy()
        
        # Add vision analysis if available
        if vision and not vision.get("error"):
            combined["vision_analysis"] = vision.get("vision_analysis", {})
            combined["ai_confidence"] = vision.get("ai_confidence", 0.0)
            combined["detected_elements"] = vision.get("detected_elements", [])
            combined["threat_indicators"] = vision.get("threat_indicators", [])
            combined["ai_recommendations"] = vision.get("ai_recommendations", [])
            
            # Enhance confidence with AI insights
            if vision.get("ai_confidence", 0) > 0.7:
                combined["confidence"] = min(combined["confidence"] + 0.15, 0.95)
            
            # Add AI warnings
            vision_analysis = vision.get("vision_analysis", {})
            if vision_analysis.get("threat_indicators"):
                combined["warnings"].extend(vision_analysis["threat_indicators"])
            
            # Update threat level based on AI analysis
            ai_threat_level = vision_analysis.get("threat_level", "low")
            combined["threat_level"] = self._get_higher_threat_level(
                combined["threat_level"], ai_threat_level
            )
            
            combined["detection_methods"].append("ai_vision")
        
        return combined
    
    def _get_higher_threat_level(self, level1: str, level2: str) -> str:
        """Get the higher threat level between two levels"""
        threat_hierarchy = ["low", "medium", "high", "critical"]
        try:
            index1 = threat_hierarchy.index(level1.lower())
            index2 = threat_hierarchy.index(level2.lower())
            return threat_hierarchy[max(index1, index2)]
        except ValueError:
            return "unknown"
    
    def _analyze_visual_elements(self, image: np.ndarray) -> Dict[str, Any]:
        """Analyze visual elements in the image"""
        result = {
            "suspicious_elements": [],
            "forms_detected": False,
            "buttons_detected": False,
            "logos_detected": False,
            "suspicious_objects": []
        }
        
        try:
            # Convert to grayscale for processing
            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
            
            # Detect forms (rectangular shapes)
            forms = self._detect_forms(gray)
            if forms:
                result["forms_detected"] = True
                result["suspicious_elements"].append("Login forms detected")
            
            # Detect buttons
            buttons = self._detect_buttons(gray)
            if buttons:
                result["buttons_detected"] = True
                result["suspicious_elements"].append("Interactive buttons detected")
            
            # Detect logos
            logos = self._detect_logos(image)
            if logos:
                result["logos_detected"] = True
                result["suspicious_elements"].append("Brand logos detected")
            
            # Detect suspicious objects
            suspicious_objects = self._detect_suspicious_objects(image)
            if suspicious_objects:
                result["suspicious_objects"] = suspicious_objects
                result["suspicious_elements"].extend(suspicious_objects)
            
            return result
            
        except Exception as e:
            logger.error(f"Visual analysis failed: {e}")
            return result
    
    def _detect_forms(self, gray_image: np.ndarray) -> List[Tuple[int, int, int, int]]:
        """Detect form-like rectangular shapes"""
        try:
            # Edge detection
            edges = cv2.Canny(gray_image, 50, 150)
            
            # Find contours
            contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            
            forms = []
            for contour in contours:
                    # Approximate contour to polygon
                    epsilon = 0.02 * cv2.arcLength(contour, True)
                    approx = cv2.approxPolyDP(contour, epsilon, True)
                    
                    # Check if it's a rectangle (4 corners)
                    if len(approx) == 4:
                        x, y, w, h = cv2.boundingRect(approx)
                    # Check if it's a reasonable size for a form
                    if 50 < w < 500 and 20 < h < 200:
                        forms.append((x, y, w, h))
            
            return forms
            
        except Exception as e:
            logger.error(f"Form detection failed: {e}")
            return []
    
    def _detect_buttons(self, gray_image: np.ndarray) -> List[Tuple[int, int, int, int]]:
        """Detect button-like elements"""
        try:
            # Threshold to find dark regions
            _, thresh = cv2.threshold(gray_image, 127, 255, cv2.THRESH_BINARY_INV)
            
            # Find contours
            contours, _ = cv2.findContours(thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            
            buttons = []
            for contour in contours:
                x, y, w, h = cv2.boundingRect(contour)
                # Check if it's button-sized
                if 20 < w < 200 and 10 < h < 50:
                    buttons.append((x, y, w, h))
            
            return buttons
            
        except Exception as e:
            logger.error(f"Button detection failed: {e}")
            return []
    
    def _detect_logos(self, image: np.ndarray) -> List[str]:
        """Detect potential logos in the image"""
        try:
            # Convert to different color spaces for logo detection
            hsv = cv2.cvtColor(image, cv2.COLOR_BGR2HSV)
            
            # Look for common logo colors (blue, red, green)
            logo_colors = []
            
            # Blue logos
            lower_blue = np.array([100, 50, 50])
            upper_blue = np.array([130, 255, 255])
            blue_mask = cv2.inRange(hsv, lower_blue, upper_blue)
            if cv2.countNonZero(blue_mask) > 100:
                logo_colors.append("blue")
            
            # Red logos
            lower_red1 = np.array([0, 50, 50])
            upper_red1 = np.array([10, 255, 255])
            lower_red2 = np.array([170, 50, 50])
            upper_red2 = np.array([180, 255, 255])
            red_mask1 = cv2.inRange(hsv, lower_red1, upper_red1)
            red_mask2 = cv2.inRange(hsv, lower_red2, upper_red2)
            red_mask = red_mask1 + red_mask2
            if cv2.countNonZero(red_mask) > 100:
                logo_colors.append("red")
            
            return logo_colors
            
        except Exception as e:
            logger.error(f"Logo detection failed: {e}")
            return []
    
    def _detect_suspicious_objects(self, image: np.ndarray) -> List[str]:
        """Detect suspicious objects or patterns"""
        suspicious = []
        
        try:
            # Check for QR codes (high contrast patterns)
            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
            
            # Look for high contrast square patterns
            _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
            contours, _ = cv2.findContours(thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            
            for contour in contours:
                x, y, w, h = cv2.boundingRect(contour)
                # Check for square-like shapes that could be QR codes
                if abs(w - h) < 10 and 30 < w < 200:
                    suspicious.append("Potential QR code detected")
                    break
            
            return suspicious
            
        except Exception as e:
            logger.error(f"Suspicious object detection failed: {e}")
            return suspicious
    
    def _analyze_text_content(self, image_path: str) -> Dict[str, Any]:
        """Analyze text content using OCR"""
        result = {
            "extracted_text": "",
            "suspicious_text": [],
            "text_confidence": 0.0,
            "text_elements": []
        }
        
        try:
            # Extract text using OCR
            text = pytesseract.image_to_string(Image.open(image_path))
            result["extracted_text"] = text
            
            # Check for suspicious patterns
            text_lower = text.lower()
            for pattern in self.suspicious_patterns:
                if re.search(pattern, text_lower):
                    result["suspicious_text"].append(f"Suspicious text pattern: {pattern}")
            
            # Extract text elements with confidence
            data = pytesseract.image_to_data(Image.open(image_path), output_type=pytesseract.Output.DICT)
            
            text_elements = []
            for i, conf in enumerate(data['conf']):
                if conf > 60:  # Only high confidence text
                    text_elements.append({
                        "text": data['text'][i],
                        "confidence": conf,
                        "bbox": (data['left'][i], data['top'][i], data['width'][i], data['height'][i])
                    })
            
            result["text_elements"] = text_elements
            
            # Calculate overall text confidence
            if text_elements:
                result["text_confidence"] = sum(elem["confidence"] for elem in text_elements) / len(text_elements)
            
            return result
            
        except Exception as e:
            logger.error(f"Text analysis failed: {e}")
            return result
    
    def _analyze_colors(self, image: np.ndarray) -> Dict[str, Any]:
        """Analyze color patterns in the image"""
        result = {
            "suspicious_colors": [],
            "color_distribution": {},
            "dominant_colors": [],
            "color_analysis": {}
        }
        
        try:
            # Convert to RGB for analysis
            rgb_image = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
            
            # Reshape image for color analysis
            pixels = rgb_image.reshape(-1, 3)
            
            # Find dominant colors
            from sklearn.cluster import KMeans
            kmeans = KMeans(n_clusters=5, random_state=42)
            kmeans.fit(pixels)
            
            # Get dominant colors
            colors = kmeans.cluster_centers_.astype(int)
            labels = kmeans.labels_
            
            # Count color frequencies
            unique, counts = np.unique(labels, return_counts=True)
            color_freq = dict(zip(unique, counts))
            
            # Check for suspicious colors
            for i, color in enumerate(colors):
                r, g, b = color
                # Check if color matches suspicious patterns
                for suspicious_color in self.suspicious_colors:
                    if self._color_distance(color, suspicious_color) < 50:
                        result["suspicious_colors"].append(f"Suspicious color detected: RGB{r, g, b}")
                        break
                
                # Add to dominant colors
                result["dominant_colors"].append({
                    "color": (r, g, b),
                    "frequency": color_freq.get(i, 0)
                })
            
            # Color distribution analysis
            result["color_distribution"] = {
                "total_pixels": len(pixels),
                "unique_colors": len(np.unique(pixels, axis=0))
            }
            
            return result
            
        except Exception as e:
            logger.error(f"Color analysis failed: {e}")
            return result
    
    def _color_distance(self, color1: Tuple[int, int, int], color2: Tuple[int, int, int]) -> float:
        """Calculate Euclidean distance between two colors"""
        return np.sqrt(sum((c1 - c2) ** 2 for c1, c2 in zip(color1, color2)))
    
    def _analyze_layout(self, image: np.ndarray) -> Dict[str, Any]:
        """Analyze layout and composition"""
        result = {
            "suspicious_layout": [],
            "layout_analysis": {},
            "composition_score": 0.0
        }
        
        try:
            height, width = image.shape[:2]
            
            # Check aspect ratio
            aspect_ratio = width / height
            if aspect_ratio > 2.0 or aspect_ratio < 0.5:
                result["suspicious_layout"].append("Unusual aspect ratio")
            
            # Check for centered elements (common in phishing)
            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
            _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
            
            # Find center of mass
            moments = cv2.moments(thresh)
            if moments["m00"] != 0:
                cx = int(moments["m10"] / moments["m00"])
                cy = int(moments["m01"] / moments["m00"])
                
                # Check if content is centered
                center_x, center_y = width // 2, height // 2
                if abs(cx - center_x) < width * 0.1 and abs(cy - center_y) < height * 0.1:
                    result["suspicious_layout"].append("Content appears centered (common in phishing)")
            
            # Layout analysis
            result["layout_analysis"] = {
                "dimensions": (width, height),
                "aspect_ratio": aspect_ratio,
                "center_of_mass": (cx, cy) if moments["m00"] != 0 else None
            }
            
            return result
            
        except Exception as e:
            logger.error(f"Layout analysis failed: {e}")
        return result
    
    def _calculate_confidence(self, analysis_result: Dict[str, Any]) -> float:
        """Calculate confidence based on analysis results"""
        confidence = 0.3  # Base confidence
        
        # Increase confidence based on detection methods
        detection_methods = analysis_result.get("detection_methods", [])
        confidence += len(detection_methods) * 0.15
        
        # Increase confidence for suspicious findings
        if analysis_result.get("is_suspicious"):
            confidence += 0.2
        
        # Increase confidence for text analysis
        text_analysis = analysis_result.get("text_analysis", {})
        if text_analysis.get("text_confidence", 0) > 70:
            confidence += 0.1
        
        # Increase confidence for visual elements
        visual_analysis = analysis_result.get("visual_analysis", {})
        if visual_analysis.get("forms_detected") or visual_analysis.get("buttons_detected"):
            confidence += 0.15
        
        return min(confidence, 0.95) 
    
    def create_analysis_visualization(self, image_path: str, analysis_result: Dict[str, Any]) -> str:
        """Create a visualization of the analysis results"""
        try:
            # Load image
            image = Image.open(image_path)
            draw = ImageDraw.Draw(image)
            
            # Draw bounding boxes for detected elements
            visual_analysis = analysis_result.get("visual_analysis", {})
            
            # Draw form boundaries
            if visual_analysis.get("forms_detected"):
                # This would require the actual form coordinates
                pass
            
            # Add text annotations
            y_offset = 10
            for warning in analysis_result.get("warnings", [])[:5]:  # Limit to 5 warnings
                draw.text((10, y_offset), f"⚠️ {warning}", fill=(255, 0, 0))
                y_offset += 20
            
            # Save annotated image
            output_path = image_path.replace('.', '_analyzed.')
            image.save(output_path)
            
            return output_path
            
        except Exception as e:
            logger.error(f"Visualization creation failed: {e}")
            return "" 