"""
Pydantic models for PhishGuard API
Request and response models for validation
"""

from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, HttpUrl, Field, validator
from datetime import datetime
from enum import Enum

# Enums
class ThreatLevel(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AnalysisType(str, Enum):
    URL = "url"
    EMAIL = "email"
    IMAGE = "image"
    DOMAIN = "domain"
    IP = "ip"
    FILE = "file"

class CharacterType(str, Enum):
    AI_CHAN = "ai_chan"
    HARU = "haru"

# Base Models
class BaseResponse(BaseModel):
    """Base response model"""
    timestamp: datetime = Field(default_factory=datetime.now)
    success: bool = True
    message: Optional[str] = None

class ErrorResponse(BaseResponse):
    """Error response model"""
    success: bool = False
    error_code: str
    error_details: Optional[str] = None

# Analysis Options
class AnalysisOptions(BaseModel):
    """Options for analysis requests"""
    include_geographic: bool = Field(default=True, description="Include geographic analysis")
    include_predictive: bool = Field(default=True, description="Include predictive analysis")
    include_virustotal: bool = Field(default=True, description="Include VirusTotal analysis")
    confidence_threshold: float = Field(default=0.7, ge=0.0, le=1.0, description="Minimum confidence threshold")
    detail_level: str = Field(default="comprehensive", description="Analysis detail level")

# AI-chan Models
class URLAnalysisRequest(BaseModel):
    """Request model for URL analysis"""
    url: HttpUrl = Field(..., description="URL to analyze")
    context: Optional[str] = Field(None, description="Additional context about the URL")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class URLAnalysisResponse(BaseResponse):
    """Response model for URL analysis"""
    url: str
    is_suspicious: bool
    threat_level: ThreatLevel
    confidence: float = Field(ge=0.0, le=1.0)
    warnings: List[str] = Field(default_factory=list)
    detection_methods: List[str] = Field(default_factory=list)
    analysis_time: float
    ai_chan_response: str
    using_ollama: bool = True
    geographic_analysis: Optional[Dict[str, Any]] = None
    predictive_analysis: Optional[Dict[str, Any]] = None
    virustotal_analysis: Optional[Dict[str, Any]] = None

class EmailAnalysisRequest(BaseModel):
    """Request model for email analysis"""
    email_content: str = Field(..., description="Email content to analyze")
    email_headers: Optional[str] = Field(None, description="Email headers")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class EmailAnalysisResponse(BaseResponse):
    """Response model for email analysis"""
    is_suspicious: bool
    threat_level: ThreatLevel
    confidence: float = Field(ge=0.0, le=1.0)
    warnings: List[str] = Field(default_factory=list)
    analysis_details: Dict[str, Any] = Field(default_factory=dict)
    ai_chan_response: str
    using_ollama: bool = True

class ImageAnalysisRequest(BaseModel):
    """Request model for image analysis"""
    image_data: str = Field(..., description="Base64 encoded image data")
    context: Optional[str] = Field(None, description="Additional context about the image")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class ImageAnalysisResponse(BaseResponse):
    """Response model for image analysis"""
    filename: str
    is_suspicious: bool
    confidence: float = Field(ge=0.0, le=1.0)
    analysis_details: Dict[str, Any] = Field(default_factory=dict)
    ai_chan_response: str
    using_ollama: bool = True

class GeographicAnalysisRequest(BaseModel):
    """Request model for geographic analysis"""
    target: str = Field(..., description="Target to analyze (domain, IP, etc.)")
    target_type: str = Field(default="domain", description="Type of target")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class GeographicAnalysisResponse(BaseResponse):
    """Response model for geographic analysis"""
    target: str
    target_type: str
    risk_level: ThreatLevel
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    analysis_method: str
    character: str = "ai_chan"
    ai_chan_response: str
    using_ollama: bool = True
    threat_intelligence: Optional[Dict[str, Any]] = None

class PredictiveAnalysisRequest(BaseModel):
    """Request model for predictive analysis"""
    target: str = Field(..., description="Target to analyze")
    target_type: str = Field(default="url", description="Type of target")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class PredictiveAnalysisResponse(BaseResponse):
    """Response model for predictive analysis"""
    target: str
    target_type: str
    predicted_threat_level: ThreatLevel
    prediction_confidence: float = Field(ge=0.0, le=1.0)
    analysis_method: str
    character: str = "ai_chan"
    ai_chan_response: str
    using_ollama: bool = True
    prediction_factors: List[str] = Field(default_factory=list)
    risk_indicators: List[str] = Field(default_factory=list)

class ComprehensiveAnalysisRequest(BaseModel):
    """Request model for comprehensive analysis"""
    target: str = Field(..., description="Target to analyze")
    analysis_type: AnalysisType = Field(..., description="Type of analysis")
    context: Optional[str] = Field(None, description="Additional context")
    analysis_options: Optional[AnalysisOptions] = Field(default_factory=AnalysisOptions)

class ComprehensiveAnalysisResponse(BaseResponse):
    """Response model for comprehensive analysis"""
    target: str
    analysis_type: AnalysisType
    comprehensive_analysis: bool = True
    ai_chan_response: str
    using_ollama: bool = True
    url_analysis: Optional[Dict[str, Any]] = None
    email_analysis: Optional[Dict[str, Any]] = None
    geographic_analysis: Optional[Dict[str, Any]] = None
    predictive_analysis: Optional[Dict[str, Any]] = None
    virustotal_analysis: Optional[Dict[str, Any]] = None

class SmartAnalysisRequest(BaseModel):
    """Request model for smart analysis"""
    user_input: str = Field(..., description="User input to analyze")
    conversation_history: Optional[List[Dict[str, str]]] = Field(default_factory=list)

class SmartAnalysisResponse(BaseResponse):
    """Response model for smart analysis"""
    input_type: str
    analysis: Dict[str, Any]
    response: str
    suggestions: List[str] = Field(default_factory=list)
    character: str = "ai_chan"

# Haru Models
class GuidanceRequest(BaseModel):
    """Request model for Haru guidance"""
    message: str = Field(..., description="User's message or situation description")
    session_id: Optional[str] = Field(None, description="Session ID for conversation history and context awareness")
    conversation_history: Optional[List[Dict[str, Any]]] = Field(default_factory=list, description="Previous conversation messages")

class GuidanceResponse(BaseResponse):
    """Response model for Haru guidance"""
    message: str
    guidance: Dict[str, Any]  # Contains guidance steps and educational tips
    confidence: float = Field(ge=0.0, le=1.0)
    character: str = "haru"
    response: str
    session_id: Optional[str] = Field(None, description="Session ID for conversation tracking")
    using_ollama: bool = True
    next_steps: List[str] = Field(default_factory=list)
    conversation_history: List[Dict[str, Any]] = Field(default_factory=list, description="Updated conversation history")

# Chat Models for AI-chan's Main Chat Endpoint
class ChatRequest(BaseModel):
    """Request model for AI-chan's main chat endpoint"""
    message: str = Field(..., description="User's message (can contain URLs, text, etc.)")
    session_id: Optional[str] = Field(None, description="Session ID for conversation history and context awareness")
    conversation_history: Optional[List[Dict[str, Any]]] = Field(default_factory=list, description="Previous conversation messages")
    uploaded_image: Optional[str] = Field(None, description="Base64 encoded image data")
    uploaded_file: Optional[str] = Field(None, description="Base64 encoded file data")
    file_name: Optional[str] = Field(None, description="Name of uploaded file")
    
    @validator('message')
    def validate_message(cls, v):
        """Validate message content"""
        if not v or not v.strip():
            raise ValueError('Message cannot be empty')
        if len(v) > 10000:  # Max 10KB message
            raise ValueError('Message too long (max 10KB)')
        
        # Check for potentially malicious content
        dangerous_patterns = [
            '<script', 'javascript:', 'data:text/html', 'vbscript:',
            'onload=', 'onerror=', 'onclick=', 'eval(', 'document.cookie'
        ]
        
        message_lower = v.lower()
        for pattern in dangerous_patterns:
            if pattern in message_lower:
                raise ValueError(f'Message contains potentially dangerous content: {pattern}')
        
        return v.strip()
    
    @validator('session_id')
    def validate_session_id(cls, v):
        """Validate session ID format"""
        if v is not None:
            if not v.strip():
                raise ValueError('Session ID cannot be empty')
            if len(v) > 100:
                raise ValueError('Session ID too long')
        return v
    
    @validator('conversation_history')
    def validate_conversation_history(cls, v):
        """Validate conversation history"""
        if v is not None and len(v) > 100:  # Max 100 messages in history
            raise ValueError('Conversation history too long (max 100 messages)')
        return v

class ChatResponse(BaseResponse):
    """Response model for AI-chan's main chat endpoint"""
    character: str = Field(default="ai_chan", description="Character name")
    response: str = Field(..., description="AI-chan's conversational response")
    session_id: Optional[str] = Field(None, description="Session ID for conversation tracking")
    analysis_results: Dict[str, Any] = Field(default_factory=dict, description="Results of any automatic analysis")
    detected_urls: List[str] = Field(default_factory=list, description="URLs detected in the message")
    conversation_history: List[Dict[str, Any]] = Field(default_factory=list, description="Updated conversation history")
    using_ollama: bool = Field(default=True, description="Whether Ollama was used for response generation")

# Greeting Models
class GreetingResponse(BaseResponse):
    """Response model for character greetings"""
    character: CharacterType
    greeting: str
    personality: str
    role: str
    using_ollama: bool = True

# File Upload Models
class FileUploadResponse(BaseResponse):
    """Response model for file upload and analysis"""
    filename: str
    file_size: int
    file_type: str
    analysis: Dict[str, Any]
    virustotal_results: Optional[Dict[str, Any]] = None

# Health Check Models
class HealthResponse(BaseResponse):
    """Response model for health check"""
    status: str
    services: Dict[str, Any]
    version: str = "2.0.0"

# Root Response Model
class RootResponse(BaseResponse):
    """Response model for root endpoint"""
    message: str
    version: str
    characters: Dict[str, str]
    endpoints: List[str] 

# VirusTotal Tool Models
class VirusTotalFileUploadRequest(BaseModel):
    """Request model for VirusTotal file upload and scanning"""
    file_path: str = Field(..., description="Path to file to upload and scan")

class VirusTotalFileHashRequest(BaseModel):
    """Request model for VirusTotal file hash analysis"""
    file_hash: str = Field(..., description="File hash (MD5, SHA1, or SHA256)")

class VirusTotalURLRequest(BaseModel):
    """Request model for VirusTotal URL analysis"""
    url: HttpUrl = Field(..., description="URL to analyze")

class VirusTotalDomainRequest(BaseModel):
    """Request model for VirusTotal domain analysis"""
    domain: str = Field(..., description="Domain to analyze")

class VirusTotalIPRequest(BaseModel):
    """Request model for VirusTotal IP address analysis"""
    ip_address: str = Field(..., description="IP address to analyze")

class VirusTotalComprehensiveRequest(BaseModel):
    """Request model for VirusTotal comprehensive analysis"""
    target: str = Field(..., description="Target to analyze (URL, domain, IP, file hash)")
    target_type: Optional[str] = Field("auto", description="Type of target (auto, url, domain, ip, file)")

class VirusTotalFileUploadResponse(BaseResponse):
    """Response model for VirusTotal file upload and scanning"""
    analysis_id: Optional[str] = Field(None, description="Analysis ID")
    file_hash: Optional[str] = Field(None, description="File hash")
    file_path: str = Field(..., description="File path")
    file_size: Optional[int] = Field(None, description="File size in bytes")
    results: Optional[Dict[str, Any]] = Field(None, description="Scan results")
    scan_completed: bool = Field(..., description="Whether scan is completed")

class VirusTotalFileHashResponse(BaseResponse):
    """Response model for VirusTotal file hash analysis"""
    file_hash: str = Field(..., description="File hash")
    is_malicious: bool = Field(..., description="Whether file is malicious")
    positives: int = Field(..., description="Number of positive detections")
    total: int = Field(..., description="Total number of scans")
    detection_ratio: str = Field(..., description="Detection ratio (positives/total)")
    confidence: float = Field(..., description="Confidence score")
    scan_results: Dict[str, Any] = Field(default_factory=dict, description="Detailed scan results")
    file_info: Dict[str, Any] = Field(default_factory=dict, description="File information")
    tags: List[str] = Field(default_factory=list, description="File tags")
    reputation: int = Field(..., description="File reputation score")

class VirusTotalURLResponse(BaseResponse):
    """Response model for VirusTotal URL analysis"""
    url: str = Field(..., description="Analyzed URL")
    is_malicious: bool = Field(..., description="Whether URL is malicious")
    positives: int = Field(..., description="Number of positive detections")
    total: int = Field(..., description="Total number of scans")
    detection_ratio: str = Field(..., description="Detection ratio (positives/total)")
    confidence: float = Field(..., description="Confidence score")
    scan_results: Dict[str, Any] = Field(default_factory=dict, description="Detailed scan results")
    categories: Dict[str, Any] = Field(default_factory=dict, description="URL categories")
    tags: List[str] = Field(default_factory=list, description="URL tags")
    reputation: int = Field(..., description="URL reputation score")

class VirusTotalDomainResponse(BaseResponse):
    """Response model for VirusTotal domain analysis"""
    domain: str = Field(..., description="Analyzed domain")
    is_malicious: bool = Field(..., description="Whether domain is malicious")
    positives: int = Field(..., description="Number of positive detections")
    total: int = Field(..., description="Total number of scans")
    detection_ratio: str = Field(..., description="Detection ratio (positives/total)")
    confidence: float = Field(..., description="Confidence score")
    scan_results: Dict[str, Any] = Field(default_factory=dict, description="Detailed scan results")
    categories: Dict[str, Any] = Field(default_factory=dict, description="Domain categories")
    tags: List[str] = Field(default_factory=list, description="Domain tags")
    reputation: int = Field(..., description="Domain reputation score")
    whois: Dict[str, Any] = Field(default_factory=dict, description="WHOIS information")
    dns_records: Dict[str, Any] = Field(default_factory=dict, description="DNS records")
    subdomains: List[str] = Field(default_factory=list, description="Subdomains")
    resolutions: List[Dict[str, Any]] = Field(default_factory=list, description="IP resolutions")

class VirusTotalIPResponse(BaseResponse):
    """Response model for VirusTotal IP address analysis"""
    ip_address: str = Field(..., description="Analyzed IP address")
    is_malicious: bool = Field(..., description="Whether IP is malicious")
    positives: int = Field(..., description="Number of positive detections")
    total: int = Field(..., description="Total number of scans")
    detection_ratio: str = Field(..., description="Detection ratio (positives/total)")
    confidence: float = Field(..., description="Confidence score")
    scan_results: Dict[str, Any] = Field(default_factory=dict, description="Detailed scan results")
    categories: Dict[str, Any] = Field(default_factory=dict, description="IP categories")
    tags: List[str] = Field(default_factory=list, description="IP tags")
    reputation: int = Field(..., description="IP reputation score")
    country: str = Field(..., description="Country")
    continent: str = Field(..., description="Continent")
    as_owner: str = Field(..., description="AS owner")
    asn: int = Field(..., description="ASN")
    resolutions: List[Dict[str, Any]] = Field(default_factory=list, description="Domain resolutions")
    hostnames: List[str] = Field(default_factory=list, description="Hostnames")

class VirusTotalComprehensiveResponse(BaseResponse):
    """Response model for VirusTotal comprehensive analysis"""
    target: str = Field(..., description="Analyzed target")
    target_type: str = Field(..., description="Target type")
    analysis_results: Dict[str, Any] = Field(default_factory=dict, description="Analysis results") 