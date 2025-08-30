"""
API Routes for PhishGuard AI Chatbot
FastAPI endpoints for AI-chan and Haru with JSON validation
"""

import os
import uuid
import logging
import requests
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
import json # Added for streaming responses

from fastapi import FastAPI, HTTPException, File, UploadFile, Form, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import StreamingResponse, FileResponse

from modules.utils.config import Config
from modules.services.rag_service import RAGService
from modules.services.file_upload_service import FileUploadService
from modules.characters.ai_chan import AIChan
from modules.characters.haru import Haru

# Import Pydantic models
from modules.api.models import (
    URLAnalysisRequest, URLAnalysisResponse,
    EmailAnalysisRequest, EmailAnalysisResponse,
    ImageAnalysisRequest, ImageAnalysisResponse,
    GeographicAnalysisRequest, GeographicAnalysisResponse,
    PredictiveAnalysisRequest, PredictiveAnalysisResponse,
    ComprehensiveAnalysisRequest, ComprehensiveAnalysisResponse,
    SmartAnalysisRequest, SmartAnalysisResponse,
    GuidanceRequest, GuidanceResponse,
    ChatRequest, ChatResponse,
    GreetingResponse, HealthResponse, RootResponse,
    FileUploadResponse,
    ThreatLevel
)


# Import VirusTotal models
from modules.api.models import (
    VirusTotalFileUploadRequest, VirusTotalFileUploadResponse,
    VirusTotalFileHashRequest, VirusTotalFileHashResponse,
    VirusTotalURLRequest, VirusTotalURLResponse,
    VirusTotalDomainRequest, VirusTotalDomainResponse,
    VirusTotalIPRequest, VirusTotalIPResponse,
    VirusTotalComprehensiveRequest, VirusTotalComprehensiveResponse
)

# Import VirusTotal service
from modules.services.virustotal_official_service import VirusTotalOfficialService

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize configuration
config = Config()

# Initialize Ollama client first (needed for RAG embeddings)
from modules.services.ollama_client import OllamaClient
ollama_client = OllamaClient(config=config)

# Note: Ollama client will be initialized asynchronously when needed
logger.info("📋 Ollama client created (will initialize when needed)")

# Initialize services with Ollama client for embeddings
rag_service = RAGService(ollama_client, config)
file_upload_service = FileUploadService(config)

# Initialize VirusTotal service globally
virustotal_service = VirusTotalOfficialService(config, ollama_client)

# Initialize characters with enhanced features
ai_chan = AIChan(rag_service, ollama_client, config)
haru = Haru(config, rag_service, ollama_client)

# Initialize analytics service
from modules.services.analytics_service import AnalyticsService
analytics_service = AnalyticsService(config)

# Security
security = HTTPBearer(auto_error=False)  # Make authentication optional

# Initialize security services
from modules.security.encryption_service import EncryptionService
from modules.security.access_control import AccessControlService
from modules.security.rate_limiter import RateLimiter
from modules.security.security_middleware import create_security_middleware
from modules.security.firewall import FirewallService
from modules.security.audit_logger import AuditLogger

# Initialize security services
encryption_service = EncryptionService(config)
access_control_service = AccessControlService(config, encryption_service)
rate_limiter = RateLimiter(config)
firewall_service = FirewallService(config)
audit_logger = AuditLogger(config)

# Initialize security middleware
security_middleware = create_security_middleware(
    config=config,
    encryption_service=encryption_service,
    access_control_service=access_control_service,
    firewall_service=firewall_service,
    rate_limiter=rate_limiter,
    audit_logger=audit_logger
)

def get_user_id(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> str:
    """Extract user ID from JWT token with consistent error handling"""
    # Check if fallback to anonymous is enabled
    fallback_to_anonymous = os.getenv('FALLBACK_TO_ANONYMOUS_ON_AUTH_FAILURE', 'true').lower() == 'true'
    
    if not credentials:
        if fallback_to_anonymous:
            logger.info("No credentials provided, using anonymous user")
            return "anonymous_user"
        else:
            raise HTTPException(status_code=401, detail="Authentication required")
    
    token = credentials.credentials
    
    # Allow test token for testing purposes
    if token == "test_token_123":
        return "test_user"
    
    try:
        # Try to validate with Node.js JWT validator (SECURE APPROACH)
        from modules.services.nodejs_jwt_validator import NodeJSJWTValidator
        
        jwt_validator = NodeJSJWTValidator()
        
        # Validate token by calling Node.js backend
        user_data = jwt_validator.validate_token(token)
        if user_data:
            user_id = user_data.get('_id')
            if user_id:
                logger.info(f"Token validated via Node.js for user: {user_data.get('email')}")
                # Return authenticated user ID - will be treated as USER role
                return user_id
            else:
                logger.warning(f"No user ID in validated token data")
                if fallback_to_anonymous:
                    return "anonymous_user"
                else:
                    raise HTTPException(status_code=401, detail="Invalid token data")
        else:
            logger.warning(f"⚠️ Token validation failed via Node.js")
            if fallback_to_anonymous:
                return "anonymous_user"
            else:
                raise HTTPException(status_code=401, detail="Token validation failed")
                
    except requests.RequestException as e:
        logger.error(f"❌ Node.js backend unavailable: {e}")
        if fallback_to_anonymous:
            logger.info("ℹ️ Node.js backend unavailable, using anonymous user")
            return "anonymous_user"
        else:
            raise HTTPException(status_code=503, detail="Authentication service unavailable")
    except Exception as e:
        logger.error(f"❌ Authentication error: {e}")
        if fallback_to_anonymous:
            return "anonymous_user"
        else:
            raise HTTPException(status_code=500, detail="Authentication error")
    
    try:
        # Try to validate with Node.js JWT validator (SECURE APPROACH)
        from modules.services.nodejs_jwt_validator import NodeJSJWTValidator
        
        jwt_validator = NodeJSJWTValidator()
        
        # Validate token by calling Node.js backend
        user_data = jwt_validator.validate_token(token)
        if user_data:
            user_id = user_data.get('_id')
            if user_id:
                logger.info(f"Token validated via Node.js for user: {user_data.get('email')}")
                return user_id
            else:
                logger.warning(f"No user ID in validated token data")
                if fallback_to_anonymous:
                    return "anonymous_user"
                else:
                    raise HTTPException(status_code=401, detail="Invalid token data")
        else:
            logger.warning(f"⚠️ Token validation failed via Node.js")
            if fallback_to_anonymous:
                return "anonymous_user"
            else:
                raise HTTPException(status_code=401, detail="Token validation failed")
                
    except requests.RequestException as e:
        logger.error(f"❌ Node.js backend unavailable: {e}")
        if fallback_to_anonymous:
            logger.info("ℹ️ Node.js backend unavailable, using anonymous user")
            return "anonymous_user"
        else:
            raise HTTPException(status_code=503, detail="Authentication service unavailable")
    except Exception as e:
        logger.error(f"❌ Authentication error: {e}")
        if fallback_to_anonymous:
            return "anonymous_user"
        else:
            raise HTTPException(status_code=500, detail="Authentication error")
        
        # If Node.js validation fails, try internal validation
        from modules.security.access_control import AccessControlService
        from modules.security.encryption_service import EncryptionService
        
        encryption_service = EncryptionService(config)
        access_control = AccessControlService(config, encryption_service)
        
        user_info = access_control.verify_token(token)
        if user_info:
            logger.info(f"✅ Internal token validated for user: {user_info.get('username')}")
            return user_info.get('user_id', 'internal_user')
        
        logger.warning(f"⚠️ Token validation failed for token: {token[:20]}...")
        return "anonymous_user"
        
    except Exception as e:
        logger.error(f"❌ Token validation error: {e}")
        return "anonymous_user"

# FastAPI app
app = FastAPI(
    title="PhishGuard AI Chatbot",
    description="AI chatbot with phishing detection and guidance featuring AI-chan and Haru",
    version="2.0.0"
)

# Security middleware (add first using decorator pattern)
security_middleware(app)

# Trusted host middleware (security headers)
app.add_middleware(
    TrustedHostMiddleware, 
    allowed_hosts=[
        "localhost",
        "127.0.0.1",
        "yourdomain.com",  # Add your production domain
        "*.yourdomain.com"  # Allow subdomains
    ]
)

# CORS middleware (tightened for security)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",  # Next.js default
        "http://localhost:3001",  # Alternative Next.js port
        "http://127.0.0.1:3000",  # Alternative localhost
        "http://127.0.0.1:3001",  # Alternative localhost
        "http://localhost:8080",  # Node.js backend
        "http://127.0.0.1:8080",  # Node.js backend
        # Remove "*" for production security
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup_event():
    """Initialize services on startup"""
    logger.info("🚀 Starting PhishGuard AI Chatbot...")
    
    # Initialize Ollama client
    await ollama_client.initialize()
    
    # Initialize services (RAG service is initialized in constructor)
    
    # Initialize enhanced character services
    await ai_chan.initialize()
    await haru.initialize()
    
    # Auto-load RAG files from knowledge base directories
    logger.info("📚 Loading RAG files from knowledge base directories...")
    try:
        directories = [
            "data/knowledge_base/phishing_docs",
            "data/knowledge_base/security_guides", 
            "data/knowledge_base/threat_intelligence",
            "datasets/phishing_urls",
            "datasets/phishing_emails",
            "datasets/phishing_techniques",
            "datasets/threat_intelligence",
            "datasets/industry_specific",
            "datasets/user_reports"
        ]
        
        total_loaded = 0
        for directory in directories:
            if os.path.exists(directory):
                try:
                    loaded_docs = await rag_service.add_documents_from_directory(directory)
                    total_loaded += len(loaded_docs)
                    if loaded_docs:
                        logger.info(f"✅ Loaded {len(loaded_docs)} documents from {directory}")
                except Exception as e:
                    logger.warning(f"⚠️ Error loading from {directory}: {e}")
        
        if total_loaded > 0:
            logger.info(f"📚 Successfully loaded {total_loaded} new documents into RAG knowledge base")
        else:
            logger.info("ℹ️ No new documents found to load")
            
    except Exception as e:
        logger.warning(f"⚠️ RAG file loading failed: {e}")
    
    logger.info("✅ All services initialized successfully")

@app.options("/{full_path:path}")
async def preflight_handler(full_path: str):
    """Handle CORS preflight requests"""
    return {"message": "OK"}

@app.get("/", response_model=RootResponse)
async def root():
    """Root endpoint"""
    return RootResponse(
        message="PhishGuard AI Chatbot - Phishing Detection & Guidance",
        version="2.0.0",
        characters={
            "ai_chan": "Ai - Phishing detection specialist with cheerful personality",
            "haru": "Haru - Recovery guide with laid back and sarcastic personality"
        },
        endpoints=[
            "/ai-chan/greeting - Ai's greeting",
            "/ai-chan/chat - Optimized conversational chat (fast responses)",
            "/ai-chan/chat/stream - Ai streaming chat (real-time)",
            "/haru/greeting - Haru's greeting", 
            "/haru/guidance - Recovery guidance with JSON",
            "/haru/guidance/stream - Haru streaming guidance (real-time)",
            "/tools/info - Get information about available analysis tools",
            "/tools/email-analyzer - Email analysis tool (2-5s)",
            "/tools/image-analyzer - Image analysis tool (2-5s)",
            "/tools/geographic-analyzer - Geographic intelligence tool (2-5s)",
            "/tools/predictive-analyzer - Predictive analytics tool (2-5s)",
            "/virustotal/* - VirusTotal analysis tools (2-5s)",
            "/upload/file - Upload and analyze files",
            "/health - Service health check",
            "/streaming_test.html - Streaming test page"
        ],
        architecture_info={
            "chat_optimization": "AI-chan chat now focuses on conversational responses",
            "tool_integration": "Use specialized tool endpoints for detailed analysis",
            "performance": "Tool endpoints respond in 2-5 seconds",
            "frontend_integration": "Tools work like ChatGPT plugins for UI integration"
        }
    )

@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check"""
    return HealthResponse(
        status="healthy",
        timestamp=datetime.now().isoformat(),
        services={
            "ai_chan": "active",
            "haru": "active",
            "ollama": "active" if ollama_client.available else "inactive",
            "rag_service": "active",
            "file_upload": "active"
        },
        version="2.0.0"
    )

# AI-chan Endpoints
@app.get("/ai-chan/greeting", response_model=GreetingResponse)
async def ai_chan_greeting():
    """AI-chan's greeting"""
    greeting_data = await ai_chan.get_greeting()
    return GreetingResponse(
        character="ai_chan",
        greeting=greeting_data.get("response", ""),
        personality="cheerful and protective",
        role="phishing detection specialist",
        using_ollama=greeting_data.get("using_ollama", False)
    )



# AI-chan's Optimized Chat Endpoint (Conversational Focus)
@app.post("/ai-chan/chat", response_model=ChatResponse)
async def ai_chan_chat(
    request: ChatRequest,
    user_id: str = Depends(get_user_id)
):
    """AI-chan's chat endpoint with rate limiting and security"""
    # Apply rate limiting - treat authenticated users as USER role
    # Check if user is authenticated (not anonymous)
    is_authenticated = user_id not in ["anonymous_user", "test_user"]
    rate_limit_type = "user" if is_authenticated else "guest"
    
    rate_limit_result = rate_limiter.check_rate_limit(
        identifier=user_id,
        rate_limit_type=rate_limit_type,
        endpoint="/ai-chan/chat",
        user_role=rate_limit_type  # Pass role for proper rate limiting
    )
    
    if not rate_limit_result['is_allowed']:
        raise HTTPException(
            status_code=429, 
            detail=f"Rate limit exceeded. Try again in {rate_limit_result.get('retry_after', 60)} seconds"
        )
    """
    AI-chan's chat endpoint with full conversation memory and context awareness.
    For detailed analysis, use the specialized tool endpoints:
    - /tools/email-analyzer - Email analysis
    - /tools/image-analyzer - Image analysis  
    - /tools/geographic-analyzer - IP/Domain location
    - /tools/predictive-analyzer - Threat prediction
    - /tools/virustotal-* - VirusTotal analysis
    """
    try:
        logger.info(f"🤖 AI-chan chat request from user {user_id}")
        
        # Handle session management - reuse existing session or create new one
        try:
            from modules.services.conversation_manager import ConversationManager
            conv_manager = ConversationManager(config)
            
            if request.session_id:
                # Check if provided session exists and belongs to this user
                session = await conv_manager.get_session(request.session_id, user_id)
                if not session:
                    # Session doesn't exist or doesn't belong to user, create new one
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id} (provided session was invalid or unauthorized)")
                else:
                    logger.info(f"✅ Using existing session {request.session_id} for user {user_id}")
            else:
                # No session provided, try to find existing active session for user
                user_sessions = await conv_manager.get_user_sessions(user_id, limit=1)
                if user_sessions and user_sessions[0].get("is_active"):
                    request.session_id = user_sessions[0]["session_id"]
                    logger.info(f"✅ Reusing existing session {request.session_id} for user {user_id}")
                else:
                    # Create new session
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id}")
                    
        except Exception as e:
            logger.warning(f"⚠️ Session management failed: {e}")
            # Fallback: create new session
            import uuid
            request.session_id = str(uuid.uuid4())
            try:
                await conv_manager.create_session(user_id, request.session_id)
                logger.info(f"✅ Created fallback session {request.session_id} for user {user_id}")
            except Exception as fallback_error:
                logger.error(f"❌ Fallback session creation failed: {fallback_error}")
        
        # Process chat message with AI-chan (use the full method, not simple)
        # For new sessions, don't send conversation history to prevent cross-session memory leakage
        conversation_history = None
        if request.conversation_history:
            # Check if this is a new session (no existing messages)
            try:
                existing_messages = await conv_manager.get_messages(request.session_id, limit=1)
                if existing_messages:
                    # Existing session - safe to send conversation history
                    conversation_history = request.conversation_history
                else:
                    # New session - don't send conversation history
                    logger.info(f"🔄 New session {request.session_id} - not sending conversation history to prevent memory leakage")
            except Exception as e:
                logger.warning(f"⚠️ Could not check session status: {e}")
                # Default to not sending history for safety
                conversation_history = None
        
        result = await ai_chan.process_chat_message(
            message=request.message,
            user_id=user_id,
            session_id=request.session_id,
            conversation_history=conversation_history or []
        )
        
        # Track activity for analytics
        analytics_service.track_user_activity(
            user_id=user_id,
            activity_type="analysis",
            metadata={
                "character": "ai_chan",
                "message_length": len(request.message),
                "session_id": request.session_id
            }
        )
        
        return ChatResponse(
            character="ai_chan",
            response=result.get("response", ""),
            session_id=result.get("session_id"),
            threat_analysis=result.get("threat_analysis", {}),
            proactive_suggestions=result.get("proactive_suggestions", []),
            security_reminder=result.get("security_reminder", ""),
            personality_adaptation=result.get("personality_adaptation", {}),
            context_summary=result.get("context_summary", {}),
            using_ollama=result.get("using_ollama", False),
            processing_time=result.get("processing_time", 0.0),
            analysis_results=result.get("analysis_results", {}),
            detected_urls=result.get("detected_urls", []),
            conversation_history=result.get("conversation_history", [])
        )
        
    except Exception as e:
        logger.error(f"❌ AI-chan chat failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"AI-chan chat failed: {str(e)}")

# Specialized Tool Endpoints (Like ChatGPT Plugins)

@app.post("/tools/email-analyzer", response_model=EmailAnalysisResponse)
async def email_analyzer_tool(
    request: EmailAnalysisRequest,
    user_id: str = Depends(get_user_id)
):
    """
    Email Analysis Tool - Specialized tool for email analysis
    Can be used independently or called from chat
    """
    try:
        logger.info(f"📧 Email analysis tool request from user {user_id}")
        
        # Use existing AI-chan instance instead of creating new one
        result = await ai_chan.analyze_email_enhanced(
            email_content=request.email_content,
            email_headers=request.email_headers
        )
        
        return EmailAnalysisResponse(
            is_suspicious=result.get("is_suspicious", False),
            threat_level=result.get("threat_level", "low"),
            confidence=result.get("confidence", 0.0),
            warnings=result.get("warnings", []),
            analysis_details=result.get("analysis_details", {}),
            ai_chan_response=result.get("ai_chan_response", ""),
            using_ollama=result.get("using_ollama", False)
        )
        
    except Exception as e:
        logger.error(f"❌ Email analysis tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"Email analysis failed: {str(e)}")



@app.post("/tools/image-analyzer", response_model=ImageAnalysisResponse)
async def image_analyzer_tool(
    request: ImageAnalysisRequest,
    user_id: str = Depends(get_user_id)
):
    """
    Image Analysis Tool - Simple and reliable analysis using Ollama vision
    Can be used independently or called from chat
    """
    try:
        logger.info(f"🖼️ Image analysis tool request from user {user_id}")
        
        # Use simple Ollama vision analyzer directly
        from modules.services.simple_image_analyzer import SimpleImageAnalyzer
        
        simple_analyzer = SimpleImageAnalyzer()
        result = await simple_analyzer.analyze_image(
            image_data=request.image_data,
            context=request.context or "Analyze for security threats and phishing attempts"
        )
        
        return ImageAnalysisResponse(
            filename="uploaded_image",
            is_suspicious=result.get("is_suspicious", False),
            confidence=result.get("confidence", 0.0),
            analysis_details=result.get("analysis_details", {}),
            ai_chan_response=result.get("ai_chan_response", ""),
            using_ollama=result.get("using_ollama", False)
        )
        
    except Exception as e:
        logger.error(f"❌ Image analysis tool failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Image analysis failed: {str(e)}")

@app.post("/tools/geographic-analyzer", response_model=GeographicAnalysisResponse)
async def geographic_analyzer_tool(
    request: GeographicAnalysisRequest,
    user_id: str = Depends(get_user_id)
):
    """
    Geographic Analysis Tool - Specialized tool for geographic intelligence
    Can be used independently or called from chat
    """
    try:
        logger.info(f"🌍 Geographic analysis tool request from user {user_id}")
        
        # Use existing AI-chan instance instead of creating new one
        result = await ai_chan.analyze_geographic_enhanced(
            target=request.target,
            target_type=request.target_type
        )
        
        return GeographicAnalysisResponse(
            target=request.target,
            target_type=request.target_type,
            risk_level=result.get("risk_level", "low"),
            country=result.get("country", ""),
            region=result.get("region", ""),
            analysis_method=result.get("analysis_method", "enhanced_geographic_analysis"),
            character="ai_chan",
            ai_chan_response=result.get("ai_chan_response", "Geographic analysis completed successfully."),
            using_ollama=result.get("using_ollama", False),
            threat_intelligence=result.get("analysis_details", {})
        )
        
    except Exception as e:
        logger.error(f"❌ Geographic analysis tool failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Geographic analysis failed: {str(e)}")

@app.post("/tools/predictive-analyzer", response_model=PredictiveAnalysisResponse)
async def predictive_analyzer_tool(
    request: PredictiveAnalysisRequest,
    user_id: str = Depends(get_user_id)
):
    """
    Predictive Analysis Tool - Specialized tool for predictive threat analysis
    Can be used independently or called from chat
    """
    try:
        logger.info(f"🔮 Predictive analysis tool request from user {user_id}")
        
        # Use existing AI-chan instance instead of creating new one
        result = await ai_chan.analyze_predictive_enhanced(
            target=request.target,
            target_type=request.target_type
        )
        
        return PredictiveAnalysisResponse(
            target=request.target,
            target_type=request.target_type,
            predicted_threat_level=result.get("predicted_threat_level", "low"),
            prediction_confidence=result.get("prediction_confidence", result.get("confidence", 0.0)),
            analysis_method=result.get("analysis_method", "enhanced_predictive_analysis"),
            character="ai_chan",
            ai_chan_response=result.get("ai_chan_response", "Predictive analysis completed successfully."),
            using_ollama=result.get("using_ollama", False),
            prediction_factors=result.get("risk_factors", []),
            risk_indicators=result.get("risk_factors", [])
        )
        
    except Exception as e:
        logger.error(f"❌ Predictive analysis tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"Predictive analysis failed: {str(e)}")

# VirusTotal Tool Endpoints
@app.post("/tools/virustotal-file-upload", response_model=VirusTotalFileUploadResponse)
async def virustotal_file_upload_tool(
    request: VirusTotalFileUploadRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal File Upload Tool - Upload and scan files with 70+ antivirus products
    """
    try:
        logger.info(f"📁 VirusTotal file upload tool request from user {user_id}")
        
        # Upload and scan file using global service
        result = await virustotal_service.upload_file_for_scanning(request.file_path)
        
        return VirusTotalFileUploadResponse(
            analysis_id=result.get('analysis_id'),
            file_hash=result.get('file_hash'),
            file_path=request.file_path,
            file_size=result.get('file_size'),
            results=result.get('results'),
            scan_completed=result.get('scan_completed', False)
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal file upload tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"File upload failed: {str(e)}")

@app.post("/tools/virustotal-file-hash", response_model=VirusTotalFileHashResponse)
async def virustotal_file_hash_tool(
    request: VirusTotalFileHashRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal File Hash Tool - Get file report by hash (MD5, SHA1, SHA256)
    """
    try:
        logger.info(f"📁 VirusTotal file hash tool request from user {user_id}")
        
        # Get file analysis by hash using global service
        result = await virustotal_service.check_file_hash(request.file_hash)
        
        return VirusTotalFileHashResponse(
            file_hash=request.file_hash,
            is_malicious=result.get('is_malicious', False),
            positives=result.get('positives', 0),
            total=result.get('total', 0),
            detection_ratio=result.get('detection_ratio', '0/0'),
            confidence=result.get('confidence', 0.0),
            scan_results=result.get('scan_results', {}),
            file_info=result.get('file_info', {}),
            tags=result.get('tags', []),
            reputation=result.get('reputation', 0)
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal file hash tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"VirusTotal file hash analysis failed: {str(e)}")

@app.post("/tools/virustotal-url", response_model=VirusTotalURLResponse)
async def virustotal_url_tool(
    request: VirusTotalURLRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal URL Tool - Analyze URL with 70+ antivirus products/blocklists
    """
    try:
        logger.info(f"🔗 VirusTotal URL tool request from user {user_id}")
        
        # Get URL analysis using global service
        result = await virustotal_service.check_url(str(request.url))
        
        return VirusTotalURLResponse(
            url=str(request.url),
            is_malicious=result.get('is_malicious', False),
            positives=result.get('positives', 0),
            total=result.get('total', 0),
            detection_ratio=result.get('detection_ratio', '0/0'),
            confidence=result.get('confidence', 0.0),
            scan_results=result.get('scan_results', {}),
            categories=result.get('categories', {}),
            tags=result.get('tags', []),
            reputation=result.get('reputation', 0)
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal URL tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"VirusTotal URL analysis failed: {str(e)}")

@app.post("/tools/virustotal-domain", response_model=VirusTotalDomainResponse)
async def virustotal_domain_tool(
    request: VirusTotalDomainRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal Domain Tool - Get domain report with threat reputation and context
    """
    try:
        logger.info(f"🌐 VirusTotal domain tool request from user {user_id}")
        
        # Get domain analysis using global service
        result = await virustotal_service.check_domain(request.domain)
        
        return VirusTotalDomainResponse(
            domain=request.domain,
            is_malicious=result.get('is_malicious', False),
            positives=result.get('positives', 0),
            total=result.get('total', 0),
            detection_ratio=result.get('detection_ratio', '0/0'),
            confidence=result.get('confidence', 0.0),
            scan_results=result.get('scan_results', {}),
            categories=result.get('categories', {}),
            tags=result.get('tags', []),
            reputation=result.get('reputation', 0),
            whois=result.get('whois', {}),
            dns_records=result.get('dns_records', {}),
            subdomains=result.get('subdomains', []),
            resolutions=result.get('resolutions', [])
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal domain tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"VirusTotal domain analysis failed: {str(e)}")

@app.post("/tools/virustotal-ip", response_model=VirusTotalIPResponse)
async def virustotal_ip_tool(
    request: VirusTotalIPRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal IP Tool - Get IP address report with threat reputation and context
    """
    try:
        logger.info(f"🌐 VirusTotal IP tool request from user {user_id}")
        
        # Get IP analysis using global service
        result = await virustotal_service.check_ip(request.ip_address)
        
        return VirusTotalIPResponse(
            ip_address=request.ip_address,
            is_malicious=result.get('is_malicious', False),
            positives=result.get('positives', 0),
            total=result.get('total', 0),
            detection_ratio=result.get('detection_ratio', '0/0'),
            confidence=result.get('confidence', 0.0),
            scan_results=result.get('scan_results', {}),
            categories=result.get('categories', {}),
            tags=result.get('tags', []),
            reputation=result.get('reputation', 0),
            country=result.get('country', ''),
            continent=result.get('continent', ''),
            as_owner=result.get('as_owner', ''),
            asn=result.get('asn', 0),
            resolutions=result.get('resolutions', []),
            hostnames=result.get('hostnames', [])
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal IP tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"IP analysis failed: {str(e)}")

@app.post("/tools/virustotal-comprehensive", response_model=VirusTotalComprehensiveResponse)
async def virustotal_comprehensive_tool(
    request: VirusTotalComprehensiveRequest,
    user_id: str = Depends(get_user_id)
):
    """
    VirusTotal Comprehensive Tool - Auto-detect and analyze any target type
    """
    try:
        logger.info(f"🔍 VirusTotal comprehensive tool request from user {user_id}")
        
        # Get comprehensive analysis using global service
        result = await virustotal_service.get_comprehensive_report(request.target, request.target_type)
        
        return VirusTotalComprehensiveResponse(
            target=request.target,
            target_type=result.get('target_type', request.target_type),
            analysis_results=result
        )
        
    except Exception as e:
        logger.error(f"❌ VirusTotal comprehensive tool failed: {e}")
        raise HTTPException(status_code=500, detail=f"Comprehensive analysis failed: {str(e)}")

# Haru Endpoints
@app.get("/haru/greeting", response_model=GreetingResponse)
async def haru_greeting():
    """Haru's greeting"""
    greeting_data = await haru.get_greeting()
    return GreetingResponse(
        character="haru",
        greeting=greeting_data.get("greeting", ""),
        personality="laid back and practical",
        role="recovery & education guide",
        using_ollama=greeting_data.get("using_ollama", False)
    )

@app.post("/haru/guidance", response_model=GuidanceResponse)
async def haru_guidance(
    request: GuidanceRequest,
    user_id: str = Depends(get_user_id)
):
    """Haru provides recovery guidance with context memory and conversation history"""
    # Apply rate limiting - treat authenticated users as USER role
    # Check if user is authenticated (not anonymous)
    is_authenticated = user_id not in ["anonymous_user", "test_user"]
    rate_limit_type = "user" if is_authenticated else "guest"
    
    rate_limit_result = rate_limiter.check_rate_limit(
        identifier=user_id,
        rate_limit_type=rate_limit_type,
        endpoint="/haru/guidance",
        user_role=rate_limit_type  # Pass role for proper rate limiting
    )
    
    if not rate_limit_result['is_allowed']:
        raise HTTPException(
            status_code=429, 
            detail=f"Rate limit exceeded. Try again in {rate_limit_result.get('retry_after', 60)} seconds"
        )
    
    try:
        logger.info(f"🌿 Haru guidance requested by user: {user_id}")
        
        # Generate proper UUID for session if not provided
        if not request.session_id:
            import uuid
            request.session_id = str(uuid.uuid4())
        
        # Ensure session exists in database with proper config
        try:
            from modules.services.conversation_manager import ConversationManager
            conv_manager = ConversationManager(config)  # Use proper config
            session = await conv_manager.get_session(request.session_id)
            if not session:
                await conv_manager.create_session(user_id, request.session_id)
                logger.info(f"✅ Created new session {request.session_id} for user {user_id}")
        except Exception as e:
            logger.warning(f"⚠️ Session creation failed: {e}")
        
        # Process guidance with Haru
        # For new sessions, don't send conversation history to prevent cross-session memory leakage
        conversation_history = None
        if request.conversation_history:
            # Check if this is a new session (no existing messages)
            try:
                existing_messages = await conv_manager.get_messages(request.session_id, limit=1)
                if existing_messages:
                    # Existing session - safe to send conversation history
                    conversation_history = request.conversation_history
                else:
                    # New session - don't send conversation history
                    logger.info(f"🔄 Haru: New session {request.session_id} - not sending conversation history to prevent memory leakage")
            except Exception as e:
                logger.warning(f"⚠️ Could not check session status: {e}")
                # Default to not sending history for safety
                conversation_history = None
        
        result = await haru.process_chat_message(
            message=request.message,
            user_id=user_id,
            session_id=request.session_id,
            conversation_history=conversation_history or []
        )
        
        return GuidanceResponse(
            message=request.message,
            guidance=result.get("guidance", {}),
            confidence=result.get("confidence", 0.8),
            response=result.get("response", ""),
            session_id=result.get("session_id"),
            using_ollama=result.get("using_ollama", False),
            next_steps=result.get("next_steps", []),
            conversation_history=result.get("conversation_history", [])
        )
        
    except Exception as e:
        logger.error(f"❌ Haru guidance failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))

# Streaming Chat Endpoints

@app.post("/ai-chan/chat/stream")
async def ai_chan_chat_stream(
    request: ChatRequest,
    user_id: str = Depends(get_user_id)
):
    """AI-chan streaming chat with rate limiting and security"""
    # Apply rate limiting - treat authenticated users as USER role
    # Check if user is authenticated (not anonymous)
    is_authenticated = user_id not in ["anonymous_user", "test_user"]
    rate_limit_type = "user" if is_authenticated else "guest"
    
    rate_limit_result = rate_limiter.check_rate_limit(
        identifier=user_id,
        rate_limit_type=rate_limit_type,
        endpoint="/ai-chan/chat/stream",
        user_role=rate_limit_type  # Pass role for proper rate limiting
    )
    
    if not rate_limit_result['is_allowed']:
        raise HTTPException(
            status_code=429, 
            detail=f"Rate limit exceeded. Try again in {rate_limit_result.get('retry_after', 60)} seconds"
        )
    """AI-chan streaming chat with context memory and conversation history"""
    try:
        logger.info(f"🤖 AI-chan streaming chat request from user {user_id}")
        
        # Handle session management - reuse existing session or create new one (SAME AS REGULAR CHAT)
        try:
            from modules.services.conversation_manager import ConversationManager
            conv_manager = ConversationManager(config)
            
            if request.session_id:
                # Check if provided session exists and belongs to this user
                session = await conv_manager.get_session(request.session_id, user_id)
                if not session:
                    # Session doesn't exist or doesn't belong to user, create new one
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id} (provided session was invalid or unauthorized)")
                else:
                    logger.info(f"✅ Using existing session {request.session_id} for user {user_id}")
            else:
                # No session provided, try to find existing active session for user
                user_sessions = await conv_manager.get_user_sessions(user_id, limit=1)
                if user_sessions and user_sessions[0].get("is_active"):
                    request.session_id = user_sessions[0]["session_id"]
                    logger.info(f"✅ Reusing existing session {request.session_id} for user {user_id}")
                else:
                    # Create new session
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id}")
                    
        except Exception as e:
            logger.warning(f"⚠️ Session management failed: {e}")
            # Fallback: create new session
            import uuid
            request.session_id = str(uuid.uuid4())
            try:
                await conv_manager.create_session(user_id, request.session_id)
                logger.info(f"✅ Created fallback session {request.session_id} for user {user_id}")
            except Exception as fallback_error:
                logger.error(f"❌ Fallback session creation failed: {fallback_error}")
        
        # Track activity for analytics (same as regular chat)
        analytics_service.track_user_activity(
            user_id=user_id,
            activity_type="analysis",
            metadata={
                "character": "ai_chan",
                "message_length": len(request.message),
                "session_id": request.session_id
            }
        )
        
        async def generate_stream():
            try:
                # For new sessions, don't send conversation history to prevent cross-session memory leakage
                conversation_history = None
                if request.conversation_history:
                    # Check if this is a new session (no existing messages)
                    try:
                        existing_messages = await conv_manager.get_messages(request.session_id, limit=1)
                        if existing_messages:
                            # Existing session - safe to send conversation history
                            conversation_history = request.conversation_history
                        else:
                            # New session - don't send conversation history
                            logger.info(f"🔄 New session {request.session_id} - not sending conversation history to prevent memory leakage")
                    except Exception as e:
                        logger.warning(f"⚠️ Could not check session status: {e}")
                        # Default to not sending history for safety
                        conversation_history = None
                
                async for chunk_data in ai_chan.process_chat_message_streaming(
                    message=request.message,
                    user_id=user_id,
                    session_id=request.session_id,
                    conversation_history=conversation_history or []
                ):
                    # Format the chunk as JSON with all original response fields
                    chunk_json = {
                        "chunk": chunk_data.get("chunk", ""),
                        "done": chunk_data.get("done", False),
                        "session_id": chunk_data.get("session_id"),
                        "threat_analysis": chunk_data.get("threat_analysis"),
                        "proactive_suggestions": chunk_data.get("proactive_suggestions"),
                        "security_reminder": chunk_data.get("security_reminder"),
                        "personality_adaptation": chunk_data.get("personality_adaptation"),
                        "context_summary": chunk_data.get("context_summary"),
                        "using_ollama": chunk_data.get("using_ollama", False),
                        "processing_time": chunk_data.get("processing_time"),
                        "analysis_results": chunk_data.get("analysis_results"),
                        "detected_urls": chunk_data.get("detected_urls"),
                        "conversation_history": chunk_data.get("conversation_history")
                    }
                    
                    # Send the chunk
                    yield f"data: {json.dumps(chunk_json)}\n\n"
                    
                    if chunk_data.get("done", False):
                        break
                        
            except Exception as e:
                logger.error(f"❌ Streaming error: {e}")
                error_chunk = {
                    "chunk": "I'm sorry, I encountered an error while processing your message.",
                    "done": True,
                    "error": str(e)
                }
                yield f"data: {json.dumps(error_chunk)}\n\n"
        
        return StreamingResponse(
            generate_stream(),
            media_type="text/plain",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "Content-Type": "text/event-stream"
            }
        )
        
    except Exception as e:
        logger.error(f"❌ AI-chan streaming chat failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"AI-chan streaming chat failed: {str(e)}")

@app.post("/haru/guidance/stream")
async def haru_guidance_stream(
    request: GuidanceRequest,
    user_id: str = Depends(get_user_id)
):
    """Haru streaming guidance with context memory and conversation history"""
    # Apply rate limiting - treat authenticated users as USER role
    # Check if user is authenticated (not anonymous)
    is_authenticated = user_id not in ["anonymous_user", "test_user"]
    rate_limit_type = "user" if is_authenticated else "guest"
    
    rate_limit_result = rate_limiter.check_rate_limit(
        identifier=user_id,
        rate_limit_type=rate_limit_type,
        endpoint="/haru/guidance/stream",
        user_role=rate_limit_type  # Pass role for proper rate limiting
    )
    
    if not rate_limit_result['is_allowed']:
        raise HTTPException(
            status_code=429, 
            detail=f"Rate limit exceeded. Try again in {rate_limit_result.get('retry_after', 60)} seconds"
        )
    
    try:
        logger.info(f"🌿 Haru streaming guidance requested by user: {user_id}")
        
        # Handle session management - reuse existing session or create new one (SAME AS REGULAR CHAT)
        try:
            from modules.services.conversation_manager import ConversationManager
            conv_manager = ConversationManager(config)
            
            if request.session_id:
                # Check if provided session exists and belongs to this user
                session = await conv_manager.get_session(request.session_id, user_id)
                if not session:
                    # Session doesn't exist or doesn't belong to user, create new one
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id} (provided session was invalid or unauthorized)")
                else:
                    logger.info(f"✅ Using existing session {request.session_id} for user {user_id}")
            else:
                # No session provided, try to find existing active session for user
                user_sessions = await conv_manager.get_user_sessions(user_id, limit=1)
                if user_sessions and user_sessions[0].get("is_active"):
                    request.session_id = user_sessions[0]["session_id"]
                    logger.info(f"✅ Reusing existing session {request.session_id} for user {user_id}")
                else:
                    # Create new session
                    import uuid
                    request.session_id = str(uuid.uuid4())
                    await conv_manager.create_session(user_id, request.session_id)
                    logger.info(f"✅ Created new session {request.session_id} for user {user_id}")
                    
        except Exception as e:
            logger.warning(f"⚠️ Session management failed: {e}")
            # Fallback: create new session
            import uuid
            request.session_id = str(uuid.uuid4())
            try:
                await conv_manager.create_session(user_id, request.session_id)
                logger.info(f"✅ Created fallback session {request.session_id} for user {user_id}")
            except Exception as fallback_error:
                logger.error(f"❌ Fallback session creation failed: {fallback_error}")
        
        # Track activity for analytics (same as regular chat)
        analytics_service.track_user_activity(
            user_id=user_id,
            activity_type="guidance",
            metadata={
                "character": "haru",
                "message_length": len(request.message),
                "session_id": request.session_id
            }
        )
        
        async def generate_stream():
            try:
                # For new sessions, don't send conversation history to prevent cross-session memory leakage
                conversation_history = None
                if request.conversation_history:
                    # Check if this is a new session (no existing messages)
                    try:
                        existing_messages = await conv_manager.get_messages(request.session_id, limit=1)
                        if existing_messages:
                            # Existing session - safe to send conversation history
                            conversation_history = request.conversation_history
                        else:
                            # New session - don't send conversation history
                            logger.info(f"🔄 Haru: New session {request.session_id} - not sending conversation history to prevent memory leakage")
                    except Exception as e:
                        logger.warning(f"⚠️ Could not check session status: {e}")
                        # Default to not sending history for safety
                        conversation_history = None
                
                async for chunk_data in haru.process_chat_message_streaming(
                    message=request.message,
                    user_id=user_id,
                    session_id=request.session_id,
                    conversation_history=conversation_history or []
                ):
                    # Format the chunk as JSON with all original response fields
                    chunk_json = {
                        "chunk": chunk_data.get("chunk", ""),
                        "done": chunk_data.get("done", False),
                        "session_id": chunk_data.get("session_id"),
                        "guidance": chunk_data.get("guidance"),
                        "confidence": chunk_data.get("confidence"),
                        "next_steps": chunk_data.get("next_steps"),
                        "using_ollama": chunk_data.get("using_ollama", False),
                        "processing_time": chunk_data.get("processing_time"),
                        "conversation_history": chunk_data.get("conversation_history")
                    }
                    
                    # Send the chunk
                    yield f"data: {json.dumps(chunk_json)}\n\n"
                    
                    if chunk_data.get("done", False):
                        break
                        
            except Exception as e:
                logger.error(f"❌ Streaming error: {e}")
                error_chunk = {
                    "chunk": "I'm sorry, I encountered an error while processing your message.",
                    "done": True,
                    "error": str(e)
                }
                yield f"data: {json.dumps(error_chunk)}\n\n"
        
        return StreamingResponse(
            generate_stream(),
            media_type="text/plain",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "Content-Type": "text/event-stream"
            }
        )
        
    except Exception as e:
        logger.error(f"❌ Haru streaming guidance failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Haru streaming guidance failed: {str(e)}")

# Serve test HTML file
@app.get("/streaming_test.html")
async def get_streaming_test():
    """Serve the streaming test HTML page"""
    return FileResponse("streaming_test.html")

# File Upload Endpoint (keeps Form data for file uploads)
@app.post("/upload/file", response_model=FileUploadResponse)
async def upload_and_analyze_file(
    file: UploadFile = File(...),
    user_id: str = Depends(get_user_id)
):
    """Upload and analyze file with comprehensive analysis"""
    try:
        logger.info(f"📁 File upload request from user {user_id}: {file.filename}")
        
        # Read file content
        file_content = await file.read()
        logger.info(f"📁 Read file content: {len(file_content)} bytes")
        
        # Save uploaded file using file upload service
        file_info = await file_upload_service.save_uploaded_file(file_content, file.filename)
        
        if file_info.get('status') != 'success':
            raise HTTPException(status_code=400, detail=file_info.get('error', 'File upload failed'))
        
        # Analyze file using file upload service (includes VirusTotal + local analysis)
        analysis_result = await file_upload_service.analyze_file(file_info)
        
        # Check if analysis was successful (status can be 'success' or have error details)
        if analysis_result.get('status') == 'error' or 'error' in analysis_result:
            error_msg = analysis_result.get('error', 'File analysis failed')
            raise HTTPException(status_code=500, detail=error_msg)
        
        # Extract threat assessment
        threat_assessment = analysis_result.get('threat_assessment', {})
        virustotal_analysis = analysis_result.get('virustotal_analysis', {})
        
        # Use Ollama for AI enhancement on all files
        ai_enhancement = ""
        using_ollama = False
        try:
            # Create comprehensive analysis text for AI-chan
            analysis_text = f"""
File Analysis Request:
- Filename: {file.filename}
- File Size: {file.size} bytes
- File Type: {file_info.get('file_extension', 'unknown')}
- Risk Level: {threat_assessment.get('risk_level', 'unknown')}
- Confidence: {threat_assessment.get('confidence', 0.0)}
- Risk Factors: {threat_assessment.get('risk_factors', [])}
- Recommendations: {threat_assessment.get('recommendations', [])}
- VirusTotal Status: {virustotal_analysis.get('status', 'unknown')}
- VirusTotal Detection: {virustotal_analysis.get('detection_ratio', 'N/A')}

Please provide a detailed analysis of this file and any security recommendations.
"""
            
            # Use AI-chan for enhanced analysis with Ollama
            ai_result = await ai_chan.smart_analyze_user_input(analysis_text)
            ai_enhancement = ai_result.get("ai_chan_response", "")
            using_ollama = ai_result.get("using_ollama", False)
            
            logger.info(f"🤖 AI enhancement completed using Ollama: {using_ollama}")
            
        except Exception as ai_error:
            logger.warning(f"AI enhancement failed: {ai_error}")
            ai_enhancement = "File analysis completed using VirusTotal and local analysis. AI enhancement unavailable."
            using_ollama = False
        
        # Track file upload activity
        analytics_service.track_user_activity(
            user_id=user_id,
            activity_type="file_upload",
            metadata={
                "filename": file.filename,
                "file_size": file.size,
                "file_type": file_info.get('file_extension', 'unknown'),
                "is_suspicious": threat_assessment.get('risk_level') in ['high', 'medium'],
                "threat_level": threat_assessment.get('risk_level', 'low')
            }
        )
        
        return FileUploadResponse(
            filename=file.filename,
            file_size=file.size,
            file_type=file_info.get('file_extension', 'unknown'),
            analysis={
                'status': 'completed',
                'is_suspicious': threat_assessment.get('risk_level') in ['high', 'medium'],
                'confidence': threat_assessment.get('confidence', 0.0),
                'warnings': threat_assessment.get('recommendations', []),
                'ai_chan_response': ai_enhancement,
                'using_ollama': using_ollama,
                'threat_assessment': threat_assessment
            },
            virustotal_results=virustotal_analysis
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"❌ File upload failed: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"File upload failed: {str(e)}")

# Direct VirusTotal Integration Endpoints (for backward compatibility)
@app.post("/virustotal/url", response_model=VirusTotalURLResponse)
async def virustotal_url_direct(
    request: VirusTotalURLRequest,
    user_id: str = Depends(get_user_id)
):
    """Direct VirusTotal URL analysis"""
    return await virustotal_url_tool(request, user_id)

@app.post("/virustotal/file-hash", response_model=VirusTotalFileHashResponse)
async def virustotal_file_hash_direct(
    request: VirusTotalFileHashRequest,
    user_id: str = Depends(get_user_id)
):
    """Direct VirusTotal file hash analysis"""
    return await virustotal_file_hash_tool(request, user_id)

@app.post("/virustotal/domain", response_model=VirusTotalDomainResponse)
async def virustotal_domain_direct(
    request: VirusTotalDomainRequest,
    user_id: str = Depends(get_user_id)
):
    """Direct VirusTotal domain analysis"""
    return await virustotal_domain_tool(request, user_id)

@app.post("/virustotal/ip", response_model=VirusTotalIPResponse)
async def virustotal_ip_direct(
    request: VirusTotalIPRequest,
    user_id: str = Depends(get_user_id)
):
    """Direct VirusTotal IP analysis"""
    return await virustotal_ip_tool(request, user_id)

@app.post("/virustotal/comprehensive", response_model=VirusTotalComprehensiveResponse)
async def virustotal_comprehensive_direct(
    request: VirusTotalComprehensiveRequest,
    user_id: str = Depends(get_user_id)
):
    """Direct VirusTotal comprehensive analysis"""
    return await virustotal_comprehensive_tool(request, user_id)

# Tool Information Endpoint (for frontend integration)
@app.get("/tools/info", response_model=Dict[str, Any])
async def get_tools_info():
    """
    Get information about available analysis tools for frontend integration.
    Similar to ChatGPT plugins, this provides tool metadata for UI integration.
    """
    tools_info = {
        "tools": [
            {
                "id": "email-analyzer",
                "name": "Email Analysis Tool",
                "description": "Analyze emails for phishing indicators and suspicious patterns",
                "endpoint": "/tools/email-analyzer",
                "method": "POST",
                "icon": "📧",
                "category": "email_security",
                "response_time": "2-5s",
                "features": [
                    "Sender analysis",
                    "Content pattern detection", 
                    "Link analysis",
                    "Threat assessment"
                ],
                "example_request": {
                    "email_content": "Subject: Urgent Action Required\n\nDear user, your account has been suspended...",
                    "email_headers": "From: noreply@bank.com\nTo: user@example.com"
                }
            },
            {
                "id": "image-analyzer", 
                "name": "Image Analysis Tool",
                "description": "Analyze images for suspicious content using AI vision",
                "endpoint": "/tools/image-analyzer",
                "method": "POST", 
                "icon": "🖼️",
                "category": "visual_security",
                "response_time": "2-5s",
                "features": [
                    "Visual threat detection",
                    "Text extraction (OCR)",
                    "Form and button detection",
                    "Color and layout analysis"
                ],
                "example_request": {
                    "image_data": "base64_encoded_image",
                    "context": "Analyze for security threats"
                }
            },
            {
                "id": "geographic-analyzer",
                "name": "Geographic Intelligence Tool", 
                "description": "Analyze geographic location of domains and IP addresses",
                "endpoint": "/tools/geographic-analyzer",
                "method": "POST",
                "icon": "🌍", 
                "category": "geographic_intelligence",
                "response_time": "2-5s",
                "features": [
                    "Country and region data",
                    "ISP information",
                    "ASN analysis", 
                    "Geographic threat patterns"
                ],
                "example_request": {
                    "target": "192.168.1.1",
                    "target_type": "ip"
                }
            },
            {
                "id": "predictive-analyzer",
                "name": "Predictive Analytics Tool",
                "description": "Predict threat probability based on patterns and trends",
                "endpoint": "/tools/predictive-analyzer", 
                "method": "POST",
                "icon": "🔮",
                "category": "predictive_analytics",
                "response_time": "2-5s",
                "features": [
                    "Threat probability scoring",
                    "Risk factor identification",
                    "Trend analysis",
                    "Future threat predictions"
                ],
                "example_request": {
                    "target": "example.com",
                    "target_type": "domain"
                }
            },
            {
                "id": "virustotal-url",
                "name": "VirusTotal URL Analysis",
                "description": "Analyze URLs with 70+ antivirus products and security vendors",
                "endpoint": "/virustotal/url",
                "method": "POST",
                "icon": "🛡️",
                "category": "threat_intelligence", 
                "response_time": "2-5s",
                "features": [
                    "70+ antivirus scans",
                    "Security vendor reports",
                    "Threat reputation",
                    "Detection ratios"
                ],
                "example_request": {
                    "url": "https://example.com"
                }
            },
            {
                "id": "virustotal-file-hash",
                "name": "VirusTotal File Hash Analysis",
                "description": "Check file hashes (MD5, SHA1, SHA256) against 70+ antivirus products",
                "endpoint": "/virustotal/file-hash",
                "method": "POST",
                "icon": "📁",
                "category": "file_security",
                "response_time": "2-5s", 
                "features": [
                    "File hash verification",
                    "Multiple hash formats",
                    "Antivirus detection",
                    "File reputation"
                ],
                "example_request": {
                    "file_hash": "d41d8cd98f00b204e9800998ecf8427e"
                }
            },
            {
                "id": "virustotal-domain",
                "name": "VirusTotal Domain Analysis",
                "description": "Analyze domains for threat reputation and security context",
                "endpoint": "/virustotal/domain",
                "method": "POST",
                "icon": "🌐",
                "category": "domain_security",
                "response_time": "2-5s",
                "features": [
                    "Domain reputation",
                    "WHOIS information",
                    "DNS records",
                    "Subdomain analysis"
                ],
                "example_request": {
                    "domain": "example.com"
                }
            },
            {
                "id": "virustotal-ip",
                "name": "VirusTotal IP Analysis", 
                "description": "Analyze IP addresses for threat intelligence and geographic data",
                "endpoint": "/virustotal/ip",
                "method": "POST",
                "icon": "🌐",
                "category": "ip_intelligence",
                "response_time": "2-5s",
                "features": [
                    "IP reputation",
                    "Geographic location",
                    "ISP information",
                    "Threat intelligence"
                ],
                "example_request": {
                    "ip_address": "8.8.8.8"
                }
            },
            {
                "id": "virustotal-comprehensive",
                "name": "VirusTotal Comprehensive Analysis",
                "description": "Comprehensive analysis combining URL, domain, and IP intelligence",
                "endpoint": "/virustotal/comprehensive",
                "method": "POST",
                "icon": "🔍",
                "category": "comprehensive_intelligence",
                "response_time": "5-10s",
                "features": [
                    "Multi-target analysis",
                    "Cross-reference intelligence",
                    "Comprehensive threat assessment",
                    "Unified security report"
                ],
                "example_request": {
                    "targets": ["https://example.com", "example.com", "8.8.8.8"]
                }
            }
        ],
        "categories": {
            "email_security": "Email and communication security analysis",
            "visual_security": "Image and visual content analysis", 
            "geographic_intelligence": "Geographic and location-based intelligence",
            "predictive_analytics": "Predictive threat analysis and forecasting",
            "threat_intelligence": "External threat intelligence and reputation",
            "file_security": "File and hash-based security analysis",
            "domain_security": "Domain and web security analysis",
            "ip_intelligence": "IP address intelligence and analysis"
        },
        "integration_info": {
            "chat_endpoint": "/ai-chan/chat",
            "tool_suggestion_pattern": "When users ask for analysis, suggest relevant tools",
            "response_format": "JSON with standardized fields",
            "authentication": "Bearer token required",
            "rate_limits": "Standard API rate limits apply"
        }
    }
    
    return tools_info

# Dashboard API Endpoints
@app.get("/api/dashboard/summary", response_model=Dict[str, Any])
async def get_dashboard_summary(
    user_id: str = Depends(get_user_id)
):
    """Get dashboard summary statistics"""
    try:
        logger.info(f"📊 Dashboard summary requested by user: {user_id}")
        
        # Get user summary from analytics service
        user_summary = analytics_service.get_user_summary(user_id)
        
        # Get system status
        system_status = {
            "backend": "healthy",
            "ollama": "online" if ollama_client.available else "offline",
            "virustotal": "connected",
            "file_upload": "operational"
        }
        
        summary = {
            "total_analyses": user_summary.get("total_analyses", 0),
            "threats_detected": user_summary.get("threats_detected", 0),
            "files_scanned": user_summary.get("files_scanned", 0),
            "active_sessions": user_summary.get("active_sessions", 0),
            "system_status": system_status,
            "last_updated": datetime.now().isoformat()
        }
        
        return summary
        
    except Exception as e:
        logger.error(f"❌ Dashboard summary failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to load dashboard summary: {str(e)}")

@app.get("/api/dashboard/activity", response_model=List[Dict[str, Any]])
async def get_dashboard_activity(
    user_id: str = Depends(get_user_id),
    limit: int = 10
):
    """Get recent user activity"""
    try:
        logger.info(f"📊 Dashboard activity requested by user: {user_id}")
        
        # Get user activity from analytics service
        activities = analytics_service.get_user_activity(user_id, limit)
        
        # Format activities for frontend
        formatted_activities = []
        for activity in activities:
            formatted_activity = {
                "id": activity.get("id", str(uuid.uuid4())),
                "type": activity.get("type", "analysis"),
                "title": f"{activity.get('type', 'Analysis').title()}",
                "description": f"Activity: {activity.get('type', 'analysis')}",
                "timestamp": activity.get("timestamp", datetime.now().isoformat()),
                "status": "completed",
                "metadata": activity.get("metadata", {})
            }
            formatted_activities.append(formatted_activity)
        
        return formatted_activities
        
    except Exception as e:
        logger.error(f"❌ Dashboard activity failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to load dashboard activity: {str(e)}")

@app.get("/api/dashboard/analytics", response_model=Dict[str, Any])
async def get_dashboard_analytics(
    user_id: str = Depends(get_user_id),
    period: str = "30d"  # 7d, 30d, 90d
):
    """Get analytics data for charts"""
    try:
        logger.info(f"📊 Dashboard analytics requested by user: {user_id}")
        
        # Get analytics from analytics service
        analytics_data = analytics_service.get_analytics(period)
        
        return analytics_data
        
    except Exception as e:
        logger.error(f"❌ Dashboard analytics failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to load dashboard analytics: {str(e)}")

@app.get("/api/dashboard/status", response_model=Dict[str, Any])
async def get_dashboard_status():
    """Get system status information"""
    try:
        logger.info("📊 Dashboard status requested")
        
        # Check Ollama status
        ollama_status = "online" if ollama_client.available else "offline"
        ollama_models = ollama_client.available_models if ollama_client.available else []
        
        # Check VirusTotal status (you might want to add actual API call here)
        virustotal_status = "connected"  # Placeholder
        
        # Check file upload service status
        file_upload_status = "operational"  # Placeholder
        
        # Get system uptime (you might want to track this)
        uptime = "99.9%"  # Placeholder
        
        return {
            "backend": {
                "status": "healthy",
                "uptime": uptime,
                "version": "2.0.0"
            },
            "ollama": {
                "status": ollama_status,
                "models": ollama_models,
                "base_url": ollama_client.base_url
            },
            "virustotal": {
                "status": virustotal_status,
                "api_calls": "1,234/10,000"  # Placeholder
            },
            "file_upload": {
                "status": file_upload_status,
                "storage": "2.3GB/10GB"  # Placeholder
            },
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"❌ Dashboard status failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to load dashboard status: {str(e)}")

# Session Management Endpoints
@app.get("/sessions", response_model=List[Dict[str, Any]])
async def get_user_sessions(
    user_id: str = Depends(get_user_id),
    limit: int = 10
):
    """Get all active sessions for the current user"""
    try:
        logger.info(f"📋 Getting sessions for user: {user_id}")
        
        from modules.services.conversation_manager import ConversationManager
        conv_manager = ConversationManager(config)
        
        sessions = await conv_manager.get_user_sessions(user_id, limit)
        
        return sessions
        
    except Exception as e:
        logger.error(f"❌ Failed to get user sessions: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get sessions: {str(e)}")

@app.get("/sessions/{session_id}", response_model=Dict[str, Any])
async def get_session_details(
    session_id: str,
    user_id: str = Depends(get_user_id)
):
    """Get details and conversation history for a specific session"""
    try:
        logger.info(f"📋 Getting session details for session: {session_id}")
        
        from modules.services.conversation_manager import ConversationManager
        conv_manager = ConversationManager(config)
        
        # Get session summary
        session_summary = await conv_manager.get_session_summary(session_id)
        if not session_summary:
            raise HTTPException(status_code=404, detail="Session not found")
        
        # Get full conversation history
        conversation_history = await conv_manager.get_conversation_history(session_id, limit=50)
        
        return {
            **session_summary,
            "conversation_history": conversation_history
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"❌ Failed to get session details: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get session details: {str(e)}")

@app.delete("/sessions/{session_id}")
async def end_session(
    session_id: str,
    user_id: str = Depends(get_user_id)
):
    """End a specific session"""
    try:
        logger.info(f"📋 Ending session: {session_id}")
        
        from modules.services.conversation_manager import ConversationManager
        conv_manager = ConversationManager(config)
        
        success = await conv_manager.end_session(session_id)
        
        if success:
            return {"message": "Session ended successfully", "session_id": session_id}
        else:
            raise HTTPException(status_code=404, detail="Session not found")
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"❌ Failed to end session: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to end session: {str(e)}")

@app.get("/sessions/{session_id}/history", response_model=List[Dict[str, Any]])
async def get_session_history(
    session_id: str,
    user_id: str = Depends(get_user_id),
    limit: int = 50
):
    """Get conversation history for a specific session"""
    try:
        logger.info(f"📋 Getting history for session: {session_id}")
        
        from modules.services.conversation_manager import ConversationManager
        conv_manager = ConversationManager(config)
        
        history = await conv_manager.get_conversation_history(session_id, limit)
        
        return history
        
    except Exception as e:
        logger.error(f"❌ Failed to get session history: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get session history: {str(e)}")

# FastAPI handles exceptions automatically, no custom handlers needed 