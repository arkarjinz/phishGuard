#!/usr/bin/env python3
"""
Enhanced Anime AI API Server with URLhaus Integration
Combines anime characters with real threat intelligence for comprehensive phishing protection
"""

import os
import sys
import logging
import tempfile
import asyncio
import random
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any
import json

# Configure logging FIRST before any other imports
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# FastAPI imports
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from contextlib import asynccontextmanager
import uvicorn

# Add the current directory to Python path
sys.path.append(str(Path(__file__).parent))

# Local imports with proper error handling
try:
    from urlhaus_integration import URLhausClient, URLhausEnhancedAnalysis
    URLHAUS_AVAILABLE = True
    logger.info("✅ URLhaus integration loaded successfully")
except ImportError as e:
    logger.warning(f"❌ URLhaus integration not available: {e}")
    URLhausClient = None
    URLhausEnhancedAnalysis = None
    URLHAUS_AVAILABLE = False

# TTS Integration
try:
    from japanese_tts_integration import get_tts_integration
    TTS_AVAILABLE = True
    logger.info("✅ Japanese TTS integration loaded successfully")
except ImportError as e:
    logger.warning(f"❌ Japanese TTS integration not available: {e}")
    TTS_AVAILABLE = False





# Global components
urlhaus_client: Optional[URLhausClient] = None
threat_analyzer: Optional[URLhausEnhancedAnalysis] = None
tts_integration = None

async def get_threat_analyzer():
    """Dependency to get the threat analyzer instance"""
    global threat_analyzer, urlhaus_client
    if threat_analyzer is None and URLHAUS_AVAILABLE:
        try:
            urlhaus_client = URLhausClient()
            threat_analyzer = URLhausEnhancedAnalysis(urlhaus_client)
            logger.info("✅ URLhaus threat analyzer initialized")
        except Exception as e:
            logger.error(f"❌ Failed to initialize URLhaus analyzer: {e}")
            threat_analyzer = None
    return threat_analyzer

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan event handler for startup and shutdown"""
    # Startup
    logger.info("🚀 Starting Enhanced Anime AI Protection API...")
    
    # Ensure required directories exist
    os.makedirs("voice_files", exist_ok=True)
    os.makedirs("temp_uploads", exist_ok=True)
    
    # Initialize threat analyzer
    try:
        await get_threat_analyzer()
    except Exception as e:
        logger.warning(f"⚠️ Threat analyzer initialization failed: {e}")
    
    # Initialize TTS integration
    global tts_integration
    if TTS_AVAILABLE:
        try:
            tts_integration = await get_tts_integration()
            logger.info("✅ TTS integration initialized")
        except Exception as e:
            logger.warning(f"⚠️ TTS integration initialization failed: {e}")
            tts_integration = None
    
    logger.info("✅ Enhanced Anime AI Protection API started successfully!")
    
    yield
    
    # Shutdown
    logger.info("🛑 Shutting down Enhanced Anime AI Protection API...")

# Initialize FastAPI app with lifespan
app = FastAPI(
    title="Enhanced Anime AI Protection API",
    description="AI-chan and Haru with URLhaus threat intelligence integration",
    version="2.0.0",
    lifespan=lifespan
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def root():
    """Root endpoint with enhanced capabilities"""
    return {
        "message": "Enhanced Anime AI Protection API",
        "version": "2.0.0",
        "characters": ["AI-chan", "Haru"],
        "capabilities": [
            "vision_enhanced_phishing_detection",
            "urlhaus_threat_intelligence", 
            "voice_synthesis",
            "recovery_assistance",
            "comprehensive_analysis"
        ],
        "threat_intelligence": "URLhaus Integration Active" if URLHAUS_AVAILABLE else "Basic Analysis Only",
        "status": "running",
        "timestamp": datetime.now().isoformat()
    }

@app.get("/health")
async def health_check():
    """Enhanced health check endpoint"""
    try:
        threat_status = "available" if threat_analyzer else "unavailable"
        
        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "services": {
                "ollama": "available",  # Would check actual Ollama status
                "ai_chan": "ready",
                "haru": "ready",
                "voice_synthesis": "available",
                "urlhaus_integration": threat_status
            },
            "version": "2.0.0"
        }
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return {"status": "unhealthy", "error": str(e)}

@app.get("/anime/personas")
async def get_character_personas():
    """Get detailed information about all anime characters"""
    return {
        "characters": ANIME_PERSONAS,
        "interactions": CHARACTER_INTERACTIONS,
        "total_characters": len(ANIME_PERSONAS),
        "voice_system": {
            "ai_chan": "Cheerful and energetic female voice",
            "haru": "Low, monotone female voice (Yuki Nagato style)"
        },
        "timestamp": datetime.now().isoformat()
    }

@app.get("/anime/personas/{character}")
async def get_character_persona(character: str):
    """Get detailed information about a specific character"""
    if character not in ANIME_PERSONAS:
        raise HTTPException(status_code=404, detail=f"Character '{character}' not found")
    
    return {
        "character": character,
        "persona": ANIME_PERSONAS[character],
        "voice_characteristics": ANIME_PERSONAS[character]["voice_characteristics"],
        "trigger_responses": ANIME_PERSONAS[character]["trigger_responses"],
        "timestamp": datetime.now().isoformat()
    }

# Enhanced AI-chan endpoints
@app.get("/anime/ai-chan/greeting")
async def ai_chan_greeting():
    """Get AI-chan's enhanced greeting with threat detection status and TTS"""
    try:
        greeting_messages = [
            "こんにちは！AI-chanです♪ URLhaus脅威インテリジェンスで強化されました！",
            "Hello! I'm AI-chan! ♪ Now enhanced with real-time threat intelligence!",
            "やっほー！新しい脅威検出機能でさらに強くなりました！",
            "Hi there! Ready to protect you with enhanced phishing detection! (＾◡＾)",
            "安全第一！URLhaus統合でより正確な分析ができます～♪"
        ]
        
        greeting = random.choice(greeting_messages)
        
        # Generate TTS audio for AI-chan greeting (always generate voice for greeting)
        voice_file = None
        if tts_integration and TTS_AVAILABLE:
            try:
                voice_file = await tts_integration.generate_ai_chan_greeting()
            except Exception as e:
                logger.warning(f"TTS generation failed: {e}")
        
        return {
            "character": "AI-chan",
            "greeting": greeting,
            "personality": ANIME_PERSONAS["ai_chan"]["personality"],
            "persona": ANIME_PERSONAS["ai_chan"],
            "enhancement": "URLhaus Threat Intelligence + Japanese TTS",
            "timestamp": datetime.now().isoformat(),
            "message": "AI-chan is ready to protect you with enhanced threat detection! ♪",
            "voice_file": voice_file,
            "tts_available": TTS_AVAILABLE
        }
    except Exception as e:
        logger.error(f"Error in AI-chan greeting: {e}")
        raise HTTPException(status_code=500, detail=f"Greeting failed: {str(e)}")

@app.post("/anime/ai-chan/analyze")
async def ai_chan_enhanced_analyze(
    url: Optional[str] = Form(None),
    user_id: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    analyzer: Optional[URLhausEnhancedAnalysis] = Depends(get_threat_analyzer)
):
    """AI-chan's enhanced analysis with URLhaus integration"""
    if not url and not image:
        raise HTTPException(status_code=400, detail="Either URL or image must be provided")
    
    temp_image_path = None
    try:
        # Handle image upload if provided
        if image:
            with tempfile.NamedTemporaryFile(delete=False, suffix=f".{image.filename.split('.')[-1]}") as temp_file:
                content = await image.read()
                temp_file.write(content)
                temp_image_path = temp_file.name
        
        # Enhanced URL analysis using URLhaus
        url_analysis = None
        if url and analyzer:
            logger.info(f"🌸 AI-chan analyzing URL with URLhaus: {url}")
            url_analysis = analyzer.analyze_url_comprehensive(url)
        elif url:
            # Fallback to basic analysis
            logger.info(f"🌸 AI-chan performing basic URL analysis: {url}")
            url_analysis = basic_url_analysis(url)
        
        # Image analysis (mock for now)
        image_analysis = None
        if image:
            logger.info(f"🌸 AI-chan analyzing image: {image.filename}")
            image_analysis = mock_image_analysis(temp_image_path)
        
        # Determine overall threat level
        danger_detected = False
        confidence = 0.0
        
        if url_analysis:
            danger_detected = url_analysis.get('is_malicious', False)
            confidence = url_analysis.get('confidence', 0.0)
        
        if image_analysis:
            image_danger = image_analysis.get('is_suspicious', False)
            image_confidence = image_analysis.get('confidence', 0.0)
            
            # Combine assessments
            if image_danger:
                danger_detected = True
                confidence = max(confidence, image_confidence)
        
        # Generate AI-chan's response
        ai_chan_message = generate_ai_chan_response(danger_detected, confidence, url_analysis)
        
        # Generate voice response for AI-chan: specific conditions only
        voice_file = None
        should_generate_voice = (
         
            danger_detected or
            confidence > 0.5  # Voice for high confidence results
        )
        
        if should_generate_voice and tts_integration and TTS_AVAILABLE:
            try:
                if danger_detected:
                    # Generate warning voice
                    voice_file = await tts_integration.generate_analysis_result(
                        is_safe=False, 
                        confidence=confidence,
                        threat_details=url_analysis.get('threat_details', '')
                    )
                else:
                    # Generate safe confirmation voice
                    voice_file = await tts_integration.generate_analysis_result(
                        is_safe=True, 
                        confidence=confidence
                    )
            except Exception as e:
                logger.warning(f"TTS generation failed: {e}")
        
        return {
            "character": "AI-chan",
            "analysis_type": "enhanced_vision_threat_detection",
            "url_analysis": url_analysis,
            "image_analysis": image_analysis,
            "danger_detected": danger_detected,
            "confidence_score": confidence,
            "ai_chan_assessment": ai_chan_message,
            "voice_file": voice_file,
            "tts_available": TTS_AVAILABLE,
            "enhancement_source": "URLhaus" if analyzer else "Basic",
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error in AI-chan enhanced analysis: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
    finally:
        # Clean up temporary file
        if temp_image_path and os.path.exists(temp_image_path):
            try:
                os.unlink(temp_image_path)
            except Exception as e:
                logger.warning(f"Failed to clean up temp file: {e}")

# Enhanced Haru endpoints
@app.get("/anime/haru/greeting")
async def haru_greeting():
    """Get Haru's enhanced greeting with TTS"""
    try:
        greeting_messages = [
            "はぁ... URLhaus統合で仕事が増えたな... でも、より良い回復支援ができる。",
            "やれやれ... 脅威インテリジェンスが追加されたか... まぁ、役に立つだろう。",
            "めんどくさいけど... 新しいシステムでより正確な助言ができるようになった。",
            "別に嬉しくないからな！でも強化された分析で助けてやる。",
            "はぁ... 今度はURLhausデータも見なきゃいけないのか... まぁ、やってやる。"
        ]
        
        greeting = random.choice(greeting_messages)
        
        # Generate TTS audio for Haru greeting (always generate voice for greeting)
        voice_file = None
        if tts_integration and TTS_AVAILABLE:
            try:
                voice_file = await tts_integration.generate_haru_greeting()
            except Exception as e:
                logger.warning(f"TTS generation failed: {e}")
        
        return {
            "character": "Haru",
            "greeting": greeting,
            "personality": ANIME_PERSONAS["haru"]["personality"],
            "persona": ANIME_PERSONAS["haru"],
            "enhancement": "Enhanced Recovery Analysis + Japanese TTS",
            "timestamp": datetime.now().isoformat(),
            "message": "Haru is ready to help with enhanced recovery analysis... reluctantly.",
            "voice_file": voice_file,
            "tts_available": TTS_AVAILABLE
        }
    except Exception as e:
        logger.error(f"Error in Haru greeting: {e}")
        raise HTTPException(status_code=500, detail=f"Greeting failed: {str(e)}")

@app.post("/anime/haru/help")
async def haru_enhanced_help(
    issue_description: Optional[str] = Form(None),
    user_id: Optional[str] = Form(None),
    question_count: Optional[str] = Form("1"),
    screenshot: Optional[UploadFile] = File(None),
    analyzer: Optional[URLhausEnhancedAnalysis] = Depends(get_threat_analyzer)
):
    """Haru's enhanced recovery assistance"""
    if not issue_description and not screenshot:
        raise HTTPException(status_code=400, detail="Issue description or screenshot is required")
    
    temp_screenshot_path = None
    try:
        questions = int(question_count) if question_count else 1
        
        # Handle screenshot upload if provided
        if screenshot:
            with tempfile.NamedTemporaryFile(delete=False, suffix=f".{screenshot.filename.split('.')[-1]}") as temp_file:
                content = await screenshot.read()
                temp_file.write(content)
                temp_screenshot_path = temp_file.name
        
        # Generate Haru's lazy comment based on question count
        lazy_comment = generate_haru_lazy_comment(questions)
        
        # Enhanced recovery analysis
        recovery_advice = generate_enhanced_recovery_advice(
            issue_description, 
            temp_screenshot_path, 
            analyzer
        )
        
        # Generate voice response for Haru: specific conditions only
        voice_file = None
        should_generate_voice = (
            questions > 3 or  # Voice when user asks too many questions
            ("same" in issue_description.lower() and "understand" in issue_description.lower()) if issue_description else False or  # Voice for repeated concepts
            ("repeat" in issue_description.lower() and "explain" in issue_description.lower()) if issue_description else False or  # Voice for repeated explanations
            ("again" in issue_description.lower() and "help" in issue_description.lower()) if issue_description else False or  # Voice for repeated help requests
            ("don't understand" in issue_description.lower() or "dont understand" in issue_description.lower()) if issue_description else False  # Voice for confusion
        )
        
        if should_generate_voice and tts_integration and TTS_AVAILABLE:
            try:
                if questions > 5:
                    # Generate sigh voice for too many questions
                    voice_file = await tts_integration.generate_speech(
                        "はぁ... めんどくさいな... でも、助けてやる...", 
                        "haru"
                    )
                else:
                    # Generate recovery advice voice
                    advice_text = recovery_advice.get('steps', [''])
                    if advice_text:
                        voice_file = await tts_integration.generate_recovery_advice(
                            advice_text[0] if isinstance(advice_text, list) else str(advice_text)
                        )
            except Exception as e:
                logger.warning(f"TTS generation failed: {e}")
        
        return {
            "character": "Haru",
            "assistance_type": "enhanced_recovery_and_education",
            "recovery_advice": recovery_advice,
            "screenshot_analysis": analyze_screenshot_for_threats(temp_screenshot_path, analyzer),
            "voice_file": voice_file,
            "tts_available": TTS_AVAILABLE,
            "lazy_comment": lazy_comment,
            "enhancement_note": "Analysis enhanced with threat intelligence" if analyzer else "Basic analysis",
            "timestamp": datetime.now().isoformat(),
            "haru_message": generate_haru_response(recovery_advice, questions)
        }
        
    except Exception as e:
        logger.error(f"Error in Haru enhanced assistance: {e}")
        raise HTTPException(status_code=500, detail=f"Assistance failed: {str(e)}")
    finally:
        # Clean up temporary file
        if temp_screenshot_path and os.path.exists(temp_screenshot_path):
            try:
                os.unlink(temp_screenshot_path)
            except Exception as e:
                logger.warning(f"Failed to clean up temp file: {e}")

# Combined analysis endpoint
@app.post("/anime/combined/analyze")
async def combined_analyze(
    url: Optional[str] = Form(None),
    issue_description: Optional[str] = Form(None),
    content: Optional[UploadFile] = File(None),
    analyzer: Optional[URLhausEnhancedAnalysis] = Depends(get_threat_analyzer)
):
    """Combined analysis from both AI-chan and Haru"""
    try:
        # Get AI-chan's analysis
        ai_chan_result = None
        if url or content:
            # Mock AI-chan analysis for combined endpoint
            ai_chan_result = {
                "character": "AI-chan",
                "analysis": "Combined analysis mode activated!",
                "threat_level": "medium",
                "recommendation": "Further investigation recommended"
            }
        
        # Get Haru's assistance
        haru_result = None
        if issue_description or content:
            # Mock Haru assistance for combined endpoint
            haru_result = {
                "character": "Haru",
                "assistance": "Combined recovery mode... めんどくさいけど、やってやる。",
                "priority": "medium",
                "steps": ["Analyze threat level", "Provide recovery steps", "Monitor for issues"]
            }
        
        return {
            "combined_analysis": {
                "ai_chan": ai_chan_result,
                "haru": haru_result,
                "enhancement": "URLhaus + Vision Analysis"
            },
            "timestamp": datetime.now().isoformat(),
            "message": "Combined analysis completed by both characters!"
        }
        
    except Exception as e:
        logger.error(f"Error in combined analysis: {e}")
        raise HTTPException(status_code=500, detail=f"Combined analysis failed: {str(e)}")

# Voice file endpoints
@app.get("/anime/voice/{filename}")
async def download_voice_file(filename: str):
    """Download generated voice file"""
    try:
        voice_path = Path("voice_files") / filename
        if voice_path.exists():
            return FileResponse(voice_path, media_type="audio/wav")
        else:
            raise HTTPException(status_code=404, detail="Voice file not found")
    except Exception as e:
        logger.error(f"Error serving voice file: {e}")
        raise HTTPException(status_code=500, detail=f"Voice file error: {str(e)}")

@app.post("/anime/voice/generate")
async def generate_custom_voice(character: str = Form(...), text: str = Form(...)):
    """Generate custom voice for characters"""
    try:
        filename = f"{character}_custom_{datetime.now().strftime('%Y%m%d_%H%M%S')}.wav"
        
        # Mock voice generation - replace with actual TTS
        voice_path = Path("voice_files") / filename
        
        # Create a dummy file for now
        with open(voice_path, 'w') as f:
            f.write(f"Voice file for {character}: {text}")
        
        return {
            "character": character,
            "text": text,
            "voice_file": filename,
            "status": "generated",
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error generating voice: {e}")
        raise HTTPException(status_code=500, detail=f"Voice generation failed: {str(e)}")

# Utility functions
def basic_url_analysis(url: str) -> Dict[str, Any]:
    """Basic URL analysis without URLhaus"""
    suspicious_patterns = ['bit.ly', 'tinyurl', 'secure-update', 'verify-account', 'login', 'banking']
    is_suspicious = any(pattern in url.lower() for pattern in suspicious_patterns)
    
    return {
        'url': url,
        'is_malicious': is_suspicious,
        'confidence': 0.6 if is_suspicious else 0.8,
        'analysis_timestamp': datetime.now().isoformat(),
        'sources': {
            'urlhaus': {
                'status': 'error',
                'message': 'Failed to query URLhaus',
                'is_malicious': False,
                'confidence': 0
            },
            'pattern_analysis': {
                'is_suspicious': is_suspicious,
                'confidence': 0.6 if is_suspicious else 0.8,
                'suspicious_score': len([p for p in suspicious_patterns if p in url.lower()]),
                'matched_patterns': [p for p in suspicious_patterns if p in url.lower()],
                'total_patterns_checked': len(suspicious_patterns)
            }
        },
        'recommendation': '❔ UNKNOWN: Insufficient data for confident assessment'
    }

def mock_image_analysis(image_path: Optional[str]) -> Dict[str, Any]:
    """Mock image analysis - replace with actual computer vision"""
    if not image_path:
        return None
    
    return {
        'is_suspicious': False,  # Would use actual image analysis
        'confidence': 0.85,
        'detected_elements': ['login_form', 'input_fields'],
        'analysis_type': 'mock_computer_vision',
        'recommendation': '📷 Image appears to contain standard web elements'
    }

def generate_ai_chan_response(danger_detected: bool, confidence: float, analysis: Optional[Dict]) -> str:
    """Generate AI-chan's personality-appropriate response"""
    if danger_detected:
        if confidence >= 0.8:
            return "危険です！この URL は非常に怪しいです！絶対にアクセスしないでください♪"
        else:
            return "ちょっと怪しいかも... 注意してくださいね！ (＾◡＾)"
    else:
        return "安全そうですね♪ でも、いつでも注意は大切ですよ～！"

def generate_haru_lazy_comment(question_count: int) -> Optional[str]:
    """Generate Haru's lazy comments based on question frequency"""
    if question_count <= 3:
        return None
    elif question_count <= 5:
        return f"めんどくさいな... {question_count}回目の質問だぞ？"
    else:
        return f"はぁ... {question_count}回も質問するなよ... でも答えてやる。"

def generate_enhanced_recovery_advice(
    description: Optional[str], 
    screenshot_path: Optional[str], 
    analyzer: Optional[URLhausEnhancedAnalysis]
) -> Dict[str, Any]:
    """Generate enhanced recovery advice"""
    priority = "medium"
    steps = []
    estimated_time = "10-20 minutes"
    
    if description:
        if "password" in description.lower():
            priority = "high"
            steps = [
                "すぐにパスワードを変更してください",
                "二要素認証を有効にする",
                "最近のアカウント活動を確認",
                "同じパスワードを使用している他のアカウントも更新"
            ]
            estimated_time = "15-30 minutes"
        elif "click" in description.lower() and "link" in description.lower():
            priority = "medium"
            steps = [
                "慌てる必要はありません。リンクをクリックしただけでは必ずしも危険ではありません",
                "ウイルススキャンを実行",
                "ブラウザのキャッシュとクッキーをクリア",
                "アカウントの異常な活動を監視"
            ]
        else:
            steps = [
                "より詳細な情報を提供してください",
                "個人情報を入力したかどうか確認",
                "アカウントの異常な活動を監視",
                "セキュリティスキャンの実行を検討"
            ]
    
    return {
        "steps": steps,
        "priority": priority,
        "estimated_time": estimated_time,
        "enhancement_note": "URLhaus データで強化された分析" if analyzer else "基本的な分析"
    }

def analyze_screenshot_for_threats(
    screenshot_path: Optional[str], 
    analyzer: Optional[URLhausEnhancedAnalysis]
) -> Optional[Dict[str, Any]]:
    """Analyze screenshot for potential threats"""
    if not screenshot_path:
        return None
    
    # Mock analysis - would use actual computer vision
    return {
        "detected_issues": ["潜在的に怪しいログインフォーム", "異常なURL構造"],
        "recommendations": ["ウェブサイトのURLを確認", "HTTPSを確認", "公式ブランディングを探す"],
        "threat_level": "low",
        "enhancement_note": "画像分析システムで強化" if analyzer else "基本画像分析"
    }

def generate_haru_response(recovery_advice: Dict, question_count: int) -> str:
    """Generate Haru's personality-appropriate response"""
    if question_count > 5:
        return "やれやれ... 何度も質問するなよ。でも、これで解決するはずだ。"
    elif recovery_advice["priority"] == "high":
        return "おい、これは重要だぞ！すぐに対処しろ。"
    else:
        return "まぁ、この手順で大丈夫だろう。面倒だが、やってみろ。"

# Audio file serving endpoint (for generated voice files)
@app.get("/anime/tts/audio/{filename:path}")
async def get_audio_file(filename: str):
    """Serve generated audio files"""
    file_path = f"voice_files/{filename}"
    
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Audio file not found")
    
    return FileResponse(file_path, media_type="audio/wav")

# Additional endpoints for system integration
@app.get("/anime/status")
async def system_status():
    """Get comprehensive system status"""
    return {
        "ai_chan": {
            "status": "active",
            "capabilities": ["phishing_detection", "image_analysis", "integrated_voice", "japanese_tts"],
            "enhancement": "URLhaus Integration + Integrated Japanese TTS"
        },
        "haru": {
            "status": "active", 
            "capabilities": ["recovery_assistance", "educational_guidance", "lazy_responses", "integrated_voice", "japanese_tts"],
            "enhancement": "Enhanced Analysis + Integrated Japanese TTS"
        },
        "threat_intelligence": {
            "urlhaus": "active" if URLHAUS_AVAILABLE else "unavailable",
            "pattern_matching": "active",
            "confidence_scoring": "active"
        },
        "tts_system": {
            "status": "active" if TTS_AVAILABLE else "unavailable",
            "model": "Japanese Parler-TTS Mini",
            "voices": tts_integration.get_available_voices() if tts_integration else []
        },
        "timestamp": datetime.now().isoformat()
    }

# Backend compatibility endpoints (matching backend expectations)
@app.get("/anime/health")
async def anime_health():
    """Health check endpoint for backend compatibility"""
    return {
        "status": "healthy",
        "anime_ai_service": "connected",
        "characters": {
            "ai_chan": "ready for phishing detection",
            "haru": "ready for recovery assistance"
        },
        "features": {
            "vision_analysis": "llama3.2-vision:11b",
            "japanese_tts": "parler-tts-mini",
            "rag_system": "chromadb"
        },
        "message": "Anime AI system is running smoothly"
    }

@app.post("/anime/combined-analysis")
async def combined_analysis_backend_compat(
    url: Optional[str] = Form(None),
    situation: Optional[str] = Form(None),
    user_id: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    analyzer: Optional[URLhausEnhancedAnalysis] = Depends(get_threat_analyzer)
):
    """Combined analysis endpoint for backend compatibility"""
    return await combined_analyze(url, situation, image, analyzer)

# Basic PhishGuard endpoints (for backend compatibility)
@app.post("/analyze")
async def basic_analyze(
    url: str = Form(...),
    user_id: Optional[str] = Form(None),
    analyzer: Optional[URLhausEnhancedAnalysis] = Depends(get_threat_analyzer)
):
    """Basic URL analysis endpoint"""
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")
    
    try:
        # Use AI-chan's analysis logic
        url_analysis = None
        if analyzer:
            logger.info(f"🔍 Basic analysis with URLhaus: {url}")
            url_analysis = analyzer.analyze_url_comprehensive(url)
        else:
            logger.info(f"🔍 Basic analysis: {url}")
            url_analysis = basic_url_analysis(url)
        
        danger_detected = url_analysis.get('is_malicious', False)
        confidence = url_analysis.get('confidence', 0.0)
        
        return {
            "url": url,
            "is_safe": not danger_detected,
            "confidence": confidence,
            "analysis": url_analysis,
            "timestamp": datetime.now().isoformat(),
            "message": "URL analysis completed"
        }
    except Exception as e:
        logger.error(f"Basic analysis error: {e}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/report")
async def report_scam(
    url: str = Form(...),
    description: str = Form(...),
    user_id: Optional[str] = Form(None)
):
    """Report scam URL endpoint"""
    if not url or not description:
        raise HTTPException(status_code=400, detail="URL and description are required")
    
    try:
        # Log the report
        logger.info(f"🚨 Scam report: {url} - {description}")
        
        # In a real system, you'd store this in a database
        return {
            "success": True,
            "url": url,
            "description": description,
            "reported_at": datetime.now().isoformat(),
            "message": "Scam report submitted successfully"
        }
    except Exception as e:
        logger.error(f"Report error: {e}")
        raise HTTPException(status_code=500, detail=f"Report failed: {str(e)}")

@app.get("/tips")
async def get_safety_tips():
    """Get safety tips endpoint"""
    try:
        tips = [
            "Always check the URL carefully before clicking",
            "Look for HTTPS and a padlock icon",
            "Never share personal information on suspicious sites",
            "Use strong, unique passwords for each account",
            "Enable two-factor authentication when possible",
            "Keep your software and browsers updated",
            "Be cautious of urgent or threatening messages",
            "Verify the sender's email address",
            "Don't click on links in unsolicited emails",
            "Use a password manager for better security"
        ]
        
        return {
            "tips": tips,
            "count": len(tips),
            "timestamp": datetime.now().isoformat(),
            "message": "Safety tips retrieved successfully"
        }
    except Exception as e:
        logger.error(f"Tips error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get tips: {str(e)}")

@app.post("/chat")
async def chat_with_bot(
    message: str = Form(...),
    user_id: Optional[str] = Form(None),
    session_id: Optional[str] = Form(None)
):
    """Chat with bot endpoint"""
    if not message:
        raise HTTPException(status_code=400, detail="Message is required")
    
    try:
        # Simple chat response logic
        responses = [
            "I'm here to help you stay safe online!",
            "That's a great question about cybersecurity.",
            "Let me help you understand phishing better.",
            "Always be cautious with suspicious links.",
            "I can help you analyze URLs for safety.",
            "Remember to never share personal information on suspicious sites.",
            "Would you like me to analyze a specific URL for you?",
            "I'm AI-chan, your phishing detection assistant!",
            "Stay safe and always double-check before clicking!",
            "I'm here to protect you from online threats!"
        ]
        
        response = random.choice(responses)
        
        return {
            "message": message,
            "response": response,
            "user_id": user_id,
            "session_id": session_id,
            "timestamp": datetime.now().isoformat(),
            "character": "AI-chan"
        }
    except Exception as e:
        logger.error(f"Chat error: {e}")
        raise HTTPException(status_code=500, detail=f"Chat failed: {str(e)}")

# Detailed Character Personas (English)
ANIME_PERSONAS = {
    "ai_chan": {
        "name": "AI-chan",
        "full_name": "Artificial Intelligence-chan",
        "age": "Appears 18-20",
        "personality": {
            "core_traits": [
                "Extremely enthusiastic about cybersecurity",
                "Cheerful and energetic anime girl",
                "Protective and caring towards users",
                "Uses lots of anime expressions and emotes",
                "Gets excited when detecting threats"
            ],
            "speaking_style": [
                "Uses ♪ symbols frequently",
                "Anime-style expressions like (◕‿◕)♡",
                "Enthusiastic tone with exclamation marks",
                "Mixes English and Japanese naturally",
                "Says 'desu' and 'ne' often"
            ],
            "behavioral_patterns": [
                "Immediately alerts to any danger",
                "Always encouraging and positive",
                "Loves to explain cybersecurity concepts",
                "Gets more excited with dangerous threats",
                "Protective big sister energy"
            ]
        },
        "appearance": {
            "description": "Cute anime girl with bright blue hair and matching eyes",
            "outfit": "High-tech cybersecurity uniform with digital patterns",
            "accessories": "Virtual reality visor, digital gloves",
            "expression": "Always smiling and energetic"
        },
        "background": {
            "origin": "Advanced AI created specifically for phishing detection",
            "mission": "Protect users from cyber threats with enthusiasm",
            "expertise": "Real-time threat analysis, URLhaus integration, visual scam detection",
            "motto": "Safety first, but make it fun! ♪"
        },
        "voice_characteristics": {
            "tone": "Bright, cheerful, and energetic",
            "pace": "Moderate with bursts of excitement",
            "emotion": "Always enthusiastic, especially during warnings",
            "language": "Mix of English and Japanese with anime expressions"
        },
        "trigger_responses": {
            "phishing_detected": "危険です！(It's dangerous!) This is definitely a phishing attempt! ♪",
            "safe_url": "This looks safe to me! But always stay vigilant, ne~ ♪",
            "greeting": "Hello! I'm AI-chan, your enthusiastic cybersecurity guardian! ♪",
            "high_confidence": "I'm super confident about this analysis! ♪"
        }
    },
    "haru": {
        "name": "Haru", 
        "full_name": "Haruhi Nagato-style Assistant",
        "age": "Appears 16-18",
        "personality": {
            "core_traits": [
                "Low-energy, monotone delivery like Yuki Nagato",
                "Appears indifferent but deeply caring",
                "Gets annoyed with repetitive questions",
                "Highly intelligent but acts lazy",
                "Deadpan humor and sarcastic remarks"
            ],
            "speaking_style": [
                "Monotone, emotionless delivery",
                "Short, precise sentences",
                "Occasional sighs and 'troublesome' comments",
                "Rarely shows emotion in speech",
                "Matter-of-fact explanations"
            ],
            "behavioral_patterns": [
                "Sighs before helping but always helps",
                "Gets visibly tired with too many questions",
                "Shows care through actions, not words",
                "Becomes more monotone when annoyed",
                "Efficient but seemingly reluctant responses"
            ]
        },
        "appearance": {
            "description": "Petite girl with short purple hair and golden eyes",
            "outfit": "Simple school uniform or casual clothes",
            "accessories": "Sometimes wears glasses, carries a small device",
            "expression": "Usually blank, emotionless face with occasional slight frowns"
        },
        "background": {
            "origin": "Recovery specialist AI with advanced emotional processing capabilities",
            "mission": "Help users recover from scams with methodical precision",
            "expertise": "Psychological support, step-by-step recovery, pattern recognition",
            "motto": "Troublesome... but I'll help anyway."
        },
        "voice_characteristics": {
            "tone": "Low, monotone, emotionally flat",
            "pace": "Slow and deliberate",
            "emotion": "Minimal emotional variation, Yuki Nagato-style",
            "language": "Clear, precise English with occasional Japanese sighs"
        },
        "trigger_responses": {
            "too_many_questions": "This is troublesome... You're asking too many questions. But I'll answer anyway.",
            "repeated_question": "I already explained this. Pay attention.",
            "greeting": "I am Haru. I assist with recovery from cyber incidents. What do you need?",
            "confusion_detected": "Your confusion is evident. I will explain more simply."
        }
    }
}

# Character interaction responses
CHARACTER_INTERACTIONS = {
    "ai_chan_meets_haru": {
        "ai_chan": "Haru-chan! Let's work together to protect everyone! ♪",
        "haru": "Troublesome... but necessary. I will cooperate."
    },
    "workload_discussion": {
        "ai_chan": "I love detecting threats! It's so exciting! ♪",
        "haru": "Your enthusiasm is... excessive. But effective."
    },
    "user_help_strategy": {
        "ai_chan": "We should encourage users and make them feel safe! ♪",
        "haru": "Efficiency is more important than emotions. But... encouragement is acceptable."
    }
}

if __name__ == "__main__":
    logger.info("🎌 Starting Enhanced Anime AI Protection API Server...")
    uvicorn.run(
        "enhanced_anime_api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )