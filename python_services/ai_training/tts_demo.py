#!/usr/bin/env python3
"""
Japanese TTS Demo Script
Demonstrates the Japanese Parler-TTS Mini integration with the anime AI system
"""

import asyncio
import requests
import json
import time
from pathlib import Path

# API base URL
API_BASE = "http://localhost:8000"

def test_tts_integration():
    """Test the TTS integration"""
    print("🎤 Japanese TTS Integration Demo")
    print("=" * 50)
    
    # Test 1: Check system status
    print("\n1. Checking system status...")
    try:
        response = requests.get(f"{API_BASE}/anime/status")
        if response.status_code == 200:
            status = response.json()
            print("✅ System status:")
            print(f"   - AI-chan TTS: {status['ai_chan']['capabilities']}")
            print(f"   - Haru TTS: {status['haru']['capabilities']}")
            print(f"   - TTS System: {status['tts_system']['status']}")
            print(f"   - Available voices: {status['tts_system']['voices']}")
        else:
            print(f"❌ Failed to get status: {response.status_code}")
            return
    except Exception as e:
        print(f"❌ Error connecting to API: {e}")
        return
    
    # Test 2: Get available voices
    print("\n2. Getting available voices...")
    try:
        response = requests.get(f"{API_BASE}/anime/tts/voices")
        if response.status_code == 200:
            voices = response.json()
            print(f"✅ Available voices: {voices['available_voices']}")
        else:
            print(f"❌ Failed to get voices: {response.status_code}")
    except Exception as e:
        print(f"❌ Error getting voices: {e}")
    
    # Test 3: AI-chan greeting with TTS
    print("\n3. Testing AI-chan greeting with TTS...")
    try:
        response = requests.get(f"{API_BASE}/anime/ai-chan/greeting")
        if response.status_code == 200:
            greeting = response.json()
            print(f"✅ AI-chan greeting: {greeting['greeting']}")
            print(f"   - Voice file: {greeting.get('voice_file', 'None')}")
            print(f"   - TTS available: {greeting.get('tts_available', False)}")
            
            # Play voice file if available
            if greeting.get('voice_file'):
                voice_url = f"{API_BASE}/anime/tts/audio/{greeting['voice_file']}"
                print(f"   - Voice URL: {voice_url}")
        else:
            print(f"❌ Failed to get AI-chan greeting: {response.status_code}")
    except Exception as e:
        print(f"❌ Error with AI-chan greeting: {e}")
    
    # Test 4: Haru greeting with TTS
    print("\n4. Testing Haru greeting with TTS...")
    try:
        response = requests.get(f"{API_BASE}/anime/haru/greeting")
        if response.status_code == 200:
            greeting = response.json()
            print(f"✅ Haru greeting: {greeting['greeting']}")
            print(f"   - Voice file: {greeting.get('voice_file', 'None')}")
            print(f"   - TTS available: {greeting.get('tts_available', False)}")
            
            # Play voice file if available
            if greeting.get('voice_file'):
                voice_url = f"{API_BASE}/anime/tts/audio/{greeting['voice_file']}"
                print(f"   - Voice URL: {voice_url}")
        else:
            print(f"❌ Failed to get Haru greeting: {response.status_code}")
    except Exception as e:
        print(f"❌ Error with Haru greeting: {e}")
    
    # Test 5: Custom TTS generation
    print("\n5. Testing custom TTS generation...")
    test_texts = [
        ("ai_chan", "こんにちは！フィッシングリンクの検出をお手伝いします！"),
        ("haru", "はぁ... めんどくさいけど、助けてやる..."),
        ("jsut", "JSUTです。日本語の音声合成をお楽しみください。"),
        ("random", "ランダムな音声で日本語を話しています。")
    ]
    
    for voice_type, text in test_texts:
        try:
            print(f"\n   Generating '{voice_type}' voice: {text}")
            response = requests.post(
                f"{API_BASE}/anime/tts/generate",
                data={
                    "text": text,
                    "voice_type": voice_type
                }
            )
            
            if response.status_code == 200:
                result = response.json()
                print(f"   ✅ Success! Voice file: {result['voice_file']}")
                
                # Get the audio file URL
                voice_url = f"{API_BASE}/anime/tts/audio/{result['voice_file']}"
                print(f"   🔊 Audio URL: {voice_url}")
            else:
                print(f"   ❌ Failed: {response.status_code} - {response.text}")
                
        except Exception as e:
            print(f"   ❌ Error: {e}")
    
    # Test 6: Analysis with voice warnings
    print("\n6. Testing analysis with voice warnings...")
    test_urls = [
        "https://google.com",  # Safe
        "https://example-phishing-site.com"  # Suspicious
    ]
    
    for url in test_urls:
        try:
            print(f"\n   Analyzing URL: {url}")
            response = requests.post(
                f"{API_BASE}/anime/ai-chan/analyze",
                data={"url": url}
            )
            
            if response.status_code == 200:
                analysis = response.json()
                print(f"   ✅ Analysis complete:")
                print(f"      - Danger detected: {analysis.get('danger_detected', False)}")
                print(f"      - Confidence: {analysis.get('confidence', 0)}")
                print(f"      - AI-chan message: {analysis.get('ai_chan_message', 'No message')}")
            else:
                print(f"   ❌ Analysis failed: {response.status_code}")
                
        except Exception as e:
            print(f"   ❌ Error: {e}")
    
    print("\n" + "=" * 50)
    print("🎉 TTS Demo completed!")
    print("\n📝 Usage examples:")
    print("   curl -X POST http://localhost:8000/anime/tts/generate \\")
    print("        -F 'text=こんにちは！' \\")
    print("        -F 'voice_type=ai_chan'")
    print("\n   curl http://localhost:8000/anime/ai-chan/greeting")
    print("\n   curl http://localhost:8000/anime/haru/greeting")

def test_voice_file_playback():
    """Test voice file playback"""
    print("\n🔊 Voice File Playback Test")
    print("=" * 30)
    
    # List voice files
    voice_dir = Path("voice_files")
    if voice_dir.exists():
        voice_files = list(voice_dir.glob("*.wav"))
        if voice_files:
            print(f"✅ Found {len(voice_files)} voice files:")
            for file in voice_files:
                print(f"   - {file.name}")
                voice_url = f"{API_BASE}/anime/tts/audio/{file.name}"
                print(f"     URL: {voice_url}")
        else:
            print("❌ No voice files found")
    else:
        print("❌ Voice files directory not found")

if __name__ == "__main__":
    print("🎌 Japanese TTS Integration Demo")
    print("Make sure the API server is running on http://localhost:8000")
    print()
    
    # Wait a moment for server to be ready
    time.sleep(2)
    
    # Run tests
    test_tts_integration()
    test_voice_file_playback()
    
    print("\n🎯 Next steps:")
    print("   1. Install TTS dependencies: pip install -r requirements.txt")
    print("   2. Start the API server: python start_python_only.py")
    print("   3. Run this demo: python ai_training/tts_demo.py")
    print("   4. Open browser to: http://localhost:8000/docs") 