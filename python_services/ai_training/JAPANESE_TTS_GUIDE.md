# Japanese TTS Integration Guide

## Overview

This guide covers the integration of Japanese Parler-TTS Mini into the Anime AI PhishGuard system. The TTS (Text-to-Speech) functionality allows AI-chan and Haru to speak in natural Japanese, enhancing the user experience with voice interactions.

## Features

- **Japanese Voice Synthesis**: High-quality Japanese speech using Parler-TTS Mini
- **Multiple Voice Types**: Different personalities for AI-chan, Haru, and more
- **Real-time Generation**: On-demand voice synthesis for dynamic content
- **Character-specific Voices**: Unique voice characteristics for each anime character
- **Audio File Serving**: Direct access to generated audio files via API

## Installation

### Prerequisites

1. **Python Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **TTS-specific Dependencies**:
   ```bash
   pip install git+https://github.com/huggingface/parler-tts.git
   pip install git+https://github.com/getuka/RubyInserter.git
   ```

3. **System Requirements**:
   - Python 3.8+
   - CUDA support (optional, for faster generation)
   - At least 4GB RAM
   - 2GB disk space for model

### Model Information

- **Model**: `2121-8/japanese-parler-tts-mini`
- **Base Model**: Parler-TTS Mini v1
- **Language**: Japanese
- **License**: Other (research, education, commercial use allowed)
- **Special Note**: Uses custom tokenizer (not compatible with original Parler-TTS)

## Voice Types

### Available Voices

1. **ai_chan**: Cheerful and energetic female voice
   - Personality: Bright, enthusiastic, protective
   - Use case: Greetings, warnings, positive feedback

2. **haru**: Gentle and caring female voice
   - Personality: Warm, soothing, helpful
   - Use case: Recovery advice, comfort, guidance

3. **jsut**: Expressive and animated voice
   - Personality: Dynamic, engaging, clear
   - Use case: General announcements, demonstrations

4. **random**: Standard female voice
   - Personality: Neutral, clear, moderate pace
   - Use case: Default fallback, general use

### Voice Descriptions

Each voice type has specific characteristics defined in the TTS integration:

```python
voice_descriptions = {
    "ai_chan": "A female speaker with a cheerful and energetic voice, speaking at a moderate pace with clear pronunciation in a well-lit environment, resulting in a bright and engaging audio recording.",
    "haru": "A female speaker with a gentle and caring voice, speaking slowly and clearly with warmth in her tone, in a quiet and peaceful setting, creating a soothing and comforting audio experience.",
    "jsut": "JSUT speaks with an expressive and animated tone in an excellent recording, with a very close-sounding proximity that suggests a private and intimate setting, and delivers her words at a rapid pace.",
    "random": "A female speaker with a slightly high-pitched voice delivers her words at a moderate speed with a quite monotone tone in a confined environment, resulting in a quite clear audio recording."
}
```

## API Endpoints

### TTS Generation

#### Generate Custom Speech
```http
POST /anime/tts/generate
Content-Type: application/x-www-form-urlencoded

text=こんにちは！フィッシングリンクの検出をお手伝いします！
voice_type=ai_chan
output_filename=optional_custom_name.wav
```

**Response**:
```json
{
    "success": true,
    "voice_file": "tts_output_123456.wav",
    "voice_type": "ai_chan",
    "text": "こんにちは！フィッシングリンクの検出をお手伝いします！",
    "timestamp": "2024-01-01T12:00:00"
}
```

#### Get Available Voices
```http
GET /anime/tts/voices
```

**Response**:
```json
{
    "available_voices": ["ai_chan", "haru", "jsut", "random"],
    "tts_available": true,
    "timestamp": "2024-01-01T12:00:00"
}
```

#### Access Audio Files
```http
GET /anime/tts/audio/{filename}
```

Returns the audio file as a WAV stream.

### Character Endpoints with TTS

#### AI-chan Greeting
```http
GET /anime/ai-chan/greeting
```

**Response**:
```json
{
    "character": "AI-chan",
    "greeting": "こんにちは！AI-chanです♪ URLhaus脅威インテリジェンスで強化されました！",
    "personality": "cheerful_anime_girl",
    "enhancement": "URLhaus Threat Intelligence + Japanese TTS",
    "voice_file": "tts_output_123456.wav",
    "tts_available": true,
    "timestamp": "2024-01-01T12:00:00"
}
```

#### Haru Greeting
```http
GET /anime/haru/greeting
```

**Response**:
```json
{
    "character": "Haru",
    "greeting": "はぁ... URLhaus統合で仕事が増えたな... でも、より良い回復支援ができる。",
    "personality": "lazy_but_caring_anime_boy",
    "enhancement": "Enhanced Recovery Analysis + Japanese TTS",
    "voice_file": "tts_output_789012.wav",
    "tts_available": true,
    "timestamp": "2024-01-01T12:00:00"
}
```

## Usage Examples

### Python Client

```python
import requests

# Generate custom speech
response = requests.post(
    "http://localhost:8000/anime/tts/generate",
    data={
        "text": "こんにちは！フィッシングリンクの検出をお手伝いします！",
        "voice_type": "ai_chan"
    }
)

if response.status_code == 200:
    result = response.json()
    print(f"Voice file: {result['voice_file']}")
    
    # Access the audio file
    audio_url = f"http://localhost:8000/anime/tts/audio/{result['voice_file']}"
    print(f"Audio URL: {audio_url}")
```

### cURL Examples

```bash
# Generate AI-chan voice
curl -X POST http://localhost:8000/anime/tts/generate \
     -F 'text=こんにちは！フィッシングリンクの検出をお手伝いします！' \
     -F 'voice_type=ai_chan'

# Get AI-chan greeting with voice
curl http://localhost:8000/anime/ai-chan/greeting

# Get available voices
curl http://localhost:8000/anime/tts/voices

# Download audio file
curl http://localhost:8000/anime/tts/audio/tts_output_123456.wav -o output.wav
```

### JavaScript/Frontend

```javascript
// Generate speech
async function generateSpeech(text, voiceType) {
    const formData = new FormData();
    formData.append('text', text);
    formData.append('voice_type', voiceType);
    
    const response = await fetch('/anime/tts/generate', {
        method: 'POST',
        body: formData
    });
    
    const result = await response.json();
    
    if (result.success) {
        // Play the audio
        const audio = new Audio(`/anime/tts/audio/${result.voice_file}`);
        audio.play();
    }
}

// Get character greeting with voice
async function getCharacterGreeting(character) {
    const response = await fetch(`/anime/${character}/greeting`);
    const greeting = await response.json();
    
    if (greeting.voice_file) {
        const audio = new Audio(`/anime/tts/audio/${greeting.voice_file}`);
        audio.play();
    }
    
    return greeting;
}
```

## Integration with Analysis

### Voice Warnings for Threats

When AI-chan detects a threat, she can generate voice warnings:

```python
# In the analysis endpoint
if danger_detected:
    voice_warning = await tts_integration.generate_analysis_result(
        is_safe=False,
        confidence=confidence,
        threat_details=threat_details
    )
```

### Recovery Advice with Voice

Haru can provide voice guidance for recovery:

```python
# In the recovery endpoint
voice_advice = await tts_integration.generate_recovery_advice(
    "パスワードを変更し、二要素認証を有効にしてください。"
)
```

## Configuration

### Environment Variables

```bash
# TTS Configuration (optional)
TTS_DEVICE=cuda:0  # or cpu
TTS_MAX_WORKERS=2
TTS_MODEL_PATH=2121-8/japanese-parler-tts-mini
```

### Custom Voice Types

You can add custom voice types:

```python
from japanese_tts_integration import get_tts_integration

tts = await get_tts_integration()
tts.add_custom_voice(
    "custom_voice",
    "A female speaker with a professional tone, speaking clearly and authoritatively in a business environment."
)
```

## Performance Considerations

### Optimization Tips

1. **GPU Usage**: Use CUDA for faster generation
2. **Thread Pool**: Adjust max_workers based on your system
3. **Caching**: Consider caching frequently used phrases
4. **Batch Processing**: Generate multiple phrases at once when possible

### Memory Management

- Model size: ~2GB
- Audio files: ~50KB per 10 seconds of speech
- Clean up old audio files periodically

## Troubleshooting

### Common Issues

1. **Import Errors**:
   ```
   ModuleNotFoundError: No module named 'parler_tts'
   ```
   **Solution**: Install dependencies:
   ```bash
   pip install git+https://github.com/huggingface/parler-tts.git
   pip install git+https://github.com/getuka/RubyInserter.git
   ```

2. **CUDA Out of Memory**:
   ```
   RuntimeError: CUDA out of memory
   ```
   **Solution**: Use CPU or reduce batch size

3. **Audio File Not Found**:
   ```
   404: Audio file not found
   ```
   **Solution**: Check voice_files directory exists and has proper permissions

4. **Slow Generation**:
   **Solution**: 
   - Use GPU if available
   - Reduce text length
   - Increase thread pool workers

### Debug Mode

Enable debug logging:

```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

## Testing

### Run the Demo

```bash
# Start the API server
python start_python_only.py

# In another terminal, run the demo
python ai_training/tts_demo.py
```

### Manual Testing

```bash
# Test basic TTS generation
curl -X POST http://localhost:8000/anime/tts/generate \
     -F 'text=テストです' \
     -F 'voice_type=ai_chan'

# Test character greetings
curl http://localhost:8000/anime/ai-chan/greeting
curl http://localhost:8000/anime/haru/greeting

# Check system status
curl http://localhost:8000/anime/status
```

## Security Considerations

1. **Input Validation**: All text input is validated
2. **File Access**: Audio files are served from controlled directory
3. **Rate Limiting**: Consider implementing rate limits for TTS generation
4. **Content Filtering**: Filter inappropriate content before TTS generation

## Future Enhancements

1. **Voice Cloning**: Custom voice training
2. **Emotion Control**: Emotional voice synthesis
3. **Speed Control**: Adjustable speech speed
4. **Batch Processing**: Multiple text generation
5. **Streaming**: Real-time voice streaming
6. **Voice Effects**: Background music, sound effects

## License and Attribution

- **Model**: `2121-8/japanese-parler-tts-mini`
- **Base Model**: Parler-TTS Mini v1
- **License**: Other (research, education, commercial use allowed)
- **Attribution**: Please credit the original model creators when using this integration

## Support

For issues related to:
- **TTS Integration**: Check this guide and the demo script
- **Model Issues**: Refer to the original model repository
- **API Issues**: Check the main API documentation
- **Performance**: Review the troubleshooting section

---

**Note**: This TTS integration enhances the anime AI system with natural Japanese voice synthesis, making the interaction more engaging and accessible for Japanese-speaking users. 