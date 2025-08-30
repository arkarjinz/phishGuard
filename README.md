# 🎌 PhishGuard AI Chatbot

**Advanced Phishing Detection & Security Guidance System**

A comprehensive AI-powered chatbot system for phishing detection, security analysis, and educational guidance. Built with FastAPI, Ollama, and advanced threat intelligence services.

## 🌟 Features

### 🤖 AI Characters
- **AI-chan**: Primary phishing detection, chat, and image analysis
- **Haru**: Recovery guide, educational content, and image analysis
- **Cross-referral system**: Intelligent routing between characters based on user needs

### 🔍 Analysis Capabilities
- **Email Analysis**: Basic and enhanced analysis with SPF, DKIM, DMARC checks
- **Predictive Analytics**: Threat classification, anomaly detection, risk scoring
- **Geographic Intelligence**: IP/domain geolocation and threat assessment
- **File Upload Analysis**: Local analysis + VirusTotal integration + Ollama AI enhancement
- **URL Analysis**: Comprehensive URL threat assessment with multiple intelligence sources

### 🛡️ Security Features
- **Multi-layered Security Middleware**: Rate limiting, access control, firewall
- **User Authentication**: JWT-based authentication with Node.js integration
- **Role-based Access Control**: Admin, Analyst, and User roles
- **Audit Logging**: Comprehensive activity tracking
- **GDPR Compliance**: Privacy-first design

### 🧠 AI & Intelligence
- **Ollama Integration**: Local LLM inference for chat, analysis, and embeddings
- **RAG System**: Retrieval Augmented Generation with ChromaDB
- **URLhaus Integration**: External threat intelligence for malware URL detection
- **VirusTotal Integration**: File and URL analysis with fallback to Ollama

### 💬 Conversation Management
- **Session-based Memory**: Isolated conversation history per user
- **Context Retention**: Intelligent conversation context management
- **User Isolation**: Complete separation of user sessions and data

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- Ollama (with models: `gemma3:4b`, `nomic-embed-text:latest`)
- PostgreSQL (optional, for persistent storage)
- Node.js (for JWT validation)

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd python_services
   ```

2. **Create virtual environment**
   ```bash
   python -m venv .venv
   .venv\Scripts\activate  # Windows
   # or
   source .venv/bin/activate  # Linux/Mac
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set up Ollama models**
   ```bash
   ollama pull gemma3:4b
   ollama pull nomic-embed-text:latest
   ```

5. **Configure environment** (optional)
   ```bash
   # Copy and edit config template
   cp .env.example .env
   ```

6. **Run the application**
   ```bash
   python main.py
   ```

The server will start at `http://localhost:8000`

## 📚 API Documentation

### Core Endpoints

#### Chat Endpoints
- `POST /ai-chan/chat` - Chat with AI-chan
- `POST /ai-chan/chat/stream` - Stream chat with AI-chan
- `POST /haru/guidance` - Get guidance from Haru
- `POST /haru/guidance/stream` - Stream guidance from Haru

#### Analysis Tools
- `POST /tools/email-analyzer` - Analyze emails for phishing
- `POST /upload/file` - Upload and analyze files

#### Authentication
- `POST /auth/login` - User login
- `POST /auth/register` - User registration

### API Documentation
- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`

## 🏗️ Architecture

### Core Modules

```
modules/
├── api/                    # FastAPI routes and endpoints
├── characters/             # AI character implementations
│   ├── ai_chan.py         # AI-chan character logic
│   └── haru.py            # Haru character logic
├── services/              # Core services
│   ├── ollama_client.py   # Ollama integration
│   ├── rag_service.py     # RAG system
│   ├── enhanced_email_analyzer.py
│   ├── enhanced_predictive_analytics.py
│   ├── enhanced_geo_intelligence.py
│   ├── file_upload_service.py
│   ├── urlhaus_service.py
│   └── virustotal_official_service.py
├── security/              # Security middleware and services
│   ├── security_middleware.py
│   ├── rate_limiter.py
│   ├── access_control.py
│   └── encryption_service.py
└── database/              # Database models and utilities
```

### Data Flow

1. **User Request** → Security Middleware (rate limiting, authentication)
2. **Validated Request** → Appropriate Service (email analysis, chat, etc.)
3. **Service Processing** → AI Enhancement (Ollama) + External APIs (URLhaus, VirusTotal)
4. **Response** → User with comprehensive analysis

## 🔧 Configuration

### Environment Variables

```env
# Database
DATABASE_URL=postgresql://user:password@localhost/phishguard

# Ollama
OLLAMA_BASE_URL=http://localhost:11434

# Security
JWT_SECRET=your-secret-key
ENCRYPTION_KEY=your-encryption-key

# External APIs
VIRUSTOTAL_API_KEY=your-virustotal-key
URLHAUS_API_KEY=your-urlhaus-key

# Rate Limiting
RATE_LIMIT_REQUESTS=100
RATE_LIMIT_WINDOW=3600
```

### Default Users

The system creates default users on startup:
- **admin** (role: admin) - Full system access
- **analyst** (role: analyst) - Analysis and reporting access
- **user** (role: user) - Basic access

## 🧪 Testing

### Manual Testing
```bash
# Test AI-chan chat
curl -X POST "http://localhost:8000/ai-chan/chat" \
  -H "Content-Type: application/json" \
  -d '{"message": "Hello AI-chan!", "session_id": "test-session"}'

# Test email analysis
curl -X POST "http://localhost:8000/tools/email-analyzer" \
  -H "Content-Type: application/json" \
  -d '{"email_content": "Test email content"}'
```

### File Upload Testing
```bash
# Test file upload
curl -X POST "http://localhost:8000/upload/file" \
  -F "file=@test_file.txt" \
  -H "Authorization: Bearer your-jwt-token"
```

## 🔍 Analysis Features

### Email Analysis
- **Basic Analysis**: Header analysis, link extraction, sender verification
- **Enhanced Analysis**: AI-powered threat assessment with confidence scoring
- **Authentication Checks**: SPF, DKIM, DMARC validation
- **URLhaus Integration**: Malware URL detection

### Predictive Analytics
- **Threat Classification**: Multi-level threat assessment
- **Anomaly Detection**: Pattern-based suspicious activity detection
- **Risk Scoring**: Comprehensive risk calculation
- **Confidence Assessment**: AI-powered confidence scoring

### Geographic Intelligence
- **IP Geolocation**: Country, region, city, ISP, ASN detection
- **Domain Analysis**: WHOIS data, registration details
- **Threat Assessment**: Geographic risk factors
- **AI Enhancement**: Contextual threat analysis

### File Analysis
- **Local Analysis**: File type, size, content analysis
- **VirusTotal Integration**: Cloud-based malware detection
- **Ollama Enhancement**: AI-powered threat assessment
- **Timeout Handling**: Graceful fallback to local analysis

## 🛡️ Security Features

### Rate Limiting
- **Per-user limits**: Individual user request limits
- **Per-IP limits**: IP-based rate limiting
- **Per-endpoint limits**: Endpoint-specific limits
- **Role-based limits**: Different limits for different user roles

### Access Control
- **JWT Authentication**: Secure token-based authentication
- **Role-based Authorization**: Admin, Analyst, User permissions
- **Session Management**: Secure session handling
- **User Isolation**: Complete data separation

### Data Protection
- **Encryption**: Sensitive data encryption
- **Audit Logging**: Comprehensive activity tracking
- **GDPR Compliance**: Privacy-first design
- **Secure Headers**: Security middleware headers

## 🧠 AI Integration

### Ollama Models
- **gemma3:4b**: Primary chat and analysis model
- **nomic-embed-text:latest**: Text embeddings for RAG

### RAG System
- **Knowledge Base**: Phishing documentation, threat intelligence
- **Semantic Search**: Context-aware information retrieval
- **Enhanced Responses**: Knowledge-augmented AI responses

### AI Characters
- **AI-chan**: Technical analysis and detection
- **Haru**: Educational guidance and recovery
- **Intelligent Routing**: Context-aware character selection

## 📊 Monitoring & Logging

### Log Levels
- **INFO**: General application flow
- **WARNING**: Non-critical issues
- **ERROR**: Critical errors requiring attention
- **DEBUG**: Detailed debugging information

### Key Metrics
- **Request Count**: API endpoint usage
- **Response Times**: Performance monitoring
- **Error Rates**: System health monitoring
- **User Activity**: Usage analytics

## 🚨 Troubleshooting

### Common Issues

1. **Ollama Connection Error**
   ```bash
   # Ensure Ollama is running
   ollama serve
   ```

2. **Model Not Found**
   ```bash
   # Pull required models
   ollama pull gemma3:4b
   ollama pull nomic-embed-text:latest
   ```

3. **Database Connection Error**
   ```bash
   # Check PostgreSQL status
   # Update DATABASE_URL in environment
   ```

4. **Rate Limiting Issues**
   ```bash
   # Check rate limit configuration
   # Verify user authentication
   ```

### Debug Mode
```bash
# Enable debug logging
export LOG_LEVEL=DEBUG
python main.py
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- **Ollama**: Local LLM inference
- **FastAPI**: Modern web framework
- **URLhaus**: Malware URL intelligence
- **VirusTotal**: File and URL analysis
- **ChromaDB**: Vector database for RAG

## 📞 Support

For support and questions:
- Create an issue in the repository
- Check the documentation at `/docs`
- Review the troubleshooting section

---

**🎌 PhishGuard AI Chatbot** - Protecting users through intelligent security analysis and guidance. 