"""
Database Models for PhishGuard AI Chatbot
PostgreSQL schema for conversation history and session management
"""

import logging
import json
from datetime import datetime
from typing import Dict, Any
import asyncpg

logger = logging.getLogger(__name__)

# SQL schema for database tables
SCHEMA_SQL = """
-- Chat sessions table
CREATE TABLE IF NOT EXISTS chat_sessions (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(255) NOT NULL,
    session_id UUID UNIQUE NOT NULL,
    started_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    ended_at TIMESTAMP WITH TIME ZONE NULL,
    total_messages INTEGER DEFAULT 0,
    session_data JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Chat messages table
CREATE TABLE IF NOT EXISTS chat_messages (
    id SERIAL PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES chat_sessions(session_id) ON DELETE CASCADE,
    message_type VARCHAR(50) NOT NULL, -- 'user', 'ai_chan', 'haru', 'system'
    content TEXT NOT NULL,
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    message_order INTEGER NOT NULL
);

-- User preferences table
CREATE TABLE IF NOT EXISTS user_preferences (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(255) UNIQUE NOT NULL,
    preferences JSONB DEFAULT '{}',
    threat_context JSONB DEFAULT '{}',
    personality_adaptations JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Conversation analytics table
CREATE TABLE IF NOT EXISTS conversation_analytics (
    id SERIAL PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES chat_sessions(session_id) ON DELETE CASCADE,
    analytics_type VARCHAR(50) NOT NULL, -- 'threat_detection', 'user_behavior', 'conversation_flow'
    analytics_data JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for better performance
CREATE INDEX IF NOT EXISTS idx_chat_sessions_user_id ON chat_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_started_at ON chat_sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_chat_messages_session_id ON chat_messages(session_id);
CREATE INDEX IF NOT EXISTS idx_chat_messages_created_at ON chat_messages(created_at);
CREATE INDEX IF NOT EXISTS idx_chat_messages_message_type ON chat_messages(message_type);
CREATE INDEX IF NOT EXISTS idx_user_preferences_user_id ON user_preferences(user_id);
CREATE INDEX IF NOT EXISTS idx_conversation_analytics_session_id ON conversation_analytics(session_id);

-- Function to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Drop existing triggers if they exist
DROP TRIGGER IF EXISTS update_chat_sessions_updated_at ON chat_sessions;
DROP TRIGGER IF EXISTS update_user_preferences_updated_at ON user_preferences;

-- Create triggers for updated_at
CREATE TRIGGER update_chat_sessions_updated_at 
    BEFORE UPDATE ON chat_sessions 
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_user_preferences_updated_at 
    BEFORE UPDATE ON user_preferences 
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
"""

async def init_database(connection: asyncpg.Connection):
    """Initialize database schema"""
    try:
        # Create tables and indexes
        await connection.execute(SCHEMA_SQL)
        logger.info("✅ Database schema initialized successfully")
        
        # Verify tables exist
        tables = await connection.fetch("""
            SELECT table_name 
            FROM information_schema.tables 
            WHERE table_schema = 'public' 
            AND table_name IN ('chat_sessions', 'chat_messages', 'user_preferences', 'conversation_analytics')
        """)
        
        if len(tables) == 4:
            logger.info("✅ All database tables created successfully")
        else:
            logger.warning(f"⚠️ Only {len(tables)} tables created, expected 4")
            
    except Exception as e:
        logger.error(f"❌ Failed to initialize database schema: {e}")
        raise

async def create_sample_data(connection: asyncpg.Connection):
    """Create sample data for testing"""
    try:
        # Sample user preferences
        await connection.execute("""
            INSERT INTO user_preferences (user_id, preferences, threat_context, personality_adaptations)
            VALUES (
                'test_user',
                '{"experience_level": "beginner", "preferred_style": "friendly", "language": "en"}',
                '{"recent_threats": [], "risk_level": "low", "suspicious_patterns": []}',
                '{"ai_chan_style": "caring", "haru_style": "practical"}'
            ) ON CONFLICT (user_id) DO NOTHING
        """)
        
        logger.info("✅ Sample data created successfully")
        
    except Exception as e:
        logger.error(f"❌ Failed to create sample data: {e}")

class ChatSession:
    """Chat session model"""
    def __init__(self, session_id: str, user_id: str, started_at: datetime = None):
        self.session_id = session_id
        self.user_id = user_id
        self.started_at = started_at or datetime.now()
        self.ended_at = None
        self.total_messages = 0
        self.session_data = {}
    
    @classmethod
    async def create(cls, connection: asyncpg.Connection, user_id: str) -> 'ChatSession':
        """Create a new chat session"""
        import uuid
        session_id = str(uuid.uuid4())
        
        await connection.execute("""
            INSERT INTO chat_sessions (user_id, session_id, session_data)
            VALUES ($1, $2, $3)
        """, user_id, session_id, json.dumps({}))
        
        return cls(session_id, user_id)
    
    @classmethod
    async def get_by_id(cls, connection: asyncpg.Connection, session_id: str) -> 'ChatSession':
        """Get chat session by ID"""
        row = await connection.fetchrow("""
            SELECT user_id, started_at, ended_at, total_messages, session_data
            FROM chat_sessions WHERE session_id = $1
        """, session_id)
        
        if row:
            session = cls(session_id, row['user_id'], row['started_at'])
            session.ended_at = row['ended_at']
            session.total_messages = row['total_messages']
            session.session_data = json.loads(row['session_data']) if row['session_data'] else {}
            return session
        return None

class ChatMessage:
    """Chat message model"""
    def __init__(self, session_id: str, message_type: str, content: str, 
                 metadata: Dict[str, Any] = None, created_at: datetime = None):
        self.session_id = session_id
        self.message_type = message_type
        self.content = content
        self.metadata = metadata or {}
        self.created_at = created_at or datetime.now()
    
    async def save(self, connection: asyncpg.Connection):
        """Save message to database"""
        # Get next message order
        message_order = await connection.fetchval("""
            SELECT COALESCE(MAX(message_order), 0) + 1 
            FROM chat_messages WHERE session_id = $1
        """, self.session_id)
        
        await connection.execute("""
            INSERT INTO chat_messages (session_id, message_type, content, metadata, message_order)
            VALUES ($1, $2, $3, $4, $5)
        """, self.session_id, self.message_type, self.content, 
             json.dumps(self.metadata), message_order)
        
        # Update session message count
        await connection.execute("""
            UPDATE chat_sessions 
            SET total_messages = total_messages + 1 
            WHERE session_id = $1
        """, self.session_id)
    
    @classmethod
    async def get_session_messages(cls, connection: asyncpg.Connection, 
                                  session_id: str, limit: int = 50) -> list['ChatMessage']:
        """Get messages for a session"""
        rows = await connection.fetch("""
            SELECT message_type, content, metadata, created_at, message_order
            FROM chat_messages 
            WHERE session_id = $1 
            ORDER BY message_order DESC 
            LIMIT $2
        """, session_id, limit)
        
        messages = []
        for row in reversed(rows):  # Reverse to get chronological order
            message = cls(session_id, row['message_type'], row['content'], 
                         json.loads(row['metadata']) if row['metadata'] else {},
                         row['created_at'])
            messages.append(message)
        
        return messages 