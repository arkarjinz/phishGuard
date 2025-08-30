"""
Conversation Manager Service for PhishGuard AI Chatbot
Handles conversation history, context retention, and session management
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any
import json

logger = logging.getLogger(__name__)

class ConversationManager:
    """Manages conversation history and context retention across sessions"""
    
    def __init__(self, config):
        self.config = config
        self.session_timeout = timedelta(hours=24)  # 24-hour session timeout
        
        # Always initialize memory_sessions for fallback
        self.memory_sessions = {}
        
        # Initialize database connection
        try:
            from modules.database.connection import get_database_connection
            self.db_connection = None  # Will be set when needed
            logger.info("✅ Conversation manager initialized with database support")
        except Exception as e:
            logger.warning(f"⚠️ Database connection not available: {e}")
            self.db_connection = None
    
    async def create_session(self, user_id: str, session_id: str = None) -> str:
        """Create a new conversation session"""
        if not session_id:
            session_id = str(uuid.uuid4())
        
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                # Check if session already exists
                existing = await connection.fetchval("""
                    SELECT session_id FROM chat_sessions WHERE session_id = $1
                """, session_id)
                
                if not existing:
                    await connection.execute("""
                        INSERT INTO chat_sessions (user_id, session_id, session_data, total_messages)
                        VALUES ($1, $2, $3, $4)
                    """, user_id, session_id, json.dumps({
                        "user_preferences": {},
                        "threat_context": {},
                        "personality_adaptations": {}
                    }), 0)
                    logger.info(f"✅ Created database session {session_id} for user {user_id}")
                else:
                    logger.info(f"✅ Session {session_id} already exists for user {user_id}")
        except Exception as e:
            logger.error(f"❌ Failed to create database session: {e}")
            # Fallback to memory
            if not hasattr(self, 'memory_sessions'):
                self.memory_sessions = {}
            self.memory_sessions[session_id] = {
                "user_id": user_id,
                "started_at": datetime.now(timezone.utc),
                "messages": [],
                "user_preferences": {},
                "threat_context": {},
                "personality_adaptations": {}
            }
        
        return session_id
    
    async def get_messages(self, session_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Get messages for a session"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                results = await connection.fetch("""
                    SELECT message_type, content, metadata, created_at
                    FROM chat_messages 
                    WHERE session_id = $1 
                    ORDER BY message_order ASC 
                    LIMIT $2
                """, session_id, limit)
                
                messages = []
                for result in results:
                    metadata = json.loads(result['metadata']) if result['metadata'] else {}
                    messages.append({
                        "role": result['message_type'],  # Map message_type to role for compatibility
                        "content": result['content'],
                        "metadata": metadata,
                        "created_at": result['created_at']
                    })
                
                return messages
        except Exception as e:
            logger.error(f"❌ Failed to get database messages: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            return self.memory_sessions[session_id].get("messages", [])[-limit:]
        
        return []
    
    async def get_threat_context(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get threat context for a session"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                result = await connection.fetchrow("""
                    SELECT session_data FROM chat_sessions WHERE session_id = $1
                """, session_id)
                
                if result and result['session_data']:
                    session_data = json.loads(result['session_data'])
                    return session_data.get("threat_context", {})
        except Exception as e:
            logger.error(f"❌ Failed to get database threat context: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            return self.memory_sessions[session_id].get("threat_context", {})
        
        return {}
    
    async def get_user_preferences(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get user preferences for a session"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                result = await connection.fetchrow("""
                    SELECT session_data FROM chat_sessions WHERE session_id = $1
                """, session_id)
                
                if result and result['session_data']:
                    session_data = json.loads(result['session_data'])
                    return session_data.get("user_preferences", {})
        except Exception as e:
            logger.error(f"❌ Failed to get database user preferences: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            return self.memory_sessions[session_id].get("user_preferences", {})
        
        return {}
    
    async def get_session(self, session_id: str, user_id: str = None) -> Optional[Dict]:
        """Get session information with optional user ownership validation"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                # Add user_id validation if provided
                if user_id:
                    result = await connection.fetchrow("""
                        SELECT user_id, started_at, session_data, total_messages
                        FROM chat_sessions 
                        WHERE session_id = $1 AND user_id = $2 AND ended_at IS NULL
                    """, session_id, user_id)
                else:
                    result = await connection.fetchrow("""
                        SELECT user_id, started_at, session_data, total_messages
                        FROM chat_sessions 
                        WHERE session_id = $1 AND ended_at IS NULL
                    """, session_id)
                
                if result:
                    session_data = json.loads(result['session_data']) if result['session_data'] else {}
                    return {
                        "user_id": result['user_id'],
                        "started_at": result['started_at'],
                        "session_data": session_data,
                        "total_messages": result['total_messages']
                    }
        except Exception as e:
            logger.error(f"❌ Failed to get database session: {e}")
        
        # Fallback to memory with user validation
        if hasattr(self, 'memory_sessions'):
            session = self.memory_sessions.get(session_id)
            if session and (user_id is None or session.get("user_id") == user_id):
                return session
        return None
    
    async def add_message(self, session_id: str, message_type: str, content: str, 
                         metadata: Optional[Dict] = None) -> bool:
        """Add a message to the conversation history"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                # Get next message order
                message_order = await connection.fetchval("""
                    SELECT COALESCE(MAX(message_order), 0) + 1 
                    FROM chat_messages WHERE session_id = $1
                """, session_id)
                
                # Add message to chat_messages table
                await connection.execute("""
                    INSERT INTO chat_messages (session_id, message_type, content, metadata, message_order)
                    VALUES ($1, $2, $3, $4, $5)
                """, session_id, message_type, content, 
                     json.dumps(metadata or {}), message_order)
                
                # Update session message count
                await connection.execute("""
                    UPDATE chat_sessions 
                    SET total_messages = total_messages + 1
                    WHERE session_id = $1
                """, session_id)
                
                logger.info(f"✅ Added {message_type} message to session {session_id}")
                return True
        except Exception as e:
            logger.error(f"❌ Failed to add database message: {e}")
        
        # Fallback to memory
        if not hasattr(self, 'memory_sessions'):
            self.memory_sessions = {}
        if session_id in self.memory_sessions:
            self.memory_sessions[session_id]["messages"].append({
                "type": message_type,
                "content": content,
                "metadata": metadata or {},
                "timestamp": datetime.now(timezone.utc)
            })
            return True
        
        return False
    
    async def get_conversation_history(self, session_id: str, limit: int = 10) -> List[Dict]:
        """Get recent conversation history"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                results = await connection.fetch("""
                    SELECT message_type, content, metadata, created_at, message_order
                    FROM chat_messages 
                    WHERE session_id = $1
                    ORDER BY message_order DESC
                    LIMIT $2
                """, session_id, limit)
                
                history = []
                for result in reversed(results):  # Reverse to get chronological order
                    history.append({
                        "type": result['message_type'],
                        "content": result['content'],
                        "metadata": json.loads(result['metadata']) if result['metadata'] else {},
                        "timestamp": result['created_at']
                    })
                
                return history
        except Exception as e:
            logger.error(f"❌ Failed to get database history: {e}")
        
        # Fallback to memory
        if hasattr(self, 'memory_sessions'):
            session = self.memory_sessions.get(session_id)
            if session:
                return session["messages"][-limit:]
        
        return []
    
    async def process_message(self, session_id: str, message_type: str, content: str, 
                            metadata: Optional[Dict] = None) -> bool:
        """Process and store a message"""
        return await self.add_message(session_id, message_type, content, metadata)
    
    async def update_user_preferences(self, session_id: str, preferences: Dict) -> bool:
        """Update user preferences for personality adaptation"""
        if self.db_connection:
            try:
                async with self.db_connection.cursor() as cursor:
                    # Get current session data
                    await cursor.execute("""
                        SELECT session_data FROM chat_sessions WHERE session_id = %s
                    """, (session_id,))
                    result = await cursor.fetchone()
                    
                    if result:
                        session_data = json.loads(result[0]) if result[0] else {}
                        session_data["user_preferences"] = {
                            **session_data.get("user_preferences", {}),
                            **preferences
                        }
                        
                        await cursor.execute("""
                            UPDATE chat_sessions 
                            SET session_data = %s
                            WHERE session_id = %s
                        """, (json.dumps(session_data), session_id))
                        
                        await self.db_connection.commit()
                        return True
            except Exception as e:
                logger.error(f"❌ Failed to update database preferences: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            self.memory_sessions[session_id]["user_preferences"].update(preferences)
            return True
        
        return False
    
    async def update_threat_context(self, session_id: str, threat_info: Dict) -> bool:
        """Update threat context for proactive detection"""
        if self.db_connection:
            try:
                async with self.db_connection.cursor() as cursor:
                    # Get current session data
                    await cursor.execute("""
                        SELECT session_data FROM chat_sessions WHERE session_id = %s
                    """, (session_id,))
                    result = await cursor.fetchone()
                    
                    if result:
                        session_data = json.loads(result[0]) if result[0] else {}
                        session_data["threat_context"] = {
                            **session_data.get("threat_context", {}),
                            **threat_info,
                            "last_updated": datetime.now(timezone.utc).isoformat()
                        }
                        
                        await cursor.execute("""
                            UPDATE chat_sessions 
                            SET session_data = %s
                            WHERE session_id = %s
                        """, (json.dumps(session_data), session_id))
                        
                        await self.db_connection.commit()
                        return True
            except Exception as e:
                logger.error(f"❌ Failed to update database threat context: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            self.memory_sessions[session_id]["threat_context"].update(threat_info)
            self.memory_sessions[session_id]["threat_context"]["last_updated"] = datetime.now(timezone.utc).isoformat()
            return True
        
        return False
    
    async def get_context_summary(self, session_id: str) -> Dict:
        """Get a summary of conversation context for AI processing"""
        session = await self.get_session(session_id)
        if not session:
            return {}
        
        history = await self.get_conversation_history(session_id, limit=5)
        
        # Calculate session duration safely
        session_duration = 0.0
        try:
            started_at = session.get("started_at")
            if started_at:
                # Handle both datetime objects and string timestamps
                if isinstance(started_at, str):
                    started_at = datetime.fromisoformat(started_at.replace('Z', '+00:00'))
                
                if isinstance(started_at, datetime):
                    session_duration = (datetime.now(timezone.utc) - started_at).total_seconds() / 3600  # hours
        except Exception as e:
            logger.warning(f"Could not calculate session duration: {e}")
            session_duration = 0.0
        
        # Extract key information from conversation
        context_summary = {
            "user_preferences": session.get("session_data", {}).get("user_preferences", {}),
            "threat_context": session.get("session_data", {}).get("threat_context", {}),
            "recent_messages": [
                {
                    "role": msg["type"],
                    "content": msg["content"]
                }
                for msg in history
            ],
            "session_duration": session_duration,
            "total_messages": session.get("total_messages", len(history))
        }
        
        return context_summary
    
    async def end_session(self, session_id: str) -> bool:
        """End a conversation session"""
        if self.db_connection:
            try:
                async with self.db_connection.cursor() as cursor:
                    await cursor.execute("""
                        UPDATE chat_sessions 
                        SET ended_at = %s
                        WHERE session_id = %s
                    """, (datetime.now(timezone.utc), session_id))
                    await self.db_connection.commit()
                    logger.info(f"✅ Ended session {session_id}")
                    return True
            except Exception as e:
                logger.error(f"❌ Failed to end database session: {e}")
        
        # Fallback to memory
        if session_id in self.memory_sessions:
            del self.memory_sessions[session_id]
            return True
        
        return False
    
    async def cleanup_expired_sessions(self) -> int:
        """Clean up expired sessions"""
        if self.db_connection:
            try:
                async with self.db_connection.cursor() as cursor:
                    await cursor.execute("""
                        UPDATE chat_sessions 
                        SET ended_at = %s
                        WHERE ended_at IS NULL 
                        AND started_at < %s
                    """, (datetime.now(timezone.utc), datetime.now(timezone.utc) - self.session_timeout))
                    
                    affected_rows = cursor.rowcount
                    await self.db_connection.commit()
                    logger.info(f"✅ Cleaned up {affected_rows} expired sessions")
                    return affected_rows
            except Exception as e:
                logger.error(f"❌ Failed to cleanup database sessions: {e}")
        
        # Cleanup memory sessions
        current_time = datetime.now(timezone.utc)
        expired_sessions = []
        
        for session_id, session in self.memory_sessions.items():
            try:
                started_at = session.get("started_at")
                if started_at:
                    # Handle both datetime objects and string timestamps
                    if isinstance(started_at, str):
                        started_at = datetime.fromisoformat(started_at.replace('Z', '+00:00'))
                    
                    if isinstance(started_at, datetime):
                        if current_time - started_at > self.session_timeout:
                            expired_sessions.append(session_id)
            except Exception as e:
                logger.warning(f"Could not check session {session_id} expiry: {e}")
        
        for session_id in expired_sessions:
            del self.memory_sessions[session_id]
        
        logger.info(f"✅ Cleaned up {len(expired_sessions)} expired memory sessions")
        return len(expired_sessions) 

    async def get_user_sessions(self, user_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Get all active sessions for a user"""
        try:
            from modules.database.connection import get_database_connection
            pool = await get_database_connection()
            
            async with pool.acquire() as connection:
                results = await connection.fetch("""
                    SELECT session_id, started_at, total_messages, session_data
                    FROM chat_sessions 
                    WHERE user_id = $1 AND ended_at IS NULL
                    ORDER BY started_at DESC
                    LIMIT $2
                """, user_id, limit)
                
                sessions = []
                for result in results:
                    session_data = json.loads(result['session_data']) if result['session_data'] else {}
                    sessions.append({
                        "session_id": result['session_id'],
                        "started_at": result['started_at'].isoformat() if result['started_at'] else None,
                        "total_messages": result['total_messages'],
                        "session_data": session_data,
                        "is_active": True
                    })
                
                return sessions
        except Exception as e:
            logger.error(f"❌ Failed to get user sessions: {e}")
        
        # Fallback to memory
        if hasattr(self, 'memory_sessions'):
            user_sessions = []
            for session_id, session in self.memory_sessions.items():
                if session.get("user_id") == user_id:
                    user_sessions.append({
                        "session_id": session_id,
                        "started_at": session.get("started_at").isoformat() if session.get("started_at") else None,
                        "total_messages": len(session.get("messages", [])),
                        "session_data": session.get("session_data", {}),
                        "is_active": True
                    })
            
            # Sort by started_at (newest first) and limit
            user_sessions.sort(key=lambda x: x.get("started_at", ""), reverse=True)
            return user_sessions[:limit]
        
        return []

    async def get_session_summary(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get a summary of a specific session"""
        try:
            session = await self.get_session(session_id)
            if not session:
                return None
            
            history = await self.get_conversation_history(session_id, limit=5)
            context = await self.get_context_summary(session_id)
            
            return {
                "session_id": session_id,
                "user_id": session.get("user_id"),
                "started_at": session.get("started_at").isoformat() if session.get("started_at") else None,
                "total_messages": session.get("total_messages", len(history)),
                "session_duration_hours": context.get("session_duration", 0),
                "recent_messages": context.get("recent_messages", []),
                "threat_context": context.get("threat_context", {}),
                "user_preferences": context.get("user_preferences", {}),
                "is_active": True
            }
        except Exception as e:
            logger.error(f"❌ Failed to get session summary: {e}")
            return None 

    async def update_conversation_from_ollama_response(self, session_id: str, user_message: str, assistant_response: str, context: Optional[Dict] = None) -> bool:
        """Update conversation memory after an Ollama API interaction"""
        try:
            # Update conversation memory from messages
            await self._update_conversation_memory_from_messages(session_id, user_message, assistant_response)
            
            # Get updated memory
            memory = await self.get_conversation_memory(session_id)
            
            # Update conversation summary if we have enough messages
            if memory.get("key_points", []):
                messages = await self.get_conversation_history(session_id, limit=10)
                if len(messages) >= 4:  # Update summary after 4+ messages
                    summary = self._generate_conversation_summary_from_messages(messages)
                    await self.update_conversation_summary(session_id, summary)
            
            return True
        except Exception as e:
            logger.error(f"❌ Failed to update conversation from Ollama response: {e}")
            return False

    async def _update_conversation_memory_from_messages(self, session_id: str, user_message: str, assistant_response: str) -> None:
        """Internal method to update memory fields based on user and assistant messages"""
        try:
            # Extract user information from user message
            user_info = self._extract_user_information_from_message(user_message)
            if user_info.get("name"):
                await self.update_user_info(session_id, user_info)
            
            # Detect topics in user message
            topics = self._detect_topics_in_message(user_message)
            for topic in topics:
                await self.add_topic_discussed(session_id, topic)
            
            # Extract key points from both messages
            user_key_points = self._extract_key_points_from_message(user_message)
            assistant_key_points = self._extract_key_points_from_message(assistant_response)
            
            for point in user_key_points + assistant_key_points:
                await self.add_key_point(session_id, point)
            
            # Detect concerns in user message
            concerns = self._detect_concerns_in_message(user_message)
            for concern in concerns:
                await self.add_ongoing_concern(session_id, concern)
                
        except Exception as e:
            logger.warning(f"Failed to update conversation memory from messages: {e}")

    def _extract_user_information_from_message(self, message: str) -> Dict[str, Any]:
        """Extract user information from a single message"""
        user_info = {"name": None, "topics": [], "concerns": []}
        
        try:
            message_lower = message.lower()
            
            # Look for name patterns - be more specific to avoid false positives
            name_patterns = [
                r"my name is (\w+)",
                r"i'm (\w+),",  # Name followed by comma
                r"i am (\w+),",  # Name followed by comma
                r"my name's (\w+)",
                r"call me (\w+)",
                r"i'm called (\w+)"
            ]
            
            for pattern in name_patterns:
                import re
                match = re.search(pattern, message_lower)
                if match:
                    potential_name = match.group(1).title()
                    # Filter out common words that shouldn't be names
                    common_words = [
                        "worried", "concerned", "scared", "afraid", "nervous", "anxious",
                        "happy", "sad", "angry", "excited", "tired", "busy", "free",
                        "good", "bad", "fine", "okay", "well", "sick", "healthy",
                        "here", "there", "now", "then", "today", "tomorrow", "yesterday",
                        "this", "that", "these", "those", "what", "when", "where", "why",
                        "how", "who", "which", "whose", "whom", "me", "you", "he", "she",
                        "it", "we", "they", "us", "them", "my", "your", "his", "her",
                        "its", "our", "their", "mine", "yours", "his", "hers", "ours",
                        "theirs", "myself", "yourself", "himself", "herself", "itself",
                        "ourselves", "yourselves", "themselves"
                    ]
                    
                    if potential_name.lower() not in common_words:
                        user_info["name"] = potential_name
                        break
            
            # Extract topics and concerns
            if any(word in message_lower for word in ["phishing", "scam", "suspicious", "dangerous"]):
                user_info["concerns"].append("security threats")
            if any(word in message_lower for word in ["email", "link", "website"]):
                user_info["topics"].append("online safety")
            if any(word in message_lower for word in ["password", "account", "login"]):
                user_info["topics"].append("account security")
            
        except Exception as e:
            logger.warning(f"Failed to extract user information from message: {e}")
        
        return user_info

    def _detect_topics_in_message(self, message: str) -> List[str]:
        """Detect security-related topics in a message"""
        topics = []
        message_lower = message.lower()
        
        if any(word in message_lower for word in ["phishing", "email", "scam"]):
            topics.append("phishing detection")
        if any(word in message_lower for word in ["password", "account", "login"]):
            topics.append("account security")
        if any(word in message_lower for word in ["link", "url", "website"]):
            topics.append("website safety")
        if any(word in message_lower for word in ["virus", "malware", "infection"]):
            topics.append("malware protection")
        
        return topics

    def _extract_key_points_from_message(self, message: str) -> List[str]:
        """Extract important sentences from a message"""
        key_points = []
        
        # Look for sentences with important keywords
        important_keywords = ["important", "urgent", "critical", "suspicious", "dangerous", "safe", "clicked", "downloaded"]
        
        sentences = message.split('.')
        for sentence in sentences:
            sentence = sentence.strip()
            if any(keyword in sentence.lower() for keyword in important_keywords):
                if len(sentence) > 10:  # Only add substantial sentences
                    key_points.append(sentence)
        
        return key_points

    def _detect_concerns_in_message(self, message: str) -> List[str]:
        """Detect user concerns in a message"""
        concerns = []
        message_lower = message.lower()
        
        if any(word in message_lower for word in ["worried", "concerned", "scared", "afraid"]):
            concerns.append("security anxiety")
        if any(word in message_lower for word in ["suspicious", "strange", "weird"]):
            concerns.append("suspicious activity")
        if any(word in message_lower for word in ["clicked", "downloaded", "opened"]):
            concerns.append("potential compromise")
        
        return concerns

    def _generate_conversation_summary_from_messages(self, messages: List[Dict]) -> str:
        """Generate a summary from a list of messages"""
        try:
            if not messages:
                return ""
            
            # Extract key information
            user_messages = [msg.get("content", "") for msg in messages if msg.get("role") == "user"]
            assistant_messages = [msg.get("content", "") for msg in messages if msg.get("role") == "assistant"]
            
            # Get user name if available
            user_name = "User"
            for msg in user_messages:
                user_info = self._extract_user_information_from_message(msg)
                if user_info.get("name"):
                    user_name = user_info["name"]
                    break
            
            # Count topics and concerns
            topics = set()
            concerns = set()
            for msg in user_messages:
                topics.update(self._detect_topics_in_message(msg))
                concerns.update(self._detect_concerns_in_message(msg))
            
            # Generate summary
            summary_parts = [f"User {user_name} has been discussing topics including: {', '.join(topics)}"]
            
            if concerns:
                summary_parts.append(f"with {len(concerns)} concerns: {', '.join(concerns)}")
            
            summary_parts.append(f"with {len(user_messages)} questions/concerns.")
            
            return " ".join(summary_parts)
            
        except Exception as e:
            logger.warning(f"Failed to generate conversation summary: {e}")
            return ""

    async def update_conversation_memory(self, session_id: str, memory_updates: Dict) -> bool:
        """Update the conversation_memory field in the database or in-memory fallback"""
        try:
            if self.db_connection:
                async with self.db_connection.cursor() as cursor:
                    # Get current session data
                    await cursor.execute(
                        "SELECT session_data FROM chat_sessions WHERE session_id = %s",
                        (session_id,)
                    )
                    result = await cursor.fetchone()
                    
                    if result:
                        session_data = json.loads(result[0]) if result[0] else {}
                        conversation_memory = session_data.get("conversation_memory", {})
                        
                        # Update memory with new data
                        conversation_memory.update(memory_updates)
                        session_data["conversation_memory"] = conversation_memory
                        
                        # Update database
                        await cursor.execute(
                            "UPDATE chat_sessions SET session_data = %s WHERE session_id = %s",
                            (json.dumps(session_data), session_id)
                        )
                        await self.db_connection.commit()
                        return True
            else:
                # Fallback to memory
                if session_id in self.memory_sessions:
                    session_data = self.memory_sessions[session_id].get("session_data", {})
                    conversation_memory = session_data.get("conversation_memory", {})
                    conversation_memory.update(memory_updates)
                    session_data["conversation_memory"] = conversation_memory
                    self.memory_sessions[session_id]["session_data"] = session_data
                    return True
                    
        except Exception as e:
            logger.error(f"❌ Failed to update conversation memory: {e}")
        
        return False

    async def get_conversation_memory(self, session_id: str) -> Dict[str, Any]:
        """Get the conversation_memory for a session"""
        try:
            if self.db_connection:
                async with self.db_connection.cursor() as cursor:
                    await cursor.execute(
                        "SELECT session_data FROM chat_sessions WHERE session_id = %s",
                        (session_id,)
                    )
                    result = await cursor.fetchone()
                    
                    if result:
                        session_data = json.loads(result[0]) if result[0] else {}
                        return session_data.get("conversation_memory", {})
            else:
                # Fallback to memory
                if session_id in self.memory_sessions:
                    session_data = self.memory_sessions[session_id].get("session_data", {})
                    return session_data.get("conversation_memory", {})
                    
        except Exception as e:
            logger.error(f"❌ Failed to get conversation memory: {e}")
        
        return {}

    async def add_topic_discussed(self, session_id: str, topic: str) -> bool:
        """Add a topic to the topics_discussed list"""
        try:
            # Get current memory
            current_memory = await self.get_conversation_memory(session_id)
            topics = current_memory.get("topics_discussed", [])
            if topic not in topics:
                topics.append(topic)
            memory = {"topics_discussed": topics}
            return await self.update_conversation_memory(session_id, memory)
        except Exception as e:
            logger.warning(f"Failed to add topic: {e}")
            return False

    async def update_user_info(self, session_id: str, user_info: Dict) -> bool:
        """Update user information in conversation memory"""
        try:
            memory = {"user_info": user_info}
            return await self.update_conversation_memory(session_id, memory)
        except Exception as e:
            logger.warning(f"Failed to update user info: {e}")
            return False

    async def add_key_point(self, session_id: str, key_point: str) -> bool:
        """Add a key point to the key_points list"""
        try:
            # Get current memory
            current_memory = await self.get_conversation_memory(session_id)
            key_points = current_memory.get("key_points", [])
            if key_point not in key_points:
                key_points.append(key_point)
            memory = {"key_points": key_points}
            return await self.update_conversation_memory(session_id, memory)
        except Exception as e:
            logger.warning(f"Failed to add key point: {e}")
            return False

    async def add_ongoing_concern(self, session_id: str, concern: str) -> bool:
        """Add an ongoing concern to the ongoing_concerns list"""
        try:
            # Get current memory
            current_memory = await self.get_conversation_memory(session_id)
            concerns = current_memory.get("ongoing_concerns", [])
            if concern not in concerns:
                concerns.append(concern)
            memory = {"ongoing_concerns": concerns}
            return await self.update_conversation_memory(session_id, memory)
        except Exception as e:
            logger.warning(f"Failed to add concern: {e}")
            return False

    async def update_conversation_summary(self, session_id: str, summary: str) -> bool:
        """Update the conversation summary"""
        try:
            memory = {"conversation_summary": summary}
            return await self.update_conversation_memory(session_id, memory)
        except Exception as e:
            logger.warning(f"Failed to update conversation summary: {e}")
            return False 