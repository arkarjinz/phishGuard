#!/usr/bin/env python3
"""
PostgreSQL Database Setup for PhishGuard AI Chatbot
Sets up the database schema and initial data
"""

import asyncio
import sys
import os
from pathlib import Path

# Add the project root to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from modules.database.connection import DatabaseConfig, get_database_connection, test_database_connection
from modules.database.models import init_database, create_sample_data

async def setup_database():
    """Set up PostgreSQL database for PhishGuard"""
    print("🗄️ Setting up PostgreSQL Database for PhishGuard AI Chatbot")
    print("=" * 70)
    
    try:
        # Test database connection
        print("📡 Testing database connection...")
        if not await test_database_connection():
            print("❌ Database connection failed. Please check your PostgreSQL setup.")
            print("\n📋 Required PostgreSQL Setup:")
            print("1. Install PostgreSQL: https://www.postgresql.org/download/")
            print("2. Create database and user:")
            print("   CREATE DATABASE phishguard;")
            print("   CREATE USER phishguard_user WITH PASSWORD 'phishguard_password';")
            print("   GRANT ALL PRIVILEGES ON DATABASE phishguard TO phishguard_user;")
            print("\n🔧 Environment Variables (create .env file):")
            print("DB_HOST=localhost")
            print("DB_PORT=5432")
            print("DB_NAME=phishguard")
            print("DB_USER=phishguard_user")
            print("DB_PASSWORD=phishguard_password")
            return False
        
        print("✅ Database connection successful")
        
        # Get connection and initialize schema
        print("🏗️ Initializing database schema...")
        pool = await get_database_connection()
        async with pool.acquire() as connection:
            await init_database(connection)
            await create_sample_data(connection)
        
        print("✅ Database setup completed successfully!")
        
        # Show database info
        print("\n📊 Database Information:")
        config = DatabaseConfig()
        print(f"   Host: {config.host}")
        print(f"   Port: {config.port}")
        print(f"   Database: {config.database}")
        print(f"   User: {config.user}")
        print(f"   Min Connections: {config.min_connections}")
        print(f"   Max Connections: {config.max_connections}")
        
        print("\n🗂️ Created Tables:")
        print("   ✅ chat_sessions - Chat session management")
        print("   ✅ chat_messages - Message history")
        print("   ✅ user_preferences - User settings and context")
        print("   ✅ conversation_analytics - Analytics data")
        
        print("\n🎉 PostgreSQL database is ready for PhishGuard AI Chatbot!")
        return True
        
    except Exception as e:
        print(f"❌ Database setup failed: {e}")
        return False

async def test_conversation_manager():
    """Test the conversation manager with database"""
    print("\n🧪 Testing Conversation Manager...")
    
    try:
        from modules.services.conversation_manager import ConversationManager
        from modules.utils.config import Config
        
        config = Config()
        conversation_manager = ConversationManager(config)
        
        # Test session creation
        session_id = await conversation_manager.create_session("test_user")
        print(f"✅ Created session: {session_id}")
        
        # Test message addition
        success = await conversation_manager.add_message(
            session_id, "user", "Hello, I need help with a suspicious email"
        )
        print(f"✅ Added message: {success}")
        
        # Test session retrieval
        session = await conversation_manager.get_session(session_id)
        if session:
            print(f"✅ Retrieved session for user: {session.get('user_id')}")
        
        # Test conversation history
        history = await conversation_manager.get_conversation_history(session_id, limit=10)
        print(f"✅ Retrieved {len(history)} messages from history")
        
        print("✅ Conversation manager test completed successfully!")
        return True
        
    except Exception as e:
        print(f"❌ Conversation manager test failed: {e}")
        return False

async def main():
    """Main setup function"""
    print("🚀 PhishGuard PostgreSQL Database Setup")
    print("=" * 50)
    
    # Setup database
    if not await setup_database():
        print("\n❌ Database setup failed. Please check your PostgreSQL configuration.")
        return
    
    # Test conversation manager
    if not await test_conversation_manager():
        print("\n⚠️ Conversation manager test failed, but database is set up.")
    
    print("\n🎉 Setup completed! Your PhishGuard AI Chatbot is ready with PostgreSQL database.")

if __name__ == "__main__":
    asyncio.run(main()) 