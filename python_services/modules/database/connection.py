"""
PostgreSQL Database Connection for PhishGuard AI Chatbot
Handles database connections and connection pooling
"""

import logging
import os
import asyncio
from typing import Optional
import asyncpg
from contextlib import asynccontextmanager

logger = logging.getLogger(__name__)

# Global connection pool
_connection_pool: Optional[asyncpg.Pool] = None

class DatabaseConfig:
    """Database configuration"""
    def __init__(self):
        self.host = os.getenv("DB_HOST", "localhost")
        self.port = int(os.getenv("DB_PORT", "5432"))
        self.database = os.getenv("DB_NAME", "phishguard")
        self.user = os.getenv("DB_USER", "phishguard_user")
        self.password = os.getenv("DB_PASSWORD", "phishguard_password")
        self.min_connections = int(os.getenv("DB_MIN_CONNECTIONS", "5"))
        self.max_connections = int(os.getenv("DB_MAX_CONNECTIONS", "20"))

async def create_connection_pool(config: DatabaseConfig) -> asyncpg.Pool:
    """Create and return a connection pool"""
    try:
        pool = await asyncpg.create_pool(
            host=config.host,
            port=config.port,
            database=config.database,
            user=config.user,
            password=config.password,
            min_size=config.min_connections,
            max_size=config.max_connections,
            command_timeout=60,
            server_settings={
                'application_name': 'phishguard_ai'
            }
        )
        logger.info("✅ PostgreSQL connection pool created successfully")
        return pool
    except Exception as e:
        logger.error(f"❌ Failed to create PostgreSQL connection pool: {e}")
        raise

async def get_database_connection():
    """Get a database connection from the pool"""
    global _connection_pool
    
    if _connection_pool is None:
        config = DatabaseConfig()
        _connection_pool = await create_connection_pool(config)
    
    return _connection_pool

@asynccontextmanager
async def get_database_transaction():
    """Get a database transaction context manager"""
    pool = await get_database_connection()
    async with pool.acquire() as connection:
        async with connection.transaction():
            yield connection

async def test_database_connection() -> bool:
    """Test database connection"""
    try:
        pool = await get_database_connection()
        async with pool.acquire() as connection:
            result = await connection.fetchval("SELECT 1")
            logger.info("✅ Database connection test successful")
            return True
    except Exception as e:
        logger.error(f"❌ Database connection test failed: {e}")
        return False

async def close_database_connections():
    """Close all database connections"""
    global _connection_pool
    if _connection_pool:
        await _connection_pool.close()
        _connection_pool = None
        logger.info("✅ Database connections closed") 