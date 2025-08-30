"""
Database module for PhishGuard AI Chatbot
PostgreSQL database for conversation history and session management
"""

from .connection import get_database_connection
from .models import init_database

__all__ = ['get_database_connection', 'init_database'] 