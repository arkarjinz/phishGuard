-- PhishGuard Database Setup Script
-- Run this script as the postgres superuser

-- Create database
CREATE DATABASE phishguard;

-- Create user
CREATE USER phishguard_user WITH PASSWORD 'phishguard_password';

-- Grant privileges
GRANT ALL PRIVILEGES ON DATABASE phishguard TO phishguard_user;

-- Connect to the phishguard database
\c phishguard

-- Grant schema privileges
GRANT ALL ON SCHEMA public TO phishguard_user;

-- Grant sequence privileges (for auto-incrementing IDs)
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO phishguard_user;

-- Create extension for UUID support
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Verify setup
SELECT 'Database setup completed successfully!' as status; 