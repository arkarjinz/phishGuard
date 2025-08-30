import express, { json } from 'express';
import { configDotenv } from 'dotenv';
import { connect } from 'mongoose';
import helmet from 'helmet';
import compression from 'compression';

// Import routes
import authRoutes from './routes/auth.js';
import privateRoutes from './routes/private.js';
import integrationRoutes from './routes/nodejs_integration_routes.js';

// Import middleware
import { corsMiddleware } from './middlewares/cors_config.js';
import { errorHandler } from './middlewares/error_handler.js';
import { apiLimiter } from './middlewares/rate_limiter.js';

configDotenv();

const app = express();
const PORT = process.env.PORT || 8080;

// Security middleware
app.use(helmet());
app.use(compression());

// CORS
app.use(corsMiddleware);

// Body parsing
app.use(json({ limit: '10mb' }));

// Rate limiting
app.use('/auth', apiLimiter);

// Routes - Fixed mounting to avoid conflicts
app.use('/auth', authRoutes);                    // /auth/register, /auth/login
app.use('/private', privateRoutes);              // /private/profile, /private/logout, etc.
app.use('/api/integration', integrationRoutes);  // /api/integration/validate-token, etc.

// Health check
app.get('/health', (req, res) => {
    res.json({ 
        status: 'OK', 
        timestamp: new Date().toISOString(),
        service: 'Node.js Auth Backend',
        version: '1.0.0',
        environment: process.env.NODE_ENV || 'development',
        routes: {
            auth: '/auth',
            private: '/private',
            integration: '/api/integration',
            health: '/health'
        }
    });
});

// 404 handler - Fixed for Express 5.x compatibility
app.use((req, res) => {
    res.status(404).json({
        error: 'Route not found',
        path: req.originalUrl,
        availableRoutes: {
            auth: '/auth',
            private: '/private',
            integration: '/api/integration',
            health: '/health'
        }
    });
});

// Error handling middleware (must be last)
app.use(errorHandler);

// Database connection
connect(process.env.DB_URL)
    .then(() => {
        console.log('✅ Database connected successfully');
    })
    .catch((err) => {
        console.error('❌ Database connection failed:', err);
        process.exit(1);
    });

// Start server
app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
    console.log(`📊 Health check: http://localhost:${PORT}/health`);
    console.log(`🔐 Auth routes: http://localhost:${PORT}/auth`);
    console.log(`🔒 Private routes: http://localhost:${PORT}/private`);
    console.log(`🔗 Integration routes: http://localhost:${PORT}/api/integration`);
});

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('SIGTERM received, shutting down gracefully');
    process.exit(0);
});

process.on('SIGINT', () => {
    console.log('SIGINT received, shutting down gracefully');
    process.exit(0);
});