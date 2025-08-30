// Test auth routes
import express from 'express';
import authRoutes from './routes/auth.js';

const app = express();
app.use(express.json());

// Mount auth routes
app.use('/auth', authRoutes);

// Test route
app.get('/test', (req, res) => {
    res.json({ message: 'Test route working' });
});

app.listen(3001, () => {
    console.log('Test server running on port 3001');
    console.log('Test auth routes at: http://localhost:3001/auth/register');
}); 