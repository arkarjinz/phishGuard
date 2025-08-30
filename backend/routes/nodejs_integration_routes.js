// Additional Node.js routes for Python integration
// Add these to your existing Node.js backend

import { Router } from "express";
import pkg from "jsonwebtoken";
const { verify } = pkg;
import user from "../models/user.js";

const integrationRoutes = Router();

// Middleware to verify JWT token
const verifyToken = (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: "No token provided" });
    }
    
    try {
        const decoded = verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: "Invalid token" });
    }
};

// Route to validate token (used by Python system) - REQUIRES AUTH
integrationRoutes.get('/validate-token', verifyToken, async (req, res) => {
    try {
        const userData = await user.findById(req.user.id).select('-password');
        if (!userData) {
            return res.status(404).json({ error: "User not found" });
        }
        
        res.json({
            _id: userData._id,
            firstName: userData.firstName,
            lastName: userData.lastName,
            userName: userData.userName,
            email: userData.email,
            createdAt: userData.createdAt
        });
    } catch (err) {
        console.error("Token validation error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Route to get user by ID (used by Python system) - REQUIRES AUTH
integrationRoutes.get('/user/:id', verifyToken, async (req, res) => {
    try {
        // Only allow users to get their own data or admin to get any data
        if (req.user.id !== req.params.id && req.user.role !== 'admin') {
            return res.status(403).json({ error: "Access denied" });
        }
        
        const userData = await user.findById(req.params.id).select('-password');
        if (!userData) {
            return res.status(404).json({ error: "User not found" });
        }
        
        res.json({
            _id: userData._id,
            firstName: userData.firstName,
            lastName: userData.lastName,
            userName: userData.userName,
            email: userData.email,
            createdAt: userData.createdAt
        });
    } catch (err) {
        console.error("Get user error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Route to get user by email (used by Python system) - REQUIRES AUTH
integrationRoutes.get('/user/email/:email', verifyToken, async (req, res) => {
    try {
        const userData = await user.findOne({ email: req.params.email }).select('-password');
        if (!userData) {
            return res.status(404).json({ error: "User not found" });
        }
        
        // Only allow users to get their own data or admin to get any data
        if (req.user.id !== userData._id.toString() && req.user.role !== 'admin') {
            return res.status(403).json({ error: "Access denied" });
        }
        
        res.json({
            _id: userData._id,
            firstName: userData.firstName,
            lastName: userData.lastName,
            userName: userData.userName,
            email: userData.email,
            createdAt: userData.createdAt
        });
    } catch (err) {
        console.error("Get user by email error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Route to get user permissions (used by Python system) - REQUIRES AUTH
integrationRoutes.get('/user/:id/permissions', verifyToken, async (req, res) => {
    try {
        // Only allow users to get their own permissions or admin to get any
        if (req.user.id !== req.params.id && req.user.role !== 'admin') {
            return res.status(403).json({ error: "Access denied" });
        }
        
        const userData = await user.findById(req.params.id).select('-password');
        if (!userData) {
            return res.status(404).json({ error: "User not found" });
        }
        
        // Define permissions based on user role or username
        let permissions = ['read', 'analyze_url', 'upload_file'];
        
        // Add admin permissions if user is admin
        if (userData.userName === 'admin') {
            permissions = ['read', 'write', 'admin', 'manage_users', 'view_logs', 'analyze_url', 'upload_file'];
        }
        
        res.json({
            user_id: userData._id,
            permissions: permissions
        });
    } catch (err) {
        console.error("Get permissions error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

export default integrationRoutes; 