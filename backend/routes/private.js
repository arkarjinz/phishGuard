import { Router } from "express";
import pkg from "jsonwebtoken";
const { verify } = pkg;
import user from "../models/user.js";
import { asyncHandler } from "../middlewares/error_handler.js";

const privateRoutes = Router();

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

// Get current user profile
privateRoutes.get('/profile', verifyToken, asyncHandler(async (req, res) => {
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
}));

// Update user profile
privateRoutes.put('/profile', verifyToken, asyncHandler(async (req, res) => {
    const { firstName, lastName, userName } = req.body;
    
    // Check if username is already taken by another user
    if (userName) {
        const existingUser = await user.findOne({ 
            userName, 
            _id: { $ne: req.user.id } 
        });
        if (existingUser) {
            return res.status(400).json({ error: "Username already in use" });
        }
    }
    
    const updatedUser = await user.findByIdAndUpdate(
        req.user.id,
        { firstName, lastName, userName },
        { new: true, runValidators: true }
    ).select('-password');
    
    res.json({
        message: "Profile updated successfully",
        user: updatedUser
    });
}));

// Change password
privateRoutes.put('/change-password', verifyToken, asyncHandler(async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    
    const userData = await user.findById(req.user.id);
    if (!userData) {
        return res.status(404).json({ error: "User not found" });
    }
    
    // Verify current password
    const { compare, hash } = await import('bcryptjs');
    const isMatch = await compare(currentPassword, userData.password);
    if (!isMatch) {
        return res.status(400).json({ error: "Current password is incorrect" });
    }
    
    // Hash new password
    const hashedPassword = await hash(newPassword, 12);
    
    // Update password
    await user.findByIdAndUpdate(req.user.id, { password: hashedPassword });
    
    res.json({ message: "Password changed successfully" });
}));

// Logout (client-side token removal, but can be used for server-side token invalidation)
privateRoutes.post('/logout', verifyToken, async (req, res) => {
    // In a more advanced setup, you could add the token to a blacklist
    // For now, just return success - client should remove the token
    res.json({ message: "Logged out successfully" });
});

// Delete account
privateRoutes.delete('/account', verifyToken, asyncHandler(async (req, res) => {
    await user.findByIdAndDelete(req.user.id);
    res.json({ message: "Account deleted successfully" });
}));

// Admin routes (only for admin users) - MUST be ordered from specific to general
privateRoutes.delete('/admin/users/:id', verifyToken, asyncHandler(async (req, res) => {
    const currentUser = await user.findById(req.user.id);
    if (currentUser.userName !== 'admin') {
        return res.status(403).json({ error: "Admin access required" });
    }
    
    if (req.params.id === req.user.id) {
        return res.status(400).json({ error: "Cannot delete your own account" });
    }
    
    await user.findByIdAndDelete(req.params.id);
    res.json({ message: "User deleted successfully" });
}));

privateRoutes.get('/admin/users', verifyToken, asyncHandler(async (req, res) => {
    const currentUser = await user.findById(req.user.id);
    if (currentUser.userName !== 'admin') {
        return res.status(403).json({ error: "Admin access required" });
    }
    
    const users = await user.find({}).select('-password');
    res.json({ users });
}));

export default privateRoutes;