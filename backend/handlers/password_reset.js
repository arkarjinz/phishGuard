import crypto from 'crypto';
import { hash, compare } from 'bcryptjs';
import user from '../models/user.js';

// Store reset tokens (in production, use Redis or database)
const resetTokens = new Map();

export const requestPasswordReset = async (req, res) => {
    try {
        const { email } = req.body;
        
        const userData = await user.findOne({ email });
        if (!userData) {
            return res.status(404).json({ error: "User not found" });
        }
        
        // Generate reset token
        const resetToken = crypto.randomBytes(32).toString('hex');
        const resetTokenExpiry = Date.now() + 3600000; // 1 hour
        
        // Store token (in production, save to database)
        resetTokens.set(resetToken, {
            userId: userData._id,
            email: userData.email,
            expiry: resetTokenExpiry
        });
        
        // In production, send email with reset link
        console.log(`Password reset token for ${email}: ${resetToken}`);
        
        res.json({ 
            message: "Password reset email sent",
            token: resetToken // Remove this in production
        });
        
    } catch (err) {
        console.error("Password reset request error:", err);
        res.status(500).json({ error: "Server error" });
    }
};

export const resetPassword = async (req, res) => {
    try {
        const { token, newPassword } = req.body;
        
        // Validate token
        const tokenData = resetTokens.get(token);
        if (!tokenData || Date.now() > tokenData.expiry) {
            return res.status(400).json({ error: "Invalid or expired reset token" });
        }
        
        // Hash new password
        const hashedPassword = await hash(newPassword, 12);
        
        // Update user password
        await user.findByIdAndUpdate(tokenData.userId, {
            password: hashedPassword
        });
        
        // Remove used token
        resetTokens.delete(token);
        
        res.json({ message: "Password reset successful" });
        
    } catch (err) {
        console.error("Password reset error:", err);
        res.status(500).json({ error: "Server error" });
    }
}; 