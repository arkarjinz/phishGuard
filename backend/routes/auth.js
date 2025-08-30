import { Router } from "express";
import { login, register } from "../handlers/authentication.js";
import { authValidate, loginValidate } from "../middlewares/validation.js";

const authRoutes = Router();

// Registration with validation (temporarily remove rate limiting)
authRoutes.post('/register', authValidate, register);

// Login with validation (temporarily remove rate limiting)
authRoutes.post('/login', loginValidate, login);

// Simple test route
authRoutes.get('/test', (req, res) => {
    res.json({ message: 'Auth routes working' });
});

export default authRoutes;