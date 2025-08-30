"use client"

import React, { createContext, useContext, useEffect, useState } from 'react'
import { userApi, authApi } from './api'

interface User {
  _id: string
  firstName: string
  lastName: string
  userName: string
  email: string
  createdAt: string
}

interface AuthContextType {
  user: User | null
  loading: boolean
  login: (email: string, password: string) => Promise<{ success: boolean; error?: string }>
  register: (userData: {
    firstName: string
    lastName: string
    userName: string
    email: string
    password: string
  }) => Promise<{ success: boolean; error?: string }>
  logout: () => void
  isAuthenticated: boolean
}

const AuthContext = createContext<AuthContextType | undefined>(undefined)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    checkAuth()
  }, [])

  const checkAuth = async () => {
    try {
      const currentUser = await userApi.getCurrentUser()
      setUser(currentUser)
    } catch (error) {
      console.error('Auth check failed:', error)
    } finally {
      setLoading(false)
    }
  }

  const login = async (email: string, password: string) => {
    try {
      const result = await authApi.login({ email, password })
      
      if (result.error) {
        return { success: false, error: result.error }
      }

      if (result.data?.token) {
        localStorage.setItem('token', result.data.token)
        
        // If user data is provided in the login response, use it
        if (result.data.user) {
          setUser(result.data.user)
          return { success: true }
        }
        
        // If no user data provided, try to get it from the backend
        try {
          const userResult = await authApi.validateToken()
          if (userResult.data) {
            setUser(userResult.data)
            return { success: true }
          } else {
            console.log('No user data from validateToken, but login was successful')
            return { success: true }
          }
        } catch (validateError) {
          console.log('Token validation failed, but login was successful:', validateError)
          // Login was successful, we have a token, so we can proceed
          return { success: true }
        }
      }

      return { success: false, error: 'Login failed - no token received' }
    } catch (error) {
      console.error('Login error:', error)
      return { success: false, error: 'Network error. Please check your connection.' }
    }
  }

  const register = async (userData: {
    firstName: string
    lastName: string
    userName: string
    email: string
    password: string
  }) => {
    try {
      const result = await authApi.register(userData)
      
      if (result.error) {
        return { success: false, error: result.error }
      }

      if (result.data?.token) {
        localStorage.setItem('token', result.data.token)
        await checkAuth() // Refresh user data
        return { success: true }
      }

      return { success: false, error: 'Registration failed' }
    } catch (error) {
      console.error('Registration error:', error)
      return { success: false, error: 'Network error' }
    }
  }

  const logout = () => {
    userApi.logout()
    setUser(null)
  }

  const value: AuthContextType = {
    user,
    loading,
    login,
    register,
    logout,
    isAuthenticated: !!user,
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
} 