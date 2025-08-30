// API utility functions for communicating with both Node.js auth backend and Python AI backend

const NODEJS_API_URL = process.env.NEXT_PUBLIC_NODEJS_API_URL || 'http://localhost:8080';
const PYTHON_API_URL = process.env.NEXT_PUBLIC_PYTHON_API_URL || 'http://localhost:8000';

interface ApiResponse<T> {
  data?: T;
  error?: string;
  message?: string;
  success?: boolean;
}

interface User {
  _id: string;
  firstName: string;
  lastName: string;
  userName: string;
  email: string;
  createdAt: string;
}

interface AuthResponse {
  message: string;
  token: string;
  user?: User;
}

// Generic API call function for Node.js backend
async function nodejsApiCall<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<ApiResponse<T>> {
  try {
    const token = localStorage.getItem('token');
    
    console.log(`Making Node.js API call to: ${NODEJS_API_URL}${endpoint}`);
    
    const response = await fetch(`${NODEJS_API_URL}${endpoint}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(token && { Authorization: `Bearer ${token}` }),
        ...options.headers,
      },
      ...options,
    });

    console.log(`Response status: ${response.status} for ${endpoint}`);

    const data = await response.json();

    if (!response.ok) {
      console.error(`API call failed for ${endpoint}:`, data);
      return { error: data.error || data.message || 'Request failed' };
    }

    console.log(`API call successful for ${endpoint}:`, data);
    return { data, success: true };
  } catch (error) {
    console.error('Node.js API call failed:', error);
    return { error: 'Network error' };
  }
}

// Generic API call function for Python backend
async function pythonApiCall<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<ApiResponse<T>> {
  try {
    const token = localStorage.getItem('token');
    
    console.log(`Making Python API call to: ${PYTHON_API_URL}${endpoint}`)
    console.log('Request options:', options)
    
    const response = await fetch(`${PYTHON_API_URL}${endpoint}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(token && { Authorization: `Bearer ${token}` }),
        ...options.headers,
      },
      ...options,
    });

    console.log(`Response status: ${response.status} for ${endpoint}`)
    
    const data = await response.json();
    console.log(`Response data for ${endpoint}:`, data)

    if (!response.ok) {
      console.error(`API call failed for ${endpoint}:`, data)
      return { error: data.detail || data.error || data.message || 'Request failed' };
    }

    console.log(`API call successful for ${endpoint}:`, data)
    return { data, success: true };
  } catch (error) {
    console.error('Python API call failed:', error);
    
    // Check if it's a network error (server not running)
    if (error instanceof TypeError && error.message.includes('fetch')) {
      console.error('Python API server appears to be offline. Please ensure the server is running.');
      return { 
        error: 'Python API server is not available. Please ensure the server is running on ' + PYTHON_API_URL,
        success: false 
      };
    }
    
    return { error: 'Network error', success: false };
  }
}

// Authentication API calls (Node.js backend)
const authApi = {
  register: async (userData: {
    firstName: string;
    lastName: string;
    userName: string;
    email: string;
    password: string;
  }) => {
    return nodejsApiCall<AuthResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(userData),
    });
  },

  login: async (credentials: { email: string; password: string }) => {
    return nodejsApiCall<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(credentials),
    });
  },

  validateToken: async () => {
    return nodejsApiCall<User>('/api/integration/validate-token', {
      method: 'GET',
    });
  },

  getProfile: async () => {
    return nodejsApiCall<User>('/private/profile', {
      method: 'GET',
    });
  },

  updateProfile: async (profileData: Partial<User>) => {
    return nodejsApiCall<User>('/private/profile', {
      method: 'PUT',
      body: JSON.stringify(profileData),
    });
  },

  changePassword: async (passwordData: { currentPassword: string; newPassword: string }) => {
    return nodejsApiCall<{ message: string }>('/private/change-password', {
      method: 'PUT',
      body: JSON.stringify(passwordData),
    });
  },

  logout: async () => {
    return nodejsApiCall<{ message: string }>('/private/logout', {
      method: 'POST',
    });
  },

  deleteAccount: async () => {
    return nodejsApiCall<{ message: string }>('/private/account', {
      method: 'DELETE',
    });
  },
};

// AI-chan Character API calls (Python backend) - FIXED: Proper session management
const aiChanApi = {
  // Get AI-chan's greeting
  getGreeting: async () => {
    return pythonApiCall<{
      character: string;
      greeting: string;
      personality: string;
      role: string;
      using_ollama: boolean;
      success: boolean;
    }>('/ai-chan/greeting', {
      method: 'GET',
    });
  },

  // Chat with AI-chan - Proper session management
  chat: async (message: string, sessionId?: string, conversationHistory?: any[], userId?: string) => {
    // Get user ID from auth if not provided
    const currentUser = await authApi.getProfile();
    const user_id = userId || currentUser?.data?._id || 'anonymous';
    
    // Get or create session ID if not provided
    let session_id = sessionId;
    if (!session_id) {
      session_id = await sessionApi.getOrCreateSession('ai_chan');
    }
    
    console.log('Sending to AI-chan with session:', session_id, 'user:', user_id);
    
    return pythonApiCall<{
      character: string;
      response: string;
      session_id: string;
      threat_analysis: {
        detected_threats: any[];
        risk_level: string;
        confidence: number;
      };
      proactive_suggestions: string[];
      security_reminder: string;
      personality_adaptation: {
        mood: string;
        formality_level: string;
      };
      context_summary: {
        topics: string[];
        user_concerns: any[];
      };
      using_ollama: boolean;
      processing_time: number;
      analysis_results: any;
      detected_urls: any[];
      conversation_history: any[];
      success: boolean;
    }>('/ai-chan/chat', {
      method: 'POST',
      body: JSON.stringify({
        message,
        session_id: session_id, // Always include session_id
        conversation_history: conversationHistory || [],
        user_id: user_id
      }),
    });
  },

  // Streaming chat with AI-chan - FIXED: Proper session management (SAME AS REGULAR CHAT)
  chatStream: async (message: string, sessionId?: string, conversationHistory?: any[], userId?: string) => {
    const token = localStorage.getItem('token');
    
    // Get user ID from auth if not provided
    const currentUser = await authApi.getProfile();
    const user_id = userId || currentUser?.data?._id || 'anonymous';
    
    // Get or create session ID if not provided (SAME LOGIC AS REGULAR CHAT)
    let session_id = sessionId;
    if (!session_id) {
      session_id = await sessionApi.getOrCreateSession('ai_chan');
    }
    
    console.log('Streaming to AI-chan with session:', session_id, 'user:', user_id);
    
    const response = await fetch(`${PYTHON_API_URL}/ai-chan/chat/stream`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      body: JSON.stringify({
        message,
        session_id: session_id, // FIXED: Always include session_id
        conversation_history: conversationHistory || [],
        user_id: user_id
      }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('Streaming request failed:', response.status, errorText);
      throw new Error(`Streaming request failed: ${response.status} ${errorText}`);
    }

    return response.body;
  },
};

// Haru Character API calls (Python backend) - FIXED: Proper session management
const haruApi = {
  // Get Haru's greeting
  getGreeting: async () => {
    return pythonApiCall<{
      character: string;
      greeting: string;
      personality: string;
      role: string;
      using_ollama: boolean;
      success: boolean;
    }>('/haru/greeting', {
      method: 'GET',
    });
  },

  // Get recovery guidance from Haru - Proper session management
  getGuidance: async (message: string, sessionId?: string, conversationHistory?: any[], userId?: string) => {
    // Get user ID from auth if not provided
    const currentUser = await authApi.getProfile();
    const user_id = userId || currentUser?.data?._id || 'anonymous';
    
    // Get or create session ID if not provided
    let session_id = sessionId;
    if (!session_id) {
      session_id = await sessionApi.getOrCreateSession('haru');
    }
    
    console.log('Sending to Haru with session:', session_id, 'user:', user_id);
    
    return pythonApiCall<{
      message: string;
      guidance: {
        situation: string;
        guidance: string[];
        educational_tips: string[];
        confidence: number;
        character: string;
        timestamp: number;
        used_conversation_history: boolean;
      };
      confidence: number;
      response: string;
      session_id: string;
      using_ollama: boolean;
      next_steps: string[];
      conversation_history: any[];
      success: boolean;
    }>('/haru/guidance', {
      method: 'POST',
      body: JSON.stringify({
        message,
        session_id: session_id, // Always include session_id
        conversation_history: conversationHistory || [],
        user_id: user_id
      }),
    });
  },

  // Streaming guidance from Haru - FIXED: Proper session management (SAME AS REGULAR CHAT)
  getGuidanceStream: async (message: string, sessionId?: string, conversationHistory?: any[], userId?: string) => {
    const token = localStorage.getItem('token');
    
    // Get user ID from auth if not provided
    const currentUser = await authApi.getProfile();
    const user_id = userId || currentUser?.data?._id || 'anonymous';
    
    // Get or create session ID if not provided (SAME LOGIC AS REGULAR CHAT)
    let session_id = sessionId;
    if (!session_id) {
      session_id = await sessionApi.getOrCreateSession('haru');
    }
    
    console.log('Streaming to Haru with session:', session_id, 'user:', user_id);
    
    const response = await fetch(`${PYTHON_API_URL}/haru/guidance/stream`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      body: JSON.stringify({
        message,
        session_id: session_id, // FIXED: Always include session_id
        conversation_history: conversationHistory || [],
        user_id: user_id
      }),
    });

    if (!response.ok) {
      throw new Error('Streaming request failed');
    }

    return response.body;
  },
};

// Enhanced Session Management - Complete reset functionality
const sessionApi = {
  // Get or create session for current user
  getOrCreateSession: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    // Check if we have a stored session for this character
    const storedSessionId = localStorage.getItem(`session_${character}_${user_id}`);
    
    if (storedSessionId) {
      // Verify session still exists (silent check)
      const sessionExists = await sessionApi.checkSessionExists(storedSessionId);
      if (sessionExists) {
        console.log(`Reusing existing session for ${character}:`, storedSessionId);
        return storedSessionId;
      } else {
        console.log(`Stored session invalid for ${character}, creating new one`);
        // Clear the invalid session from localStorage
        localStorage.removeItem(`session_${character}_${user_id}`);
      }
    }
    
    // Create new session
    const newSessionId = crypto.randomUUID();
    localStorage.setItem(`session_${character}_${user_id}`, newSessionId);
    console.log(`Created new session for ${character}:`, newSessionId);
    return newSessionId;
  },

  // Get current session ID for character
  getCurrentSessionId: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    return localStorage.getItem(`session_${character}_${user_id}`);
  },

  // Clear session for character (frontend only)
  clearSession: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    localStorage.removeItem(`session_${character}_${user_id}`);
    console.log(`Cleared frontend session for ${character}`);
  },

  // End session on backend (complete reset)
  endSession: async (sessionId: string) => {
    return pythonApiCall<{
      message: string;
      session_id: string;
    }>(`/sessions/${sessionId}`, {
      method: 'DELETE',
    });
  },

  // Reset character completely (frontend + backend)
  resetCharacter: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    // Get current session ID
    const currentSessionId = localStorage.getItem(`session_${character}_${user_id}`);
    
    // Clear frontend
    localStorage.removeItem(`session_${character}_${user_id}`);
    sessionStorage.removeItem(`chat-messages-${character}`);
    
    // Clear backend if session exists
    if (currentSessionId) {
      try {
        await sessionApi.endSession(currentSessionId);
        console.log(`Ended backend session: ${currentSessionId}`);
      } catch (error) {
        console.warn('Failed to end backend session:', error);
      }
    }
    
    // Create new session
    const newSessionId = await sessionApi.getOrCreateSession(character);
    console.log(`Reset complete for ${character}. New session: ${newSessionId}`);
    
    return newSessionId;
  },

  // Get all user sessions
  getUserSessions: async (limit: number = 10) => {
    const params = new URLSearchParams({ limit: limit.toString() });
    return pythonApiCall<Array<{
      session_id: string;
      character: string;
      created_at: string;
      last_activity: string;
      message_count: number;
      threat_level: string;
      summary: string;
    }>>(`/sessions?${params}`, {
      method: 'GET',
    });
  },

  // Get session details with conversation history
  getSessionDetails: async (sessionId: string) => {
    try {
      const result = await pythonApiCall<{
        session_id: string;
        character: string;
        created_at: string;
        last_activity: string;
        message_count: number;
        threat_level: string;
        summary: string;
        conversation_history: Array<{
          role: string;
          content: string;
          timestamp: string;
          metadata?: any;
        }>;
      }>(`/sessions/${sessionId}`, {
        method: 'GET',
      });
      
      // If the session doesn't exist, return a proper error response
      if (result.error) {
        return { success: false, error: result.error };
      }
      
      return { success: true, data: result.data };
    } catch (error) {
      return { success: false, error: 'Session not found' };
    }
  },

  // Check if session exists (silent version for validation)
  checkSessionExists: async (sessionId: string) => {
    try {
      const response = await fetch(`${PYTHON_API_URL}/sessions/${sessionId}`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      });
      
      return response.ok;
    } catch (error) {
      return false;
    }
  },

  // Get conversation history for a session
  getSessionHistory: async (sessionId: string, limit: number = 50) => {
    const params = new URLSearchParams({ limit: limit.toString() });
    return pythonApiCall<Array<{
      role: string;
      content: string;
      timestamp: string;
      metadata?: any;
    }>>(`/sessions/${sessionId}/history?${params}`, {
      method: 'GET',
    });
  },
};

// Notification utility for user feedback
const showNotification = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
  // Create a simple toast notification
  const notification = document.createElement('div');
  notification.className = `fixed top-4 right-4 z-50 px-4 py-2 rounded-lg shadow-lg transition-all duration-300 ${
    type === 'success' ? 'bg-green-500 text-white' :
    type === 'error' ? 'bg-red-500 text-white' :
    'bg-blue-500 text-white'
  }`;
  notification.textContent = message;
  
  document.body.appendChild(notification);
  
  // Auto-remove after 3 seconds
  setTimeout(() => {
    notification.style.opacity = '0';
    setTimeout(() => {
      document.body.removeChild(notification);
    }, 300);
  }, 3000);
};

// Enhanced Chat Utilities - FIXED: Added proper session and context management
const chatUtils = {
  // Send message to AI-chan with proper session management
  sendToAiChan: async (message: string, conversationHistory?: any[]) => {
    const sessionId = await sessionApi.getOrCreateSession('ai_chan');
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    console.log('Sending to AI-chan with session:', sessionId, 'user:', user_id);
    
    return aiChanApi.chat(message, sessionId, conversationHistory, user_id);
  },

  // Send message to Haru with proper session management
  sendToHaru: async (message: string, conversationHistory?: any[]) => {
    const sessionId = await sessionApi.getOrCreateSession('haru');
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    console.log('Sending to Haru with session:', sessionId, 'user:', user_id);
    
    return haruApi.getGuidance(message, sessionId, conversationHistory, user_id);
  },

  // Get conversation history for current session
  getCurrentConversationHistory: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    const sessionId = await sessionApi.getCurrentSessionId(character);
    if (!sessionId) return [];
    
    const history = await sessionApi.getSessionHistory(sessionId);
    return history.success ? history.data || [] : [];
  },

  // Clear current conversation
  clearCurrentConversation: async (character: 'ai_chan' | 'haru' = 'ai_chan') => {
    await sessionApi.clearSession(character);
  },

  // Streaming utilities with proper session management
  streamToAiChan: async (message: string, conversationHistory?: any[]) => {
    const sessionId = await sessionApi.getOrCreateSession('ai_chan');
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    console.log('Streaming to AI-chan with session:', sessionId, 'user:', user_id);
    
    return aiChanApi.chatStream(message, sessionId, conversationHistory, user_id);
  },

  streamToHaru: async (message: string, conversationHistory?: any[]) => {
    const sessionId = await sessionApi.getOrCreateSession('haru');
    const currentUser = await userApi.getCurrentUser();
    const user_id = currentUser?._id || 'anonymous';
    
    console.log('Streaming to Haru with session:', sessionId, 'user:', user_id);
    
    return haruApi.getGuidanceStream(message, sessionId, conversationHistory, user_id);
  },
};

// Analysis Tools API calls (Python backend)
const toolsApi = {
  // Get tools information
  getToolsInfo: async () => {
    return pythonApiCall<{
      tools: Array<{
        id: string;
        name: string;
        description: string;
        endpoint: string;
        method: string;
        icon: string;
        category: string;
        response_time: string;
        features: string[];
        example_request: any;
      }>;
      categories: Record<string, string>;
      integration_info: {
        chat_endpoint: string;
        tool_suggestion_pattern: string;
        response_format: string;
        authentication: string;
        rate_limits: string;
      };
      success: boolean;
    }>('/tools/info', {
      method: 'GET',
    });
  },

  // Email analysis
  analyzeEmail: async (emailContent: string, emailHeaders?: string) => {
    return pythonApiCall<{
      is_suspicious: boolean;
      threat_level: string;
      confidence: number;
      warnings: string[];
      analysis_details: {
        sender_analysis: any;
        content_analysis: any;
        link_analysis: any;
      };
      ai_chan_response: string;
      using_ollama: boolean;
      success: boolean;
    }>('/tools/email-analyzer', {
      method: 'POST',
      body: JSON.stringify({
        email_content: emailContent,
        email_headers: emailHeaders
      }),
    });
  },

  // Image analysis
  analyzeImage: async (imageData: string, context?: string) => {
    return pythonApiCall<{
      filename: string;
      is_suspicious: boolean;
      confidence: number;
      analysis_details: {
        visual_analysis: any;
        content_analysis: any;
        metadata_analysis: any;
      };
      ai_chan_response: string;
      using_ollama: boolean;
      success: boolean;
    }>('/tools/image-analyzer', {
      method: 'POST',
      body: JSON.stringify({
        image_data: imageData,
        context: context || 'Analyze for security threats and suspicious content'
      }),
    });
  },

  // Geographic analysis
  analyzeGeographic: async (target: string, targetType: 'ip' | 'domain' = 'ip') => {
    return pythonApiCall<{
      target: string;
      target_type: string;
      risk_level: string;
      country: string;
      region: string;
      city: string;
      analysis_method: string;
      character: string;
      ai_chan_response: string;
      using_ollama: boolean;
      threat_intelligence: {
        isp: string;
        asn: number;
        location_accuracy: string;
        timezone: string;
        risk_factors: any[];
      };
      success: boolean;
    }>('/tools/geographic-analyzer', {
      method: 'POST',
      body: JSON.stringify({
        target,
        target_type: targetType
      }),
    });
  },

  // Predictive analysis
  analyzePredictive: async (target: string, targetType: 'url' | 'domain' | 'ip' = 'url') => {
    return pythonApiCall<{
      target: string;
      target_type: string;
      predicted_threat_level: string;
      prediction_confidence: number;
      analysis_method: string;
      character: string;
      ai_chan_response: string;
      using_ollama: boolean;
      prediction_factors: string[];
      risk_indicators: string[];
      success: boolean;
    }>('/tools/predictive-analyzer', {
      method: 'POST',
      body: JSON.stringify({
        target,
        target_type: targetType
      }),
    });
  },
};

// VirusTotal Integration API calls (Python backend)
const virusTotalApi = {
  // URL analysis
  analyzeUrl: async (url: string) => {
    return pythonApiCall<{
      url: string;
      is_malicious: boolean;
      positives: number;
      total: number;
      detection_ratio: string;
      confidence: number;
      scan_results: Record<string, any>;
      categories: Record<string, string>;
      tags: string[];
      reputation: number;
      success: boolean;
    }>('/tools/virustotal-url', {
      method: 'POST',
      body: JSON.stringify({ url }),
    });
  },

  // Domain analysis
  analyzeDomain: async (domain: string) => {
    return pythonApiCall<{
      domain: string;
      is_malicious: boolean;
      positives: number;
      total: number;
      detection_ratio: string;
      confidence: number;
      scan_results: Record<string, any>;
      categories: Record<string, string>;
      tags: string[];
      reputation: number;
      whois: any;
      dns_records: any;
      subdomains: string[];
      resolutions: any[];
      success: boolean;
    }>('/tools/virustotal-domain', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    });
  },

  // IP analysis
  analyzeIp: async (ipAddress: string) => {
    return pythonApiCall<{
      ip_address: string;
      is_malicious: boolean;
      positives: number;
      total: number;
      detection_ratio: string;
      confidence: number;
      scan_results: Record<string, any>;
      categories: Record<string, string>;
      tags: string[];
      reputation: number;
      country: string;
      continent: string;
      as_owner: string;
      asn: number;
      resolutions: any[];
      hostnames: string[];
      success: boolean;
    }>('/tools/virustotal-ip', {
      method: 'POST',
      body: JSON.stringify({ ip_address: ipAddress }),
    });
  },

  // File hash analysis
  analyzeFileHash: async (fileHash: string) => {
    return pythonApiCall<{
      file_hash: string;
      is_malicious: boolean;
      positives: number;
      total: number;
      detection_ratio: string;
      confidence: number;
      scan_results: Record<string, any>;
      file_info: any;
      tags: string[];
      reputation: number;
      success: boolean;
    }>('/tools/virustotal-file-hash', {
      method: 'POST',
      body: JSON.stringify({ file_hash: fileHash }),
    });
  },

  // Comprehensive analysis
  comprehensiveAnalysis: async (target: string, targetType: 'url' | 'domain' | 'ip' | 'file-hash') => {
    return pythonApiCall<{
      target: string;
      target_type: string;
      analysis_results: {
        url_analysis?: any;
        domain_analysis?: any;
        ip_analysis?: any;
        comprehensive_score: number;
        overall_verdict: string;
      };
      success: boolean;
    }>('/tools/virustotal-comprehensive', {
      method: 'POST',
      body: JSON.stringify({ target, target_type: targetType }),
    });
  },
};

// File Upload API calls (Python backend)
const fileApi = {
  // Upload and analyze file
  uploadAndAnalyze: async (file: File) => {
    const token = localStorage.getItem('token');
    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch(`${PYTHON_API_URL}/upload/file`, {
        method: 'POST',
        headers: {
          ...(token && { Authorization: `Bearer ${token}` }),
        },
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        return { error: data.detail || data.error || data.message || 'Upload failed' };
      }

      return { data, success: true };
    } catch (error) {
      console.error('File upload failed:', error);
      return { error: 'Network error' };
    }
  },
};

// Health and utility API calls
const utilityApi = {
  // Health check
  healthCheck: async () => {
    return pythonApiCall<{
      status: string;
      timestamp: string;
      services: Record<string, string>;
      version: string;
      success: boolean;
    }>('/health', {
      method: 'GET',
    });
  },

  // Get root endpoint info
  getRootInfo: async () => {
    return pythonApiCall<{
      message: string;
      version: string;
      characters: Record<string, string>;
      endpoints: string[];
      architecture_info: Record<string, string>;
      timestamp: string;
      success: boolean;
    }>('/', {
      method: 'GET',
    });
  },
};

// User management utilities
const userApi = {
  getCurrentUser: async (): Promise<User | null> => {
    const token = localStorage.getItem('token');
    if (!token) return null;

    const result = await authApi.validateToken();
    if (result.error) {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      return null;
    }
    return result.data || null;
  },

  logout: () => {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
  },

  isAuthenticated: (): boolean => {
    return !!localStorage.getItem('token');
  },
};

// Legacy API for backward compatibility
const phishguardApi = {
  // Health check
  healthCheck: utilityApi.healthCheck,

  // AI-chan endpoints
  aiChanGreeting: aiChanApi.getGreeting,
  aiChanChat: aiChanApi.chat,
  aiChanChatStream: aiChanApi.chatStream,

  // Haru endpoints
  haruGreeting: haruApi.getGreeting,
  haruGuidance: haruApi.getGuidance,
  haruGuidanceStream: haruApi.getGuidanceStream,

  // Tools endpoints
  getToolsInfo: toolsApi.getToolsInfo,
  analyzeEmail: toolsApi.analyzeEmail,
  analyzeImage: toolsApi.analyzeImage,
  analyzeGeographic: toolsApi.analyzeGeographic,
  analyzePredictive: toolsApi.analyzePredictive,

  // VirusTotal endpoints
  virusTotalUrl: virusTotalApi.analyzeUrl,
  virusTotalDomain: virusTotalApi.analyzeDomain,
  virusTotalIp: virusTotalApi.analyzeIp,
  virusTotalFileHash: virusTotalApi.analyzeFileHash,
  virusTotalComprehensive: virusTotalApi.comprehensiveAnalysis,

  // File upload
  uploadAndAnalyzeFile: fileApi.uploadAndAnalyze,
};

// Export all APIs for easy access
export {
  authApi,
  aiChanApi,
  haruApi,
  toolsApi,
  virusTotalApi,
  fileApi,
  sessionApi,
  userApi,
  utilityApi,
  phishguardApi,
  pythonApiCall,
  nodejsApiCall,
  chatUtils,
  showNotification
}; 