"use client"

import React, { useState, useRef, useEffect, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'

import { Card, CardContent } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Separator } from '@/components/ui/separator'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { 
  Send, 
  Loader2, 
  Sparkles, 
  MessageCircle, 
  Bot, 
  User,
  Copy,
  RefreshCw,
  Settings,
  Volume2,
  Mic,
  MicOff,
  Zap,
  Shield,
  Globe,
  Mail,
  Camera,
  MapPin,
  TrendingUp,
  Layers,
  Bug,
  File,
  Upload,
  Target,
  Brain,
  Heart,
  ChevronDown,
  ChevronUp,
  Play,
  Square,
  AlertTriangle,
  History,
  Clock,
  Trash2,
  Plus
} from 'lucide-react'
import Image from 'next/image'
import { aiChanApi, haruApi, toolsApi, virusTotalApi, chatUtils, sessionApi, showNotification, authApi } from '@/lib/api'
import { ImageUploadModal } from './image-upload-modal'
import { EmailAnalyzerModal } from './email-analyzer-modal'
import { UrlScannerModal } from './url-scanner-modal'
import { GeographicAnalyzerModal } from './geographic-analyzer-modal'
import { PredictiveAnalyzerModal } from './predictive-analyzer-modal'
import { FileUploadModal } from './file-upload-modal'

interface ChatMessage {
  id: string
  role: 'user' | 'assistant'
  content: string
  timestamp: Date
  isStreaming?: boolean
  tools?: ToolCall[]
  analysis?: any
}

interface ToolCall {
  id: string
  name: string
  input: any
  output?: any
  status: 'pending' | 'running' | 'completed' | 'error'
}

interface ChatGPTStyleChatProps {
  character: 'ai_chan' | 'haru'
  onSendMessage: (message: string, useStreaming: boolean) => Promise<any>
  onToolCall?: (toolName: string, input: any) => Promise<any>
  className?: string
}

export function ChatGPTStyleChat({ 
  character, 
  onSendMessage, 
  onToolCall,
  className = "" 
}: ChatGPTStyleChatProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [isStreaming, setIsStreaming] = useState(false)
  const [useStreaming, setUseStreaming] = useState(false)
  const [streamingMessage, setStreamingMessage] = useState('')
  const [showScrollToBottom, setShowScrollToBottom] = useState(false)
  const [showToolsDropdown, setShowToolsDropdown] = useState(false)
  const [showImageUploadModal, setShowImageUploadModal] = useState(false)
  const [showEmailAnalyzerModal, setShowEmailAnalyzerModal] = useState(false)
  const [showUrlScannerModal, setShowUrlScannerModal] = useState(false)
  const [showGeographicAnalyzerModal, setShowGeographicAnalyzerModal] = useState(false)
  const [showPredictiveAnalyzerModal, setShowPredictiveAnalyzerModal] = useState(false)
  const [showFileUploadModal, setShowFileUploadModal] = useState(false)
  const [isResetting, setIsResetting] = useState(false)
  const [isClearing, setIsClearing] = useState(false)
  const [greetingLoaded, setGreetingLoaded] = useState(false)
  const scrollAreaRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const toolsDropdownRef = useRef<HTMLDivElement>(null)

  const characterConfig = {
    ai_chan: {
      name: 'AI-chan',
      emoji: '🎌',
      color: 'from-pink-500 to-purple-500',
      bgColor: 'from-pink-50 to-purple-50',
      description: 'Your cheerful security specialist',
      placeholder: 'Ask AI-chan about phishing detection, URLs, or security...',
      image: '/images/ai.png',
      tools: [
        { name: 'email-analyzer', icon: Mail, label: 'Email Analysis' },
        { name: 'image-analyzer', icon: Camera, label: 'Image Analysis' },
        { name: 'geographic-analyzer', icon: MapPin, label: 'Geographic Analysis' },
        { name: 'predictive-analyzer', icon: TrendingUp, label: 'Predictive Analysis' },
        { name: 'file-upload', icon: Upload, label: 'File Analysis' }
      ]
    },
    haru: {
      name: 'Haru',
      emoji: '💙',
      color: 'from-blue-500 to-green-500',
      bgColor: 'from-blue-50 to-green-50',
      description: 'Your calm recovery guide',
      placeholder: 'Ask Haru for recovery guidance or help with scams...',
      image: '/images/haru.png',
      tools: [
        { name: 'email-analyzer', icon: Mail, label: 'Email Analysis' },
        { name: 'image-analyzer', icon: Camera, label: 'Image Analysis' },
        { name: 'virustotal-url', icon: Shield, label: 'URL Scan' },
        { name: 'file-upload', icon: Upload, label: 'File Analysis' }
      ]
    }
  }

  const config = characterConfig[character]

  // Improved auto-scroll function with better detection
  const scrollToBottom = (smooth: boolean = true) => {
    if (scrollAreaRef.current) {
      const scrollElement = scrollAreaRef.current.querySelector('[data-radix-scroll-area-viewport]') as HTMLElement;
      if (scrollElement) {
        // Force a small delay to ensure content is rendered
        setTimeout(() => {
        scrollElement.scrollTo({
          top: scrollElement.scrollHeight,
          behavior: smooth ? 'smooth' : 'auto'
        });
        }, 10);
      }
    }
  };

  // Check if user is near bottom
  const isNearBottom = () => {
    if (scrollAreaRef.current) {
      const scrollElement = scrollAreaRef.current.querySelector('[data-radix-scroll-area-viewport]') as HTMLElement;
      if (scrollElement) {
        const { scrollTop, scrollHeight, clientHeight } = scrollElement;
        return scrollHeight - scrollTop - clientHeight < 150; // Increased threshold for better UX
      }
    }
    return true;
  };

  // Debug function to check scroll area
  const debugScrollArea = () => {
    if (scrollAreaRef.current) {
      const scrollElement = scrollAreaRef.current.querySelector('[data-radix-scroll-area-viewport]') as HTMLElement;
      if (scrollElement) {
        const { scrollTop, scrollHeight, clientHeight } = scrollElement;
        console.log('Scroll Debug:', { scrollTop, scrollHeight, clientHeight, isNearBottom: isNearBottom() });
      }
    }
  };

  // Auto-scroll to bottom when new messages arrive (only if user is near bottom)
  useEffect(() => {
    // Always auto-scroll for new assistant messages or if user is near bottom
    const shouldAutoScroll = isNearBottom() || 
      (messages.length > 0 && messages[messages.length - 1]?.role === 'assistant') ||
      isStreaming;
    
    if (shouldAutoScroll) {
    scrollToBottom(true);
    }
  }, [messages, streamingMessage]);

  // Additional scroll trigger after messages are rendered
  useEffect(() => {
    if (messages.length > 0) {
      const lastMessage = messages[messages.length - 1];
      if (lastMessage?.role === 'assistant' || isStreaming) {
        // Small delay to ensure DOM is updated
        const timer = setTimeout(() => {
          scrollToBottom(true);
        }, 50);
        return () => clearTimeout(timer);
      }
    }
  }, [messages.length, isStreaming]);

  // Focus input on mount
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.focus()
    }
  }, [])

  // Load initial messages (persisted or greeting) on mount
  useEffect(() => {
    console.log(`🔄 Loading useEffect triggered - isClearing: ${isClearing}, character: ${character}`);
    // Don't load messages if we're in the middle of clearing
    if (isClearing) {
      console.log(`Skipping message loading for ${character} - clearing in progress`);
      return;
    }
    
    // Don't load if messages are already loaded
    if (messages.length > 0) {
      console.log(`Skipping message loading - messages already loaded (${messages.length})`);
      return;
    }
    
    const loadInitialMessages = async () => {
      const storageKey = `chat-messages-${character}`
      const persistedMessages = sessionStorage.getItem(storageKey)
      console.log(`Loading messages for ${character}:`, storageKey, persistedMessages ? 'Found' : 'Not found')
      
      if (persistedMessages) {
        try {
          const parsedMessages = JSON.parse(persistedMessages)
          console.log(`Parsed ${parsedMessages.length} persisted messages for ${character}`)
          // Convert timestamps back to Date objects
          const messagesWithDates = parsedMessages.map((msg: any) => ({
            ...msg,
            timestamp: new Date(msg.timestamp)
          }))
          // Only set messages if we have actual conversation history
          if (messagesWithDates.length > 0) {
            setMessages(messagesWithDates)
            setGreetingLoaded(true)
            console.log(`Loaded ${messagesWithDates.length} persisted messages for ${character}`)
            return // Exit early, don't load greeting
          }
        } catch (error) {
          console.error('Error loading persisted messages:', error)
          // Fall through to load greeting
        }
      }
      
      // Load greeting if no persisted messages or error occurred
      console.log(`Loading greeting for ${character}`)
      await loadGreeting()
    }

    loadInitialMessages()
  }, [character, isClearing])

  // Persist messages across re-renders
  useEffect(() => {
    console.log(`💾 Persistence useEffect triggered - isClearing: ${isClearing}, messages.length: ${messages.length}`);
    // Don't persist if we're in the middle of clearing
    if (isClearing) {
      console.log(`Skipping message persistence for ${character} - clearing in progress`);
      return;
    }
    
    if (messages.length > 0) {
      // Only persist if we have actual messages (not just the greeting)
      const messagesToPersist = messages.filter(msg => msg.id !== 'greeting' || messages.length > 1)
      if (messagesToPersist.length > 0) {
        const storageKey = `chat-messages-${character}`
        const messagesToStore = JSON.stringify(messagesToPersist)
        sessionStorage.setItem(storageKey, messagesToStore)
        console.log(`Persisting ${messagesToPersist.length} messages for ${character}:`, storageKey)
      }
    }
  }, [messages, character, isClearing])

  // Scroll to bottom when streaming (always auto-scroll during streaming)
  useEffect(() => {
    if (isStreaming && streamingMessage) {
      scrollToBottom(true);
    }
  }, [streamingMessage, isStreaming]);

  // Force scroll to bottom when streaming starts
  useEffect(() => {
    if (isStreaming) {
      scrollToBottom(true);
    }
  }, [isStreaming]);

  // Handle scroll events to show/hide scroll-to-bottom button
  useEffect(() => {
    const scrollElement = scrollAreaRef.current?.querySelector('[data-radix-scroll-area-viewport]') as HTMLElement;
    if (scrollElement) {
      const handleScroll = () => {
        const { scrollTop, scrollHeight, clientHeight } = scrollElement;
        const nearBottom = scrollHeight - scrollTop - clientHeight < 150;
        setShowScrollToBottom(!nearBottom);
      };

      // Add throttled scroll handler for better performance
      let ticking = false;
      const throttledHandleScroll = () => {
        if (!ticking) {
          requestAnimationFrame(() => {
            handleScroll();
            ticking = false;
          });
          ticking = true;
        }
      };

      scrollElement.addEventListener('scroll', throttledHandleScroll, { passive: true });
      return () => scrollElement.removeEventListener('scroll', throttledHandleScroll);
    }
  }, []);

  // Handle click outside to close tools dropdown
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (toolsDropdownRef.current && !toolsDropdownRef.current.contains(event.target as Node)) {
        setShowToolsDropdown(false);
      }
    };

    if (showToolsDropdown) {
      document.addEventListener('mousedown', handleClickOutside);
    }

    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [showToolsDropdown]);

  // Handle keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      // Ctrl+End or Cmd+End to scroll to bottom
      if ((event.ctrlKey || event.metaKey) && event.key === 'End') {
        event.preventDefault();
        scrollToBottom(true);
      }
      // Ctrl+Shift+D for debug
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key === 'D') {
        event.preventDefault();
        debugScrollArea();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, []);

  const loadGreeting = async () => {
    try {
      // Call the actual greeting API
      let greetingContent = '';
      
      if (character === 'ai_chan') {
        const result = await aiChanApi.getGreeting();
        if (result.data) {
          greetingContent = result.data.greeting;
        } else {
          greetingContent = "Konnichiwa! I'm AI-chan, your cheerful phishing detection specialist! 🎌✨ How can I help you stay safe online today?";
        }
      } else {
        const result = await haruApi.getGreeting();
        if (result.data) {
          greetingContent = result.data.greeting;
        } else {
          greetingContent = "Hey there... *yawns* I'm Haru, your recovery guide. What's troubling you? 😴";
        }
      }

      const greetingMessage: ChatMessage = {
        id: 'greeting',
        role: 'assistant',
        content: greetingContent,
        timestamp: new Date(),
      }
      setMessages([greetingMessage])
      setGreetingLoaded(true)
    } catch (error) {
      console.error('Error loading greeting:', error)
      // Fallback to hardcoded greeting if API fails
      const greetingMessage: ChatMessage = {
        id: 'greeting',
        role: 'assistant',
        content: character === 'ai_chan' 
          ? "Konnichiwa! I'm AI-chan, your cheerful phishing detection specialist! 🎌✨ How can I help you stay safe online today?"
          : "Hey there... *yawns* I'm Haru, your recovery guide. What's troubling you? 😴",
        timestamp: new Date(),
      }
      setMessages([greetingMessage])
      setGreetingLoaded(true)
    }
  }

  const resetCharacter = useCallback(async () => {
    setIsLoading(true);
    setIsClearing(true);
    try {
      // Clear UI state
      setMessages([]);
      setInput('');
      
      // Clear persisted messages
      sessionStorage.removeItem(`chat-messages-${character}`);
      
      // Reset session on backend
      await sessionApi.resetCharacter(character);
      
      console.log(`Reset complete for ${character}`);
      showNotification(`${character} has been reset`, 'success');
    } catch (error) {
      console.error('Failed to reset character:', error);
      showNotification('Failed to reset character', 'error');
    } finally {
      setIsLoading(false);
      // Reset clearing flag after a short delay
      setTimeout(() => {
        setIsClearing(false);
      }, 100);
    }
  }, [character]);



  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!input.trim() || isLoading) return

    const userMessage: ChatMessage = {
      id: Date.now().toString(),
      role: 'user',
      content: input.trim(),
      timestamp: new Date(),
    }

    // Store the input content before clearing
    const inputContent = input.trim()
    
    // Add user message and clear input
    setMessages(prev => [...prev, userMessage])
    setInput('')
    setIsLoading(true)

    if (useStreaming) {
      setIsStreaming(true)
      setStreamingMessage('')
      
      try {
        // Use enhanced API with proper session management
        const streamResponse = character === 'ai_chan' 
          ? await chatUtils.streamToAiChan(inputContent)
          : await chatUtils.streamToHaru(inputContent)
        
        if (streamResponse && streamResponse instanceof ReadableStream) {
          const reader = streamResponse.getReader()
          const decoder = new TextDecoder()
          let accumulatedMessage = '' // Track the complete message
          
          while (true) {
            const { done, value } = await reader.read()
            if (done) break
            
            const chunk = decoder.decode(value)
            const lines = chunk.split('\n')
            
            for (const line of lines) {
              if (line.startsWith('data: ')) {
                try {
                  const data = JSON.parse(line.slice(6))
                  if (data.chunk) {
                    accumulatedMessage += data.chunk // Accumulate the complete message
                    setStreamingMessage(accumulatedMessage) // Update UI with current content
                    // Force a re-render to show the typing effect
                    setTimeout(() => {
                      const scrollElement = scrollAreaRef.current?.querySelector('[data-radix-scroll-area-viewport]') as HTMLElement;
                      if (scrollElement) {
                        scrollElement.scrollTop = scrollElement.scrollHeight;
                      }
                    }, 0)
                  }
                  if (data.done) {
                    break
                  }
                } catch (e) {
                  // Ignore parsing errors
                }
              }
            }
          }
          
          // Add the final accumulated message to the messages array
          if (accumulatedMessage.trim()) {
            const assistantMessage: ChatMessage = {
              id: (Date.now() + 1).toString(),
              role: 'assistant',
              content: accumulatedMessage.trim(),
              timestamp: new Date(),
            }
            setMessages(prev => [...prev, assistantMessage])
          }
          setStreamingMessage('')
        } else {
          throw new Error('No valid ReadableStream for streaming')
        }
      } catch (error) {
        console.error('Streaming error:', error)
        const errorMessage: ChatMessage = {
          id: (Date.now() + 1).toString(),
          role: 'assistant',
          content: 'Sorry, I encountered an error with streaming. Please try regular chat mode.',
          timestamp: new Date(),
        }
        setMessages(prev => [...prev, errorMessage])
      } finally {
        setIsStreaming(false)
        setIsLoading(false)
      }
    } else {
      try {
        // Use enhanced API with proper session management
        const response = character === 'ai_chan' 
          ? await aiChanApi.chat(inputContent)
          : await haruApi.getGuidance(inputContent)
        
        if (response && response.data) {
          let content = 'I understand. How can I help you further?';
          
          if (character === 'ai_chan') {
            content = response.data.response || content;
          } else {
            // Haru response
            const haruData = response.data as any;
            content = haruData.response || haruData.guidance?.immediate_actions?.join('\n') || content;
          }
          
          const assistantMessage: ChatMessage = {
            id: (Date.now() + 1).toString(),
            role: 'assistant',
            content: content,
            timestamp: new Date(),
            analysis: response.data,
          }
          setMessages(prev => [...prev, assistantMessage])
        }
      } catch (error) {
        console.error('Chat error:', error)
        const errorMessage: ChatMessage = {
          id: (Date.now() + 1).toString(),
          role: 'assistant',
          content: 'Sorry, I encountered an error. Please try again.',
          timestamp: new Date(),
        }
        setMessages(prev => [...prev, errorMessage])
      } finally {
        setIsLoading(false)
      }
    }
  }

  const handleToolCall = async (toolName: string, input: any) => {
    if (!onToolCall) return
    
    console.log('Tool clicked:', toolName) // Debug log
    
    // Prompt user for input based on tool type
    let userInput = input
    
    switch (toolName) {
      case 'email-analyzer':
        // Open email analyzer modal instead of prompting
        setShowEmailAnalyzerModal(true)
        return // Exit early, let the modal handle the analysis
      case 'image-analyzer':
        // Open image upload modal instead of prompting
        setShowImageUploadModal(true)
        return // Exit early, let the modal handle the upload
      case 'geographic-analyzer':
        // Open geographic analyzer modal instead of prompting
        setShowGeographicAnalyzerModal(true)
        return // Exit early, let the modal handle the analysis
      case 'predictive-analyzer':
        // Open predictive analyzer modal instead of prompting
        setShowPredictiveAnalyzerModal(true)
        return // Exit early, let the modal handle the analysis
      case 'file-upload':
        // Open file upload modal instead of prompting
        setShowFileUploadModal(true)
        return // Exit early, let the modal handle the upload
      case 'virustotal-url':
        // Open URL scanner modal instead of prompting
        setShowUrlScannerModal(true)
        return // Exit early, let the modal handle the scan
      default:
        // For other tools, use provided input or prompt
        if (!input || Object.keys(input).length === 0) {
          userInput = await promptForGenericInput(toolName)
        }
    }
    
    // If user cancelled or didn't provide input, don't proceed
    if (!userInput) {
      console.log('User cancelled tool input')
      return
    }
    
    console.log('Proceeding with tool call:', toolName, userInput) // Debug log
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: toolName,
      input: userInput,
      status: 'running'
    }

    // Create initial tool message
    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Analyzing with ${getToolDisplayName(toolName)}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      let result: any
      
      // Handle different tools with user-provided inputs
      switch (toolName) {
        case 'email-analyzer':
          result = await onToolCall(toolName, {
            email_content: userInput.email_content,
            email_headers: userInput.email_headers,
            analysis_options: {
              include_headers: true,
              check_links: true,
              check_attachments: true
            }
          })
          break
          
        case 'image-analyzer':
          result = await onToolCall(toolName, {
            image_data: userInput.image_data,
            context: userInput.context,
            analysis_options: {
              check_text: true,
              check_logos: true,
              check_links: true
            }
          })
          break
          
        case 'geographic-analyzer':
          result = await onToolCall(toolName, {
            target: userInput.target,
            target_type: userInput.target_type,
            analysis_options: {
              include_threat_intel: true,
              check_reputation: true
            }
          })
          break
          
        case 'predictive-analyzer':
          result = await onToolCall(toolName, {
            target: userInput.target,
            target_type: userInput.target_type,
            analysis_options: {
              include_ml_prediction: true,
              check_patterns: true
            }
          })
          break
          
        case 'file-upload':
          result = await onToolCall(toolName, {
            file: userInput.file,
            analysis_options: {
              include_virustotal: true,
              check_content: true
            }
          })
          break
          
        default:
          result = await onToolCall(toolName, userInput)
      }

      toolCall.output = result
      toolCall.status = 'completed'
      
      // Update message with results
      const resultContent = formatToolResult(toolName, result)
      console.log('Setting message content to:', resultContent) // Debug log
      
      // Fallback: if formatting fails, show raw result
      const finalContent = resultContent || `✅ **${getToolDisplayName(toolName)} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName(toolName)}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  // Input prompt functions
  const promptForEmailAnalysis = async (): Promise<any> => {
    const emailContent = prompt('📧 Enter the email content to analyze:')
    if (!emailContent) return null
    
    const emailHeaders = prompt('📧 Enter the email headers (optional):') || ''
    
    return {
      email_content: emailContent,
      email_headers: emailHeaders
    }
  }

  const promptForImageAnalysis = async (): Promise<any> => {
    // This function is no longer used directly - the modal handles image upload
    return null
  }

  const promptForGeographicAnalysis = async (): Promise<any> => {
    const target = prompt('🌍 Enter IP address or domain to analyze:')
    if (!target) return null
    
    const targetType = prompt('🌍 Enter target type (ip/domain, default: ip):') || 'ip'
    
    return {
      target: target,
      target_type: targetType
    }
  }

  const promptForPredictiveAnalysis = async (): Promise<any> => {
    const target = prompt('🔮 Enter URL or domain to predict threat level:')
    if (!target) return null
    
    const targetType = prompt('🔮 Enter target type (url/domain, default: url):') || 'url'
    
    return {
      target: target,
      target_type: targetType
    }
  }

  const promptForUrlScan = async (): Promise<any> => {
    const url = prompt('🛡️ Enter URL to scan with VirusTotal:')
    if (!url) return null
    
    return {
      url: url
    }
  }

  const promptForFileUpload = async (): Promise<any> => {
    // For file upload, we'll need to implement a file input
    // For now, prompt for file path or use a file input dialog
    const filePath = prompt('📁 Enter file path or drag file here:')
    if (!filePath) return null
    
    return {
      file_path: filePath
    }
  }

  const promptForGenericInput = async (toolName: string): Promise<any> => {
    const input = prompt(`Enter input for ${getToolDisplayName(toolName)}:`)
    if (!input) return null
    
    return {
      input: input
    }
  }

  const getToolDisplayName = (toolName: string): string => {
    const toolNames: { [key: string]: string } = {
      'email-analyzer': 'Email Analyzer',
      'image-analyzer': 'Image Analyzer', 
      'geographic-analyzer': 'Geographic Analyzer',
      'predictive-analyzer': 'Predictive Analyzer',
      'file-upload': 'File Analysis',
      'virustotal-url': 'VirusTotal URL Scan',
      'virustotal-comprehensive': 'Comprehensive Scan'
    }
    return toolNames[toolName] || toolName
  }

  // Function to clear modal content after tool usage
  const clearModalContent = () => {
    // Clear any stored modal data or reset modal states
    // This ensures that when modals are reopened, they start fresh
    console.log('Modal content cleared - modals will start fresh on next open')
  }

  const handleImageUpload = async (imageData: string, context: string) => {
    setShowImageUploadModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'image-analyzer',
      input: { image_data: imageData, context: context },
      status: 'running'
    }

    // Create initial tool message
    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Analyzing image with ${getToolDisplayName('image-analyzer')}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      if (!onToolCall) {
        throw new Error('Tool call handler not available')
      }
      
      const result = await onToolCall('image-analyzer', {
        image_data: imageData,
        context: context,
        analysis_options: {
          check_text: true,
          check_logos: true,
          check_links: true
        }
      })

      toolCall.output = result
      toolCall.status = 'completed'
      
      // Update message with results
      const resultContent = formatToolResult('image-analyzer', result)
      
      // Fallback: if formatting fails, show raw result
      const finalContent = resultContent || `✅ **${getToolDisplayName('image-analyzer')} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName('image-analyzer')}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const handleFileUpload = async (analysisResult: any) => {
    setShowFileUploadModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'file-upload',
      input: { file: analysisResult.filename },
      status: 'running'
    }

    // Create initial tool message
    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 File analysis complete for ${analysisResult.filename}`,
      timestamp: new Date(),
      tools: [toolCall],
      analysis: analysisResult
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      toolCall.output = analysisResult
      toolCall.status = 'completed'
      
      // Format the analysis result for display
      const resultContent = formatFileAnalysisResult(analysisResult)
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: resultContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error analyzing file: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const handleEmailAnalysis = async (emailContent: string, emailHeaders: string) => {
    setShowEmailAnalyzerModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'email-analyzer',
      input: { email_content: emailContent, email_headers: emailHeaders },
      status: 'running'
    }

    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Analyzing email with ${getToolDisplayName('email-analyzer')}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      if (!onToolCall) {
        throw new Error('Tool call handler not available')
      }
      
      const result = await onToolCall('email-analyzer', {
        email_content: emailContent,
        email_headers: emailHeaders,
        analysis_options: {
          include_headers: true,
          check_links: true,
          check_attachments: true
        }
      })

      toolCall.output = result
      toolCall.status = 'completed'
      
      const resultContent = formatToolResult('email-analyzer', result)
      const finalContent = resultContent || `✅ **${getToolDisplayName('email-analyzer')} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName('email-analyzer')}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const handleUrlScan = async (url: string) => {
    setShowUrlScannerModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'virustotal-url',
      input: { url: url },
      status: 'running'
    }

    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Scanning URL with ${getToolDisplayName('virustotal-url')}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      if (!onToolCall) {
        throw new Error('Tool call handler not available')
      }
      
      const result = await onToolCall('virustotal-url', { url: url })

      toolCall.output = result
      toolCall.status = 'completed'
      
      const resultContent = formatToolResult('virustotal-url', result)
      const finalContent = resultContent || `✅ **${getToolDisplayName('virustotal-url')} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName('virustotal-url')}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const handleGeographicAnalysis = async (target: string, targetType: 'ip' | 'domain') => {
    setShowGeographicAnalyzerModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'geographic-analyzer',
      input: { target: target, target_type: targetType },
      status: 'running'
    }

    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Analyzing location with ${getToolDisplayName('geographic-analyzer')}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      if (!onToolCall) {
        throw new Error('Tool call handler not available')
      }
      
      const result = await onToolCall('geographic-analyzer', {
        target: target,
        target_type: targetType,
        analysis_options: {
          include_threat_intel: true,
          check_reputation: true
        }
      })

      toolCall.output = result
      toolCall.status = 'completed'
      
      const resultContent = formatToolResult('geographic-analyzer', result)
      const finalContent = resultContent || `✅ **${getToolDisplayName('geographic-analyzer')} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName('geographic-analyzer')}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const handlePredictiveAnalysis = async (target: string, targetType: 'url' | 'domain') => {
    setShowPredictiveAnalyzerModal(false)
    clearModalContent()
    
    const toolCall: ToolCall = {
      id: Date.now().toString(),
      name: 'predictive-analyzer',
      input: { target: target, target_type: targetType },
      status: 'running'
    }

    const toolMessage: ChatMessage = {
      id: `tool-${toolCall.id}`,
      role: 'assistant',
      content: `🔍 Predicting threats with ${getToolDisplayName('predictive-analyzer')}...`,
      timestamp: new Date(),
      tools: [toolCall]
    }

    setMessages(prev => [...prev, toolMessage])

    try {
      if (!onToolCall) {
        throw new Error('Tool call handler not available')
      }
      
      const result = await onToolCall('predictive-analyzer', {
        target: target,
        target_type: targetType,
        analysis_options: {
          include_ml_prediction: true,
          check_patterns: true
        }
      })

      toolCall.output = result
      toolCall.status = 'completed'
      
      const resultContent = formatToolResult('predictive-analyzer', result)
      const finalContent = resultContent || `✅ **${getToolDisplayName('predictive-analyzer')} Complete**\n\nRaw result: ${JSON.stringify(result, null, 2)}`
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: finalContent, tools: [toolCall] }
          : msg
      ))
    } catch (error) {
      toolCall.status = 'error'
      toolCall.output = { error: error instanceof Error ? error.message : 'Unknown error' }
      
      setMessages(prev => prev.map(msg => 
        msg.id === `tool-${toolCall.id}` 
          ? { ...msg, content: `❌ Error using ${getToolDisplayName('predictive-analyzer')}: ${error instanceof Error ? error.message : 'Unknown error'}`, tools: [toolCall] }
          : msg
      ))
    }
  }

  const formatToolResult = (toolName: string, result: any): string => {
    console.log('Tool result:', toolName, result) // Debug log
    
    if (!result || !result.success) {
      return `❌ Analysis failed for ${getToolDisplayName(toolName)}`
    }

    let content = `✅ **${getToolDisplayName(toolName)} Complete**\n\n`

    // Find AI-chan response in different possible locations
    let aiChanResponse = null
    if (result.ai_chan_response) {
      aiChanResponse = result.ai_chan_response
    } else if (result.analysis && result.analysis.ai_chan_response) {
      aiChanResponse = result.analysis.ai_chan_response
    } else if (result.data && result.data.ai_chan_response) {
      aiChanResponse = result.data.ai_chan_response
    } else if (result.response && result.response.ai_chan_response) {
      aiChanResponse = result.response.ai_chan_response
    }
    
    // Add AI-chan response if available - make it more prominent
    if (aiChanResponse) {
      content += `🤖 **AI-chan's Analysis:**\n${aiChanResponse}\n\n`
    } else {
      console.log('No ai_chan_response found in result:', result) // Debug log
      // Show all available fields for debugging
      console.log('Available fields:', Object.keys(result))
      if (result.analysis) console.log('Analysis fields:', Object.keys(result.analysis))
      if (result.data) console.log('Data fields:', Object.keys(result.data))
    }

    // Add threat level and warnings
    const threatLevel = result.threat_level || result.risk_level || result.predicted_threat_level || 
                       (result.analysis && result.analysis.threat_level) ||
                       (result.data && result.data.threat_level)
    const confidence = result.confidence || result.prediction_confidence ||
                      (result.analysis && result.analysis.confidence) ||
                      (result.data && result.data.confidence)
    
    if (threatLevel) {
      content += `**Risk Level:** ${threatLevel.toUpperCase()}\n`
      if (confidence) {
        content += `**Confidence:** ${Math.round(confidence * 100)}%\n`
      }
      content += '\n'
    }

    // Add warnings
    const warnings = result.warnings || 
                    (result.analysis && result.analysis.warnings) ||
                    (result.data && result.data.warnings)
    if (warnings && warnings.length > 0) {
      content += `**⚠️ Warnings:**\n`
      warnings.forEach((warning: string) => {
        content += `• ${warning}\n`
      })
      content += '\n'
    }

    // Add specific details based on tool type
    switch (toolName) {
      case 'email-analyzer':
        const emailDetails = result.analysis_details || result.analysis?.analysis_details || result.data?.analysis_details
        if (emailDetails) {
          content += `**📧 Email Analysis Details:**\n`
          if (emailDetails.sender_analysis) {
            content += `• Sender Analysis: ${JSON.stringify(emailDetails.sender_analysis)}\n`
          }
          if (emailDetails.content_analysis) {
            content += `• Content Analysis: ${JSON.stringify(emailDetails.content_analysis)}\n`
          }
        }
        break
        
      case 'image-analyzer':
        const imageDetails = result.analysis_details || result.analysis?.analysis_details || result.data?.analysis_details
        if (imageDetails) {
          content += `**🖼️ Image Analysis Details:**\n`
          if (imageDetails.text_detected) {
            content += `• Text Detected: ${imageDetails.text_detected.join(', ')}\n`
          }
        }
        break
        
      case 'geographic-analyzer':
        const geoData = result.country ? result : (result.data || result.analysis)
        if (geoData && geoData.country) {
          content += `**🌍 Geographic Details:**\n`
          content += `• Country: ${geoData.country}\n`
          if (geoData.region) content += `• Region: ${geoData.region}\n`
          if (geoData.city) content += `• City: ${geoData.city}\n`
        }
        const threatIntel = result.threat_intelligence || result.data?.threat_intelligence
        if (threatIntel) {
          content += `• Reputation Score: ${threatIntel.reputation_score}/100\n`
        }
        break
        
      case 'predictive-analyzer':
        const predData = result.prediction_factors ? result : (result.data || result.analysis)
        if (predData && predData.prediction_factors) {
          content += `**🔮 Prediction Factors:**\n`
          predData.prediction_factors.forEach((factor: string) => {
            content += `• ${factor}\n`
          })
        }
        if (predData && predData.risk_indicators) {
          content += `**⚠️ Risk Indicators:**\n`
          predData.risk_indicators.forEach((indicator: string) => {
            content += `• ${indicator}\n`
          })
        }
        break
        
      case 'file-upload':
        const fileData = result.filename ? result : (result.data || result.analysis)
        if (fileData && fileData.filename) {
          content += `**📁 File Details:**\n`
          content += `• Filename: ${fileData.filename}\n`
          if (fileData.file_size) content += `• Size: ${Math.round(fileData.file_size / 1024)}KB\n`
          if (fileData.file_type) content += `• Type: ${fileData.file_type.toUpperCase()}\n`
        }
        break
    }

    console.log('Formatted content:', content) // Debug log
    return content
  }

  const formatFileAnalysisResult = (result: any): string => {
    if (!result || !result.success) {
      return `❌ File analysis failed`
    }

    let content = `✅ **File Analysis Complete**\n\n`

    // File details
    content += `**📁 File Details:**\n`
    content += `• Filename: ${result.filename}\n`
    content += `• Size: ${Math.round(result.file_size / 1024)}KB\n`
    content += `• Type: ${result.file_type.toUpperCase()}\n\n`

    // AI Analysis
    if (result.analysis && result.analysis.ai_chan_response) {
      content += `🤖 **AI-chan's Analysis:**\n${result.analysis.ai_chan_response}\n\n`
    }

    // Threat Assessment
    if (result.analysis && result.analysis.threat_assessment) {
      const threat = result.analysis.threat_assessment
      content += `**Risk Level:** ${threat.risk_level.toUpperCase()}\n`
      content += `**Confidence:** ${Math.round(threat.confidence * 100)}%\n\n`
      
      if (threat.recommendations && threat.recommendations.length > 0) {
        content += `**💡 Recommendations:**\n`
        threat.recommendations.forEach((rec: string) => {
          content += `• ${rec}\n`
        })
        content += '\n'
      }
    }

    // Warnings
    if (result.analysis && result.analysis.warnings && result.analysis.warnings.length > 0) {
      content += `**⚠️ Warnings:**\n`
      result.analysis.warnings.forEach((warning: string) => {
        content += `• ${warning}\n`
      })
      content += '\n'
    }



    return content
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
  }

  return (
    <div className={`flex flex-col h-full ${className}`}>
      {/* Header */}
      <div className="flex items-center justify-between p-3 border-b bg-card">
        <div className="flex items-center gap-3">
          <div className="relative w-8 h-8 rounded-full overflow-hidden">
            <Image
              src={config.image}
              alt={config.name}
              fill
              className="object-cover"
            />
          </div>
          <div>
            <h2 className="font-semibold text-base">{config.name}</h2>
            <p className="text-xs text-muted-foreground">{config.description}</p>
          </div>
        </div>
        
        <div className="flex items-center gap-2">
          <Button
            variant={useStreaming ? "default" : "outline"}
            size="sm"
            onClick={() => setUseStreaming(!useStreaming)}
            className="flex items-center gap-2 text-xs h-8"
          >
            <Zap className="w-3 h-3" />
            {useStreaming ? 'Streaming' : 'Regular'}
          </Button>

          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              console.log('🔴 Clear Chat button clicked!');
              setIsClearing(true);
              setMessages([]);
              setGreetingLoaded(false);
              sessionStorage.removeItem(`chat-messages-${character}`);
              showNotification('Chat cleared successfully', 'success');
              setTimeout(() => setIsClearing(false), 1000);
            }}
            disabled={isResetting}
            className="flex items-center gap-2 text-xs h-8"
          >
            {isResetting ? (
              <Loader2 className="w-3 h-3 animate-spin" />
            ) : (
              <Trash2 className="w-3 h-3" />
            )}
            {isResetting ? 'Resetting...' : 'Clear Chat'}
          </Button>
        </div>
      </div>

      {/* Messages */}
      <div className="relative flex-1 overflow-hidden">
        <ScrollArea ref={scrollAreaRef} className="h-full w-full">
          <div className="p-4 space-y-6 pb-8">
          {messages.map((message) => (
            <motion.div
              key={message.id}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className={`flex gap-4 ${message.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              {message.role === 'assistant' && (
                <div className="relative w-8 h-8 rounded-full overflow-hidden flex-shrink-0">
                  <Image
                    src={config.image}
                    alt={config.name}
                    fill
                    className="object-cover"
                  />
                </div>
              )}
              
              <div className={`max-w-[80%] ${message.role === 'user' ? 'order-1' : 'order-2'}`}>
                <div className={`p-4 rounded-lg ${
                  message.role === 'user' 
                    ? 'bg-primary text-primary-foreground' 
                    : 'bg-muted'
                }`}>
                  <div className="prose prose-sm max-w-none">
                    <div className="whitespace-pre-wrap leading-relaxed">
                      {message.content.split('\n').map((line, index) => {
                        // Handle markdown formatting
                        if (line.startsWith('**') && line.endsWith('**')) {
                          return <strong key={index} className="font-semibold">{line.slice(2, -2)}</strong>
                        } else if (line.startsWith('🤖 **AI-chan')) {
                          return (
                            <div key={index} className="bg-blue-50 border border-blue-200 rounded-lg p-3 my-2">
                              <div className="font-semibold text-blue-800 mb-2">🤖 AI-chan's Analysis:</div>
                              <div className="text-blue-700">{line.replace('🤖 **AI-chan\'s Analysis:**', '').trim()}</div>
                            </div>
                          )
                        } else if (line.startsWith('**') && line.includes('**')) {
                          const parts = line.split('**')
                          return (
                            <div key={index}>
                              {parts.map((part, partIndex) => 
                                partIndex % 2 === 1 ? 
                                  <strong key={partIndex} className="font-semibold">{part}</strong> : 
                                  <span key={partIndex}>{part}</span>
                              )}
                            </div>
                          )
                        } else if (line.startsWith('• ')) {
                          return <div key={index} className="ml-4">• {line.slice(2)}</div>
                        } else if (line.trim() === '') {
                          return <br key={index} />
                        } else {
                          return <div key={index}>{line}</div>
                        }
                      })}
                    </div>
                  </div>
                  
                  {/* Tool Calls */}
                  {message.tools && message.tools.length > 0 && (
                    <div className="mt-3 space-y-2">
                      {message.tools.map((tool) => (
                        <div key={tool.id} className="bg-background/50 rounded-lg p-3 border">
                          <div className="flex items-center gap-2 mb-2">
                            <Badge 
                              variant={
                                tool.status === 'completed' 
                                  ? (tool.output?.threat_level === 'high' || tool.output?.risk_level === 'high' ? 'destructive' : 'default')
                                  : tool.status === 'error' 
                                    ? 'destructive' 
                                    : 'secondary'
                              }
                              className="text-xs"
                            >
                              {tool.status === 'completed' 
                                ? (tool.output?.threat_level || tool.output?.risk_level || 'COMPLETED').toUpperCase()
                                : tool.status.toUpperCase()
                              }
                            </Badge>
                            <span className="text-sm font-medium">{getToolDisplayName(tool.name)}</span>
                            {tool.status === 'running' && (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            )}
                          </div>
                          
                          {/* Tool Results */}
                          {tool.output && tool.status === 'completed' && (
                            <div className="space-y-2">
                              {/* AI-chan Response - Make it prominent */}
                              {tool.output.ai_chan_response && (
                                <div className="bg-gradient-to-r from-pink-50 to-purple-50 border border-pink-200 rounded-lg p-3">
                                  <div className="flex items-center gap-2 mb-2">
                                    <div className="w-6 h-6 rounded-full bg-gradient-to-r from-pink-400 to-purple-400 flex items-center justify-center">
                                      <span className="text-white text-xs">🎌</span>
                                    </div>
                                    <span className="text-sm font-semibold text-pink-800">AI-chan's Analysis</span>
                                  </div>
                                  <p className="text-sm text-pink-700 leading-relaxed">
                                    {tool.output.ai_chan_response}
                                  </p>
                            </div>
                          )}
                              
                              {/* Confidence Score */}
                              {tool.output.confidence && (
                                <div className="flex items-center gap-2">
                                  <span className="text-xs text-muted-foreground">Confidence:</span>
                                  <div className="flex-1 bg-muted rounded-full h-2">
                                    <div 
                                      className="bg-primary h-2 rounded-full transition-all duration-300"
                                      style={{ width: `${Math.round(tool.output.confidence * 100)}%` }}
                                    />
                        </div>
                                  <span className="text-xs font-medium">
                                    {Math.round(tool.output.confidence * 100)}%
                                  </span>
                                </div>
                              )}
                              
                              {/* Warnings */}
                              {tool.output.warnings && tool.output.warnings.length > 0 && (
                                <div className="bg-destructive/10 border border-destructive/20 rounded p-2">
                                  <p className="text-xs font-medium text-destructive mb-1">⚠️ Warnings:</p>
                                  <ul className="text-xs space-y-1">
                                    {tool.output.warnings.map((warning: string, index: number) => (
                                      <li key={index} className="text-destructive">• {warning}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                              
                              {/* Specific Tool Details */}
                              {tool.name === 'geographic-analyzer' && tool.output.country && (
                                <div className="bg-blue-50 border border-blue-200 rounded p-2">
                                  <p className="text-xs font-medium text-blue-700 mb-1">🌍 Location:</p>
                                  <p className="text-xs text-blue-600">
                                    {tool.output.city && `${tool.output.city}, `}
                                    {tool.output.region && `${tool.output.region}, `}
                                    {tool.output.country}
                                  </p>
                                </div>
                              )}
                              
                              {tool.name === 'file-upload' && tool.output.virustotal_results && (
                                <div className="bg-orange-50 border border-orange-200 rounded p-2">
                                  <p className="text-xs font-medium text-orange-700 mb-1">🛡️ VirusTotal:</p>
                                  <p className="text-xs text-orange-600">
                                    Detection: {tool.output.virustotal_results.detection_ratio} 
                                    ({tool.output.virustotal_results.positives}/{tool.output.virustotal_results.total})
                                  </p>
                                </div>
                              )}
                              
                              {tool.name === 'predictive-analyzer' && tool.output.prediction_factors && (
                                <div className="bg-purple-50 border border-purple-200 rounded p-2">
                                  <p className="text-xs font-medium text-purple-700 mb-1">🔮 Prediction Factors:</p>
                                  <ul className="text-xs space-y-1">
                                    {tool.output.prediction_factors.slice(0, 3).map((factor: string, index: number) => (
                                      <li key={index} className="text-purple-600">• {factor}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                            </div>
                          )}
                          
                          {/* Error State */}
                          {tool.status === 'error' && tool.output?.error && (
                            <div className="bg-destructive/10 border border-destructive/20 rounded p-2">
                              <p className="text-xs text-destructive">{tool.output.error}</p>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  
                  {/* Analysis Results */}
                  {message.analysis && (
                    <div className="mt-3 space-y-2">
                      {message.analysis.threat_level && (
                        <Badge variant={message.analysis.threat_level === 'high' ? 'destructive' : 'secondary'}>
                          {message.analysis.threat_level} Risk
                        </Badge>
                      )}
                      {message.analysis.warnings && message.analysis.warnings.length > 0 && (
                        <div className="bg-destructive/10 border border-destructive/20 rounded p-2">
                          <p className="text-sm font-medium text-destructive mb-1">Warnings:</p>
                          <ul className="text-xs space-y-1">
                            {message.analysis.warnings.map((warning: string, index: number) => (
                              <li key={index}>• {warning}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                </div>
                
                <div className="flex items-center gap-2 mt-2">
                  <span className="text-xs text-muted-foreground">
                    {message.timestamp.toLocaleTimeString()}
                  </span>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => copyToClipboard(message.content)}
                    className="h-6 w-6 p-0"
                  >
                    <Copy className="w-3 h-3" />
                  </Button>
                </div>
              </div>
              
              {message.role === 'user' && (
                <div className="w-8 h-8 bg-primary rounded-full flex items-center justify-center flex-shrink-0">
                  <User className="w-4 h-4 text-primary-foreground" />
                </div>
              )}
            </motion.div>
          ))}
          
          {/* Streaming Message */}
          {isStreaming && streamingMessage && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className="flex gap-4 justify-start"
            >
              <div className="relative w-8 h-8 rounded-full overflow-hidden flex-shrink-0">
                <Image
                  src={config.image}
                  alt={config.name}
                  fill
                  className="object-cover"
                />
              </div>
              <div className="max-w-[80%]">
                <div className="p-4 rounded-lg bg-muted">
                  <div className="prose prose-sm max-w-none">
                    <p className="whitespace-pre-wrap">
                      {streamingMessage}
                      <span className="inline-block w-2 h-4 bg-primary animate-pulse ml-1" />
                    </p>
                  </div>
                </div>
              </div>
            </motion.div>
          )}
          
          {/* Loading Indicator for Regular Chat */}
          {isLoading && !isStreaming && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="flex gap-4 justify-start"
            >
              <div className="relative w-8 h-8 rounded-full overflow-hidden flex-shrink-0">
                <Image
                  src={config.image}
                  alt={config.name}
                  fill
                  className="object-cover"
                />
              </div>
              <div className="max-w-[80%]">
                <div className="p-4 rounded-lg bg-muted">
                  <div className="flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span className="text-sm">Thinking...</span>
                  </div>
                </div>
              </div>
            </motion.div>
          )}
          
          {/* Thinking Indicator for Streaming Chat */}
          {isStreaming && !streamingMessage && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="flex gap-4 justify-start"
            >
              <div className="relative w-8 h-8 rounded-full overflow-hidden flex-shrink-0">
                <Image
                  src={config.image}
                  alt={config.name}
                  fill
                  className="object-cover"
                />
              </div>
              <div className="max-w-[80%]">
                <div className="p-4 rounded-lg bg-muted">
                  <div className="flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span className="text-sm">Thinking...</span>
                  </div>
                </div>
              </div>
            </motion.div>
          )}
        </div>
      </ScrollArea>
        
        {/* Scroll to Bottom Button */}
        <AnimatePresence>
          {showScrollToBottom && (
            <motion.button
              initial={{ opacity: 0, scale: 0.8 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.8 }}
              onClick={() => {
                scrollToBottom(true);
                // Force immediate scroll as backup
                setTimeout(() => scrollToBottom(false), 100);
              }}
              className="absolute bottom-4 right-4 w-10 h-10 bg-background/80 backdrop-blur-sm border border-border rounded-full shadow-lg hover:bg-background transition-all duration-200 flex items-center justify-center group z-10"
              title="Scroll to bottom"
            >
              <ChevronDown className="w-5 h-5 text-muted-foreground group-hover:text-foreground transition-colors" />
            </motion.button>
          )}
        </AnimatePresence>
      </div>

      {/* Input */}
      <div className="border-t p-4 bg-card">
        <div className="max-w-5xl mx-auto">
          <form onSubmit={handleSubmit} className="flex gap-3 items-end">
            <div className="flex-1 relative">
          <Input
            ref={inputRef}
            placeholder={greetingLoaded ? config.placeholder : "Loading..."}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            className="min-h-[44px] pr-12 resize-none"
            disabled={isLoading || !greetingLoaded}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                handleSubmit(e as any);
              }
            }}
          />
              
              {/* Plus Button for Tools */}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setShowToolsDropdown(!showToolsDropdown)}
                className="absolute right-2 top-1/2 transform -translate-y-1/2 h-8 w-8 p-0 hover:bg-muted"
              >
                <Plus className="w-4 h-4" />
              </Button>
              
              {/* Tools Dropdown */}
              <AnimatePresence>
                {showToolsDropdown && (
                  <motion.div
                    ref={toolsDropdownRef}
                    initial={{ opacity: 0, y: 10, scale: 0.95 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: 10, scale: 0.95 }}
                    className="absolute bottom-full left-0 mb-2 w-72 bg-background border border-border rounded-xl shadow-2xl z-[100] overflow-hidden"
                  >
                    <div className="p-1">
                      {config.tools.map((tool) => (
                        <button
                          key={tool.name}
                          onClick={() => {
                            setShowToolsDropdown(false)
                            handleToolCall(tool.name, {})
                          }}
                          className="w-full flex items-center gap-3 px-3 py-2.5 text-sm text-left hover:bg-muted/50 rounded-lg transition-colors group"
                        >
                          <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-muted/50 group-hover:bg-muted transition-colors">
                            <tool.icon className="w-4 h-4 text-muted-foreground" />
                          </div>
                          <span className="font-medium">{tool.label}</span>
                        </button>
                      ))}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          <Button
            type="submit"
            disabled={isLoading || !input.trim() || !greetingLoaded}
            className="flex items-center gap-2 h-[44px] px-4"
          >
            {isLoading ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Send className="w-4 h-4" />
            )}
          </Button>
        </form>
        </div>
      </div>

      {/* Image Upload Modal */}
      <ImageUploadModal
        isOpen={showImageUploadModal}
        onClose={() => setShowImageUploadModal(false)}
        onUpload={handleImageUpload}
        isLoading={isLoading}
      />

      {/* Email Analyzer Modal */}
      <EmailAnalyzerModal
        isOpen={showEmailAnalyzerModal}
        onClose={() => setShowEmailAnalyzerModal(false)}
        onAnalyze={handleEmailAnalysis}
        isLoading={isLoading}
      />

      {/* Geographic Analyzer Modal */}
      <GeographicAnalyzerModal
        isOpen={showGeographicAnalyzerModal}
        onClose={() => setShowGeographicAnalyzerModal(false)}
        onAnalyze={handleGeographicAnalysis}
        isLoading={isLoading}
      />

      {/* Predictive Analyzer Modal */}
      <PredictiveAnalyzerModal
        isOpen={showPredictiveAnalyzerModal}
        onClose={() => setShowPredictiveAnalyzerModal(false)}
        onAnalyze={handlePredictiveAnalysis}
        isLoading={isLoading}
      />

      {/* URL Scanner Modal */}
      <UrlScannerModal
        isOpen={showUrlScannerModal}
        onClose={() => setShowUrlScannerModal(false)}
        onScan={handleUrlScan}
        isLoading={isLoading}
      />

      {/* File Upload Modal */}
      <FileUploadModal
        isOpen={showFileUploadModal}
        onClose={() => setShowFileUploadModal(false)}
        onUpload={handleFileUpload}
        onClear={clearModalContent}
        isLoading={isLoading}
      />
    </div>
  )
} 