"use client"

import React, { useState, useRef, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { 
  Send, 
  Loader2, 
  Sparkles, 
  Heart, 
  MessageCircle, 
  Bot, 
  User,
  Copy,
  RefreshCw,
  Settings,
  Volume2,
  Mic,
  MicOff
} from 'lucide-react'

interface ChatMessage {
  id: string
  type: 'user' | 'ai'
  content: string
  character: 'ai_chan' | 'haru'
  timestamp: Date
  analysis?: any
  suggestions?: string[]
  isTyping?: boolean
}

interface EnhancedChatProps {
  character: 'ai_chan' | 'haru'
  onSendMessage: (message: string) => Promise<any>
  onSuggestionClick?: (suggestion: string) => void
  className?: string
}

export function EnhancedChat({ 
  character, 
  onSendMessage, 
  onSuggestionClick,
  className = "" 
}: EnhancedChatProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [isTyping, setIsTyping] = useState(false)
  const [isListening, setIsListening] = useState(false)
  const scrollAreaRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  const characterConfig = {
    ai_chan: {
      name: 'AI-chan',
      emoji: '🎌',
      color: 'from-pink-500 to-purple-500',
      bgColor: 'from-pink-50 to-purple-50',
      description: 'Your cheerful security specialist',
      placeholder: 'Ask AI-chan about phishing detection, URLs, or security...'
    },
    haru: {
      name: 'Haru',
      emoji: '💙',
      color: 'from-blue-500 to-green-500',
      bgColor: 'from-blue-50 to-green-50',
      description: 'Your calm recovery guide',
      placeholder: 'Ask Haru for recovery guidance or help with scams...'
    }
  }

  const config = characterConfig[character]

  // Auto-scroll to bottom when new messages arrive
  useEffect(() => {
    if (scrollAreaRef.current) {
      scrollAreaRef.current.scrollTop = scrollAreaRef.current.scrollHeight
    }
  }, [messages])

  // Focus input on mount
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.focus()
    }
  }, [])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!input.trim() || isLoading) return

    const userMessage: ChatMessage = {
      id: Date.now().toString(),
      type: 'user',
      content: input.trim(),
      character,
      timestamp: new Date()
    }

    setMessages(prev => [...prev, userMessage])
    setInput('')
    setIsLoading(true)
    setIsTyping(true)

    try {
      const response = await onSendMessage(input.trim())
      
      // Simulate typing delay for better UX
      setTimeout(() => {
        const aiMessage: ChatMessage = {
          id: (Date.now() + 1).toString(),
          type: 'ai',
          content: response.response || response.message || 'I understand your concern. Let me help you with that.',
          character,
          timestamp: new Date(),
          analysis: response.analysis,
          suggestions: response.suggestions || response.recommendations
        }

        setMessages(prev => [...prev, aiMessage])
        setIsLoading(false)
        setIsTyping(false)
      }, 1000)

    } catch (error) {
      console.error('Chat error:', error)
      const errorMessage: ChatMessage = {
        id: (Date.now() + 1).toString(),
        type: 'ai',
        content: 'Sorry, I encountered an error. Please try again.',
        character,
        timestamp: new Date()
      }
      setMessages(prev => [...prev, errorMessage])
      setIsLoading(false)
      setIsTyping(false)
    }
  }

  const handleSuggestionClick = (suggestion: string) => {
    setInput(suggestion)
    if (onSuggestionClick) {
      onSuggestionClick(suggestion)
    }
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
  }

  const clearChat = () => {
    setMessages([])
  }

  const quickSuggestions = character === 'ai_chan' ? [
    "Analyze this URL: https://example.com",
    "Check if this email is phishing",
    "What are common phishing signs?",
    "How do I protect my accounts?"
  ] : [
    "I clicked a suspicious link",
    "I think I was scammed",
    "How do I recover my account?",
    "What should I do if my password was stolen?"
  ]

  return (
    <Card className={`shadow-lg border-0 ${className}`}>
      <CardHeader className={`bg-gradient-to-r ${config.bgColor} border-b`}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 bg-gradient-to-br ${config.color} rounded-full flex items-center justify-center`}>
              <span className="text-white text-lg">{config.emoji}</span>
            </div>
            <div>
              <CardTitle className="text-lg">{config.name}</CardTitle>
              <p className="text-sm text-muted-foreground">{config.description}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant={isLoading ? "secondary" : "default"}>
              {isLoading ? "Analyzing..." : "Online"}
            </Badge>
            <Button
              variant="ghost"
              size="sm"
              onClick={clearChat}
              className="text-muted-foreground hover:text-foreground"
            >
              <RefreshCw className="w-4 h-4" />
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-0">
        {/* Messages Area */}
        <ScrollArea 
          ref={scrollAreaRef}
          className="h-[400px] p-4"
        >
          <div className="space-y-4">
            <AnimatePresence>
              {messages.map((message) => (
                <motion.div
                  key={message.id}
                  initial={{ opacity: 0, y: 20 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -20 }}
                  transition={{ duration: 0.3 }}
                  className={`flex ${message.type === 'user' ? 'justify-end' : 'justify-start'}`}
                >
                  <div className={`flex items-start gap-3 max-w-[80%] ${message.type === 'user' ? 'flex-row-reverse' : ''}`}>
                    <div className={`w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0 ${
                      message.type === 'user' 
                        ? 'bg-primary text-primary-foreground' 
                        : `bg-gradient-to-br ${config.color} text-white`
                    }`}>
                      {message.type === 'user' ? (
                        <User className="w-4 h-4" />
                      ) : (
                        <span className="text-sm">{config.emoji}</span>
                      )}
                    </div>
                    
                    <div className={`space-y-2 ${message.type === 'user' ? 'text-right' : ''}`}>
                      <div className={`p-3 rounded-lg ${
                        message.type === 'user'
                          ? 'bg-primary text-primary-foreground'
                          : 'bg-muted'
                      }`}>
                        <p className="text-sm leading-relaxed">{message.content}</p>
                      </div>
                      
                      {/* Suggestions */}
                      {message.type === 'ai' && message.suggestions && message.suggestions.length > 0 && (
                        <div className="flex flex-wrap gap-2">
                          {message.suggestions.slice(0, 3).map((suggestion, index) => (
                            <Button
                              key={index}
                              variant="outline"
                              size="sm"
                              onClick={() => handleSuggestionClick(suggestion)}
                              className="text-xs"
                            >
                              {suggestion}
                            </Button>
                          ))}
                        </div>
                      )}
                      
                      {/* Analysis Summary */}
                      {message.type === 'ai' && message.analysis && (
                        <div className="p-2 bg-muted/50 rounded text-xs text-muted-foreground">
                          <div className="flex items-center justify-between">
                            <span>Analysis completed</span>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => copyToClipboard(JSON.stringify(message.analysis, null, 2))}
                              className="h-6 px-2"
                            >
                              <Copy className="w-3 h-3" />
                            </Button>
                          </div>
                        </div>
                      )}
                      
                      <p className="text-xs text-muted-foreground">
                        {message.timestamp.toLocaleTimeString()}
                      </p>
                    </div>
                  </div>
                </motion.div>
              ))}
            </AnimatePresence>
            
            {/* Typing Indicator */}
            {isTyping && (
              <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                className="flex justify-start"
              >
                <div className="flex items-start gap-3">
                  <div className={`w-8 h-8 bg-gradient-to-br ${config.color} rounded-full flex items-center justify-center`}>
                    <span className="text-white text-sm">{config.emoji}</span>
                  </div>
                  <div className="p-3 bg-muted rounded-lg">
                    <div className="flex items-center gap-1">
                      <div className="flex space-x-1">
                        <div className="w-2 h-2 bg-muted-foreground rounded-full animate-bounce"></div>
                        <div className="w-2 h-2 bg-muted-foreground rounded-full animate-bounce" style={{ animationDelay: '0.1s' }}></div>
                        <div className="w-2 h-2 bg-muted-foreground rounded-full animate-bounce" style={{ animationDelay: '0.2s' }}></div>
                      </div>
                      <span className="text-xs text-muted-foreground ml-2">Typing...</span>
                    </div>
                  </div>
                </div>
              </motion.div>
            )}
          </div>
        </ScrollArea>

        {/* Quick Suggestions */}
        {messages.length === 0 && (
          <div className="p-4 border-t">
            <p className="text-sm text-muted-foreground mb-3">Quick suggestions:</p>
            <div className="flex flex-wrap gap-2">
              {quickSuggestions.map((suggestion, index) => (
                <Button
                  key={index}
                  variant="outline"
                  size="sm"
                  onClick={() => handleSuggestionClick(suggestion)}
                  className="text-xs"
                >
                  {suggestion}
                </Button>
              ))}
            </div>
          </div>
        )}

        {/* Input Form */}
        <form onSubmit={handleSubmit} className="p-4 border-t bg-background">
          <div className="flex gap-2">
            <Input
              ref={inputRef}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={config.placeholder}
              disabled={isLoading}
              className="flex-1"
              onKeyPress={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault()
                  handleSubmit(e)
                }
              }}
            />
            <Button 
              type="submit" 
              disabled={isLoading || !input.trim()}
              className={`bg-gradient-to-r ${config.color} text-white hover:opacity-90`}
            >
              {isLoading ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Send className="w-4 h-4" />
              )}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
} 