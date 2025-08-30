"use client"

import React, { useState, useRef, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Separator } from '@/components/ui/separator'
import { 
  Send, 
  Bot, 
  User, 
  Sparkles, 
  Bookmark, 
  Lightbulb,
  MessageCircle,
  Search,
  Copy,
  Share2
} from 'lucide-react'
import { aiChanApi, haruApi } from '@/lib/api'

interface Message {
  id: string
  content: string
  sender: 'user' | 'ai'
  timestamp: Date
  knowledge?: Array<{
    content: string
    score: number
    source: string
  }>
  character?: string
}

interface RAGEnhancedChatProps {
  character: 'ai_chan' | 'haru'
  title?: string
  description?: string
  className?: string
}

export function RAGEnhancedChat({ 
  character, 
  title = "AI Chat", 
  description = "Chat with AI enhanced by knowledge retrieval",
  className = "" 
}: RAGEnhancedChatProps) {
  const [messages, setMessages] = useState<Message[]>([])
  const [input, setInput] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [knowledgeResults, setKnowledgeResults] = useState<any>(null)
  const scrollAreaRef = useRef<HTMLDivElement>(null)

  const characterConfig = {
    ai_chan: {
      name: "AI-chan",
      icon: <Sparkles className="w-4 h-4" />,
      color: "from-secondary to-primary",
      bgColor: "bg-gradient-to-br from-secondary/10 to-primary/10"
    },
    haru: {
      name: "Haru",
      icon: <Lightbulb className="w-4 h-4" />,
      color: "from-primary to-secondary",
      bgColor: "bg-gradient-to-br from-primary/10 to-secondary/10"
    }
  }

  const config = characterConfig[character]

  useEffect(() => {
    if (scrollAreaRef.current) {
      scrollAreaRef.current.scrollTop = scrollAreaRef.current.scrollHeight
    }
  }, [messages])

  const handleSendMessage = async () => {
    if (!input.trim() || isLoading) return

    const userMessage: Message = {
      id: Date.now().toString(),
      content: input,
      sender: 'user',
      timestamp: new Date()
    }

    setMessages(prev => [...prev, userMessage])
    setInput('')
    setIsLoading(true)

    try {
      // Get AI response based on character
      let chatResult;
      if (character === 'ai_chan') {
        chatResult = await aiChanApi.chat(input);
      } else {
        chatResult = await haruApi.getGuidance(input);
      }

      if (chatResult.data) {
        const aiMessage: Message = {
          id: (Date.now() + 1).toString(),
          content: character === 'ai_chan' ? chatResult.data.response : chatResult.data.response,
          sender: 'ai',
          timestamp: new Date(),
          knowledge: (chatResult.data as any).analysis_results || null,
          character: character === 'ai_chan' ? 'ai_chan' : 'haru'
        }

        setMessages(prev => [...prev, aiMessage])
        
        // Set knowledge results if available
        if ((chatResult.data as any).analysis_results) {
          setKnowledgeResults((chatResult.data as any).analysis_results)
        }
      }
    } catch (error) {
      console.error('Chat error:', error)
      
      const errorMessage: Message = {
        id: (Date.now() + 1).toString(),
        content: "I'm sorry, I encountered an error. Please try again.",
        sender: 'ai',
        timestamp: new Date()
      }
      
      setMessages(prev => [...prev, errorMessage])
    } finally {
      setIsLoading(false)
    }
  }

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSendMessage()
    }
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
  }

  const quickSuggestions = [
    "How can I detect phishing emails?",
    "What should I do if I clicked a suspicious link?",
    "How to protect my accounts from hackers?",
    "What are common phishing techniques?",
    "How to verify if a website is legitimate?"
  ]

  return (
    <Card className={`shadow-lg border-0 ${config.bgColor} ${className}`}>
      <CardHeader className="border-b">
        <CardTitle className="flex items-center gap-2">
          <div className={`w-8 h-8 bg-gradient-to-br ${config.color} rounded-lg flex items-center justify-center text-white`}>
            {config.icon}
          </div>
          <div>
            <div className="font-bold">{config.name}</div>
            <div className="text-sm font-normal text-muted-foreground">{description}</div>
          </div>
        </CardTitle>
      </CardHeader>
      
      <CardContent className="p-0">
        <div className="flex h-96">
          {/* Chat Messages */}
          <div className="flex-1 flex flex-col">
            <ScrollArea className="flex-1 p-4" ref={scrollAreaRef}>
              <div className="space-y-4">
                <AnimatePresence>
                  {messages.map((message) => (
                    <motion.div
                      key={message.id}
                      initial={{ opacity: 0, y: 10 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -10 }}
                      className={`flex ${message.sender === 'user' ? 'justify-end' : 'justify-start'}`}
                    >
                      <div className={`max-w-[80%] ${message.sender === 'user' ? 'order-2' : 'order-1'}`}>
                                                 <div className={`p-3 rounded-lg ${
                           message.sender === 'user' 
                             ? 'bg-gradient-to-br from-primary to-secondary text-white' 
                             : 'bg-card border shadow-sm'
                         }`}>
                          <p className="text-sm">{message.content}</p>
                          
                                                     {message.knowledge && message.knowledge.length > 0 && (
                             <div className="mt-2 pt-2">
                               <Separator className="mb-2" />
                               <p className="text-xs text-muted-foreground mb-1">Relevant knowledge:</p>
                               <div className="space-y-1">
                                 {message.knowledge.slice(0, 2).map((item, index) => (
                                   <Alert key={index} className="text-xs p-2">
                                     <div className="flex items-center justify-between mb-1">
                                       <Badge variant="outline" className="text-xs">
                                         Score: {(item.score * 100).toFixed(1)}%
                                       </Badge>
                                       <span className="text-xs text-muted-foreground">{item.source}</span>
                                     </div>
                                     <AlertDescription className="text-xs">
                                       {item.content.substring(0, 100)}...
                                     </AlertDescription>
                                   </Alert>
                                 ))}
                               </div>
                             </div>
                           )}
                        </div>
                        <div className={`text-xs text-muted-foreground mt-1 ${message.sender === 'user' ? 'text-right' : 'text-left'}`}>
                          {message.timestamp.toLocaleTimeString()}
                        </div>
                      </div>
                    </motion.div>
                  ))}
                </AnimatePresence>
                
                {isLoading && (
                  <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    className="flex justify-start"
                  >
                                         <div className="bg-card border shadow-sm p-3 rounded-lg">
                      <div className="flex items-center gap-2">
                                                 <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-primary"></div>
                        <span className="text-sm text-muted-foreground">AI is thinking...</span>
                      </div>
                    </div>
                  </motion.div>
                )}
              </div>
            </ScrollArea>

            {/* Quick Suggestions */}
            {messages.length === 0 && (
              <div className="p-4 border-t">
                <p className="text-sm text-muted-foreground mb-2">Quick suggestions:</p>
                <div className="flex flex-wrap gap-2">
                  {quickSuggestions.map((suggestion, index) => (
                    <Button
                      key={index}
                      variant="outline"
                      size="sm"
                      onClick={() => setInput(suggestion)}
                      className="text-xs"
                    >
                      {suggestion}
                    </Button>
                  ))}
                </div>
              </div>
            )}

            {/* Input */}
            <div className="p-4 border-t">
              <div className="flex gap-2">
                <Input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyPress={handleKeyPress}
                  placeholder={`Chat with ${config.name}...`}
                  className="flex-1"
                  disabled={isLoading}
                />
                <Button 
                  onClick={handleSendMessage} 
                  disabled={isLoading || !input.trim()}
                  className={`bg-gradient-to-r ${config.color} text-white`}
                >
                  <Send className="w-4 h-4" />
                </Button>
              </div>
            </div>
          </div>

                     {/* Knowledge Panel */}
           {knowledgeResults && (
             <div className="w-80 border-l bg-muted/50">
              <div className="p-4 border-b">
                <h4 className="font-medium flex items-center gap-2">
                  <Bookmark className="w-4 h-4" />
                  Knowledge Base
                </h4>
              </div>
              <ScrollArea className="h-full">
                <div className="p-4 space-y-4">
                  {/* Threat Intelligence */}
                  {knowledgeResults.threat_intelligence && (
                    <div>
                      <h5 className="font-medium text-sm mb-2">Recent Threats</h5>
                      <div className="space-y-2">
                        {knowledgeResults.threat_intelligence.recent_threats.map((threat: string, index: number) => (
                          <Badge key={index} variant="destructive" className="text-xs">
                            {threat}
                          </Badge>
                        ))}
                      </div>
                      <p className="text-xs text-muted-foreground mt-2">
                        {knowledgeResults.threat_intelligence.trends}
                      </p>
                    </div>
                  )}

                  {/* AI Insights */}
                  {knowledgeResults.ai_insights && (
                    <div>
                      <h5 className="font-medium text-sm mb-2">AI Insights</h5>
                      <p className="text-xs text-muted-foreground">
                        {knowledgeResults.ai_insights}
                      </p>
                    </div>
                  )}

                  {/* RAG Knowledge */}
                  {knowledgeResults.rag_knowledge && knowledgeResults.rag_knowledge.length > 0 && (
                    <div>
                      <h5 className="font-medium text-sm mb-2">Relevant Knowledge</h5>
                      <div className="space-y-2">
                                                 {knowledgeResults.rag_knowledge.map((item: any, index: number) => (
                           <Alert key={index} className="p-2">
                             <div className="flex items-center justify-between mb-1">
                               <Badge variant="outline" className="text-xs">
                                 Score: {(item.score * 100).toFixed(1)}%
                               </Badge>
                             </div>
                             <AlertDescription className="text-xs">
                               {item.content.substring(0, 150)}...
                             </AlertDescription>
                           </Alert>
                         ))}
                      </div>
                    </div>
                  )}
                </div>
              </ScrollArea>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  )
} 