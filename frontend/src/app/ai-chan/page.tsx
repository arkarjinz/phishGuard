'use client';

import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { useRouter } from 'next/navigation';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { 
  ChevronLeft,
  Sparkles,
  Shield
} from 'lucide-react';
import { ChatGPTStyleChat } from '@/components/chat/chatgpt-style-chat';
import { aiChanApi, toolsApi, virusTotalApi, fileApi } from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { ProtectedRoute } from '@/components/auth/protected-route';

export default function AIChanPage() {
  const router = useRouter();
  const { user } = useAuth();

  const handleSendMessage = async (message: string, useStreaming: boolean) => {
    if (useStreaming) {
      return await aiChanApi.chatStream(message);
    } else {
      return await aiChanApi.chat(message);
    }
  };

  const handleToolCall = async (toolName: string, input: any) => {
    console.log('Tool call started:', toolName, input) // Debug log
    
    try {
      let result: any
      
      switch (toolName) {
        case 'email-analyzer':
          console.log('Calling email analyzer with:', input.email_content)
          result = await toolsApi.analyzeEmail(input.email_content || 'Sample email content');
          break;
        
        case 'image-analyzer':
          console.log('Calling image analyzer with:', input.image_data)
          result = await toolsApi.analyzeImage(input.image_data || 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');
          break;
        
        case 'virustotal-url':
          console.log('Calling VirusTotal URL scan with:', input.url)
          result = await virusTotalApi.analyzeUrl(input.url || 'https://example.com');
          break;
        
        case 'geographic-analyzer':
          console.log('Calling geographic analyzer with:', input.target, input.target_type)
          result = await toolsApi.analyzeGeographic(input.target || '8.8.8.8', input.target_type || 'ip');
          break;
        
        case 'predictive-analyzer':
          console.log('Calling predictive analyzer with:', input.target, input.target_type)
          result = await toolsApi.analyzePredictive(input.target || 'https://example.com', input.target_type || 'url');
          break;
        
        case 'virustotal-comprehensive':
          console.log('Calling comprehensive scan with:', input.target, input.target_type)
          result = await virusTotalApi.comprehensiveAnalysis(input.target || 'https://example.com', input.target_type || 'url');
          break;
        
        case 'file-upload':
          console.log('Calling file upload with:', input.file_path)
          result = await fileApi.uploadAndAnalyze(input.file_path || 'sample_file.txt');
          break;
        
        default:
          throw new Error(`Unknown tool: ${toolName}`);
      }
      
      console.log('Tool call result:', toolName, result)
      return result
      
    } catch (error) {
      console.error('Tool call error:', toolName, error)
      throw error
    }
  };

  return (
    <ProtectedRoute>
      <div className="h-screen flex flex-col bg-background">
        {/* Minimal Header */}
        <header className="flex items-center justify-between p-4 border-b bg-card/50 backdrop-blur-sm">
              <div className="flex items-center gap-3">
                <Button 
                  variant="ghost" 
                  size="sm" 
                  onClick={() => router.push('/dashboard')}
                  className="flex items-center gap-2"
                >
                  <ChevronLeft className="w-4 h-4" />
              Back
                </Button>
            <div className="w-8 h-8 bg-gradient-to-br from-pink-500 to-purple-600 rounded-lg flex items-center justify-center">
              <Sparkles className="w-5 h-5 text-white" />
                </div>
                <div>
              <h1 className="text-lg font-semibold">AI-chan</h1>
              <p className="text-xs text-muted-foreground">Phishing Detection Specialist</p>
                </div>
              </div>
              <div className="flex items-center gap-2">
            <Badge variant="outline" className="bg-pink-100 text-pink-700 border-pink-200 dark:bg-pink-900/20 dark:text-pink-300 dark:border-pink-800 text-xs">
              <Shield className="w-3 h-3 mr-1" />
                  AI Guardian
                </Badge>
          </div>
        </header>

        {/* Full Screen Chat */}
        <div className="flex-1 overflow-hidden">
          <ChatGPTStyleChat
            character="ai_chan"
            onSendMessage={handleSendMessage}
            onToolCall={handleToolCall}
            className="h-full"
          />
        </div>
      </div>
    </ProtectedRoute>
  );
} 