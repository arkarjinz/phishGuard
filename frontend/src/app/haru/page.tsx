'use client';

import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { useRouter } from 'next/navigation';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { 
  ChevronLeft,
  Heart,
  Shield,
  Brain,
  Zap,
  BookOpen,
  GraduationCap
} from 'lucide-react';
import { ChatGPTStyleChat } from '@/components/chat/chatgpt-style-chat';
import { haruApi, toolsApi, virusTotalApi, fileApi } from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { ProtectedRoute } from '@/components/auth/protected-route';
import { DarkModeToggle } from '@/components/dark-mode-toggle';

export default function HaruPage() {
  const router = useRouter();
  const { user } = useAuth();

  const handleSendMessage = async (message: string, useStreaming: boolean) => {
    if (useStreaming) {
      return await haruApi.getGuidanceStream(message);
    } else {
      return await haruApi.getGuidance(message);
    }
  };

  const handleToolCall = async (toolName: string, input: any) => {
    switch (toolName) {
      case 'email-analyzer':
        return await toolsApi.analyzeEmail(input.emailContent || 'Sample email content');
      
      case 'image-analyzer':
        return await toolsApi.analyzeImage(input.imageData || 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');
      
      case 'virustotal-url':
        return await virusTotalApi.analyzeUrl(input.url || 'https://example.com');
      
      case 'file-upload':
        // For file upload, we'll need to handle file input differently
        return { message: 'File upload requires file selection. Please use the file input.' };
      
      default:
        throw new Error(`Unknown tool: ${toolName}`);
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
            <div className="w-8 h-8 bg-gradient-to-br from-blue-500 to-green-600 rounded-lg flex items-center justify-center">
              <Heart className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-semibold">Haru</h1>
              <p className="text-xs text-muted-foreground">Recovery & Education Guide</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="bg-blue-100 text-blue-700 border-blue-200 dark:bg-blue-900/20 dark:text-blue-300 dark:border-blue-800 text-xs">
              <GraduationCap className="w-3 h-3 mr-1" />
              Recovery Guide
            </Badge>
            <DarkModeToggle />
          </div>
        </header>

        {/* Full Screen Chat */}
        <div className="flex-1 overflow-hidden">
          <ChatGPTStyleChat
            character="haru"
            onSendMessage={handleSendMessage}
            onToolCall={handleToolCall}
            className="h-full"
          />
        </div>
      </div>
    </ProtectedRoute>
  );
} 