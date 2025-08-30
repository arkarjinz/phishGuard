"use client"

import React, { useState } from 'react'
import { motion } from 'framer-motion'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { 
  Mail, 
  FileText, 
  Loader2,
  AlertCircle,
  CheckCircle,
  Copy,
  Trash2
} from 'lucide-react'

interface EmailAnalyzerModalProps {
  isOpen: boolean
  onClose: () => void
  onAnalyze: (emailContent: string, emailHeaders: string) => void
  isLoading?: boolean
}

export function EmailAnalyzerModal({ 
  isOpen, 
  onClose, 
  onAnalyze, 
  isLoading = false 
}: EmailAnalyzerModalProps) {
  const [emailContent, setEmailContent] = useState('')
  const [emailHeaders, setEmailHeaders] = useState('')
  const [isProcessing, setIsProcessing] = useState(false)

  const handleAnalyze = async () => {
    if (!emailContent.trim()) return

    setIsProcessing(true)
    try {
      await onAnalyze(emailContent.trim(), emailHeaders.trim())
    } finally {
      setIsProcessing(false)
    }
  }

  const handleClose = () => {
    setEmailContent('')
    setEmailHeaders('')
    setIsProcessing(false)
    onClose()
  }

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setEmailContent(text)
    } catch (error) {
      console.error('Failed to read clipboard:', error)
    }
  }

  const clearContent = () => {
    setEmailContent('')
    setEmailHeaders('')
  }

  const isContentValid = emailContent.trim().length > 0

  return (
    <Dialog open={isOpen} onOpenChange={handleClose}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Mail className="w-5 h-5" />
            Email Analysis
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-6">
          {/* Email Content Section */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <Label htmlFor="email-content" className="text-sm font-medium">
                Email Content
              </Label>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={handlePaste}
                  className="flex items-center gap-2 text-xs h-8"
                >
                  <Copy className="w-3 h-3" />
                  Paste
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={clearContent}
                  className="flex items-center gap-2 text-xs h-8"
                >
                  <Trash2 className="w-3 h-3" />
                  Clear
                </Button>
              </div>
            </div>
            
            <Textarea
              id="email-content"
              placeholder="Paste the email content here... (subject, body, links, etc.)"
              value={emailContent}
              onChange={(e) => setEmailContent(e.target.value)}
              className="min-h-[200px] resize-none font-mono text-sm"
              disabled={isLoading || isProcessing}
            />
            
            {!isContentValid && emailContent.length > 0 && (
              <div className="flex items-center gap-2 p-2 bg-destructive/10 border border-destructive/20 rounded text-sm">
                <AlertCircle className="w-4 h-4 text-destructive" />
                <span className="text-destructive">Please enter email content to analyze</span>
              </div>
            )}
          </div>

          {/* Email Headers Section */}
          <div className="space-y-3">
            <Label htmlFor="email-headers" className="text-sm font-medium">
              Email Headers (Optional)
            </Label>
            <Textarea
              id="email-headers"
              placeholder="Paste email headers here for more detailed analysis... (From, To, Subject, Date, etc.)"
              value={emailHeaders}
              onChange={(e) => setEmailHeaders(e.target.value)}
              className="min-h-[120px] resize-none font-mono text-sm"
              disabled={isLoading || isProcessing}
            />
            <p className="text-xs text-muted-foreground">
              Headers provide additional context for analysis including sender information, routing, and technical details.
            </p>
          </div>

          {/* Analysis Options */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">Analysis Options</Label>
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <CheckCircle className="w-4 h-4 text-green-600" />
                <span>Header Analysis</span>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <CheckCircle className="w-4 h-4 text-green-600" />
                <span>Link Scanning</span>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <CheckCircle className="w-4 h-4 text-green-600" />
                <span>Attachment Check</span>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <CheckCircle className="w-4 h-4 text-green-600" />
                <span>Content Analysis</span>
              </div>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex gap-2 pt-4">
            <Button
              variant="outline"
              onClick={handleClose}
              disabled={isLoading || isProcessing}
              className="flex-1"
            >
              Cancel
            </Button>
            <Button
              onClick={handleAnalyze}
              disabled={!isContentValid || isLoading || isProcessing}
              className="flex-1"
            >
              {(isLoading || isProcessing) ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin mr-2" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Mail className="w-4 h-4 mr-2" />
                  Analyze Email
                </>
              )}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
} 