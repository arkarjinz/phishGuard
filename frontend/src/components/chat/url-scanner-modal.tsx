"use client"

import React, { useState } from 'react'
import { motion } from 'framer-motion'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { 
  Shield, 
  Globe, 
  Loader2,
  AlertCircle,
  CheckCircle,
  Copy,
  Trash2,
  ExternalLink,
  AlertTriangle
} from 'lucide-react'

interface UrlScannerModalProps {
  isOpen: boolean
  onClose: () => void
  onScan: (url: string) => void
  isLoading?: boolean
}

export function UrlScannerModal({ 
  isOpen, 
  onClose, 
  onScan, 
  isLoading = false 
}: UrlScannerModalProps) {
  const [url, setUrl] = useState('')
  const [isProcessing, setIsProcessing] = useState(false)

  const handleScan = async () => {
    if (!url.trim()) return

    setIsProcessing(true)
    try {
      await onScan(url.trim())
    } finally {
      setIsProcessing(false)
    }
  }

  const handleClose = () => {
    setUrl('')
    setIsProcessing(false)
    onClose()
  }

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setUrl(text)
    } catch (error) {
      console.error('Failed to read clipboard:', error)
    }
  }

  const clearUrl = () => {
    setUrl('')
  }

  const isValidUrl = (url: string) => {
    try {
      new URL(url)
      return true
    } catch {
      return false
    }
  }

  const isUrlValid = url.trim().length > 0 && isValidUrl(url.trim())

  return (
    <Dialog open={isOpen} onOpenChange={handleClose}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Shield className="w-5 h-5" />
            URL Security Scan
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-6">
          {/* URL Input Section */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <Label htmlFor="url-input" className="text-sm font-medium">
                URL to Scan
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
                  onClick={clearUrl}
                  className="flex items-center gap-2 text-xs h-8"
                >
                  <Trash2 className="w-3 h-3" />
                  Clear
                </Button>
              </div>
            </div>
            
            <Input
              id="url-input"
              type="url"
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="font-mono text-sm"
              disabled={isLoading || isProcessing}
            />
            
            {url.length > 0 && !isUrlValid && (
              <div className="flex items-center gap-2 p-2 bg-destructive/10 border border-destructive/20 rounded text-sm">
                <AlertCircle className="w-4 h-4 text-destructive" />
                <span className="text-destructive">Please enter a valid URL</span>
              </div>
            )}
          </div>

          {/* Scan Information */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">Scan Information</Label>
            <div className="space-y-2 text-sm">
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <Shield className="w-4 h-4 text-blue-600" />
                <span>VirusTotal Integration</span>
                <Badge variant="secondary" className="ml-auto">Premium</Badge>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <Globe className="w-4 h-4 text-green-600" />
                <span>Real-time Threat Detection</span>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <AlertTriangle className="w-4 h-4 text-orange-600" />
                <span>Reputation Analysis</span>
              </div>
            </div>
          </div>

          {/* What We Check */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">What We Check</Label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>Malware Detection</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>Phishing Detection</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>Domain Reputation</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>SSL Certificate</span>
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
              onClick={handleScan}
              disabled={!isUrlValid || isLoading || isProcessing}
              className="flex-1"
            >
              {(isLoading || isProcessing) ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin mr-2" />
                  Scanning...
                </>
              ) : (
                <>
                  <Shield className="w-4 h-4 mr-2" />
                  Scan URL
                </>
              )}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
} 