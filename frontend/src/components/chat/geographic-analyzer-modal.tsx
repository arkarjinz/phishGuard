"use client"

import React, { useState } from 'react'
import { motion } from 'framer-motion'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { 
  MapPin, 
  Globe, 
  Loader2,
  AlertCircle,
  CheckCircle,
  Copy,
  Trash2,
  Network,
  Building2
} from 'lucide-react'

interface GeographicAnalyzerModalProps {
  isOpen: boolean
  onClose: () => void
  onAnalyze: (target: string, targetType: 'ip' | 'domain') => void
  isLoading?: boolean
}

export function GeographicAnalyzerModal({ 
  isOpen, 
  onClose, 
  onAnalyze, 
  isLoading = false 
}: GeographicAnalyzerModalProps) {
  const [target, setTarget] = useState('')
  const [targetType, setTargetType] = useState<'ip' | 'domain'>('ip')
  const [isProcessing, setIsProcessing] = useState(false)

  const handleAnalyze = async () => {
    if (!target.trim()) return

    setIsProcessing(true)
    try {
      await onAnalyze(target.trim(), targetType)
    } finally {
      setIsProcessing(false)
    }
  }

  const handleClose = () => {
    setTarget('')
    setTargetType('ip')
    setIsProcessing(false)
    onClose()
  }

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setTarget(text)
    } catch (error) {
      console.error('Failed to read clipboard:', error)
    }
  }

  const clearTarget = () => {
    setTarget('')
  }

  const isValidIp = (ip: string) => {
    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/
    return ipRegex.test(ip)
  }

  const isValidDomain = (domain: string) => {
    const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/
    return domainRegex.test(domain)
  }

  const isTargetValid = target.trim().length > 0 && 
    (targetType === 'ip' ? isValidIp(target.trim()) : isValidDomain(target.trim()))

  return (
    <Dialog open={isOpen} onOpenChange={handleClose}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <MapPin className="w-5 h-5" />
            Geographic Analysis
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-6">
          {/* Target Type Selection */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">Target Type</Label>
            <div className="flex gap-2">
              <Button
                type="button"
                variant={targetType === 'ip' ? 'default' : 'outline'}
                size="sm"
                onClick={() => setTargetType('ip')}
                className="flex items-center gap-2"
              >
                <Network className="w-4 h-4" />
                IP Address
              </Button>
              <Button
                type="button"
                variant={targetType === 'domain' ? 'default' : 'outline'}
                size="sm"
                onClick={() => setTargetType('domain')}
                className="flex items-center gap-2"
              >
                <Globe className="w-4 h-4" />
                Domain
              </Button>
            </div>
          </div>

          {/* Target Input Section */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <Label htmlFor="target-input" className="text-sm font-medium">
                {targetType === 'ip' ? 'IP Address' : 'Domain'} to Analyze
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
                  onClick={clearTarget}
                  className="flex items-center gap-2 text-xs h-8"
                >
                  <Trash2 className="w-3 h-3" />
                  Clear
                </Button>
              </div>
            </div>
            
            <Input
              id="target-input"
              type="text"
              placeholder={targetType === 'ip' ? '192.168.1.1' : 'example.com'}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="font-mono text-sm"
              disabled={isLoading || isProcessing}
            />
            
            {target.length > 0 && !isTargetValid && (
              <div className="flex items-center gap-2 p-2 bg-destructive/10 border border-destructive/20 rounded text-sm">
                <AlertCircle className="w-4 h-4 text-destructive" />
                <span className="text-destructive">
                  Please enter a valid {targetType === 'ip' ? 'IP address' : 'domain'}
                </span>
              </div>
            )}
          </div>

          {/* Analysis Features */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">Analysis Features</Label>
            <div className="space-y-2 text-sm">
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <MapPin className="w-4 h-4 text-blue-600" />
                <span>Geographic Location</span>
                <Badge variant="secondary" className="ml-auto">Country/City</Badge>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <Building2 className="w-4 h-4 text-green-600" />
                <span>ISP/Organization</span>
              </div>
              <div className="flex items-center gap-2 p-3 border rounded-lg bg-muted/50">
                <Network className="w-4 h-4 text-orange-600" />
                <span>Network Information</span>
              </div>
            </div>
          </div>

          {/* What We Analyze */}
          <div className="space-y-3">
            <Label className="text-sm font-medium">What We Analyze</Label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>Country/Region</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>City/Location</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>ISP Provider</span>
              </div>
              <div className="flex items-center gap-2 p-2 border rounded bg-muted/30">
                <CheckCircle className="w-3 h-3 text-green-600" />
                <span>Threat Intel</span>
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
              disabled={!isTargetValid || isLoading || isProcessing}
              className="flex-1"
            >
              {(isLoading || isProcessing) ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin mr-2" />
                  Analyzing...
                </>
              ) : (
                <>
                  <MapPin className="w-4 h-4 mr-2" />
                  Analyze Location
                </>
              )}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
} 