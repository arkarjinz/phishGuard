"use client"

import React from 'react'
import { motion } from 'framer-motion'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { 
  AlertTriangle, 
  CheckCircle, 
  Clock, 
  Shield, 
  Copy, 
  Share2, 
  Bookmark,
  ExternalLink,
  Eye,
  Target,
  Zap,
  Brain
} from 'lucide-react'

interface AnalysisCardProps {
  analysis: {
    id?: string
    url?: string
    is_suspicious: boolean
    threat_level: string
    confidence: number
    warnings: string[]
    detection_methods: string[]
    analysis_time: number
    recommendations: string[]
    input_type?: string
    response?: string
    suggestions?: string[]
  }
  type: 'url' | 'smart' | 'enhanced'
  onViewDetails?: () => void
  onShare?: () => void
  onSave?: () => void
}

export function AnalysisCard({ 
  analysis, 
  type, 
  onViewDetails, 
  onShare, 
  onSave 
}: AnalysisCardProps) {
  const getThreatLevelColor = (level: string) => {
    switch (level.toLowerCase()) {
      case 'critical': return 'destructive'
      case 'high': return 'destructive'
      case 'medium': return 'secondary'
      case 'low': return 'default'
      case 'safe': return 'default'
      default: return 'default'
    }
  }

  const getThreatLevelIcon = (level: string) => {
    switch (level.toLowerCase()) {
      case 'critical': return <AlertTriangle className="w-4 h-4" />
      case 'high': return <AlertTriangle className="w-4 h-4" />
      case 'medium': return <Clock className="w-4 h-4" />
      case 'low': return <CheckCircle className="w-4 h-4" />
      case 'safe': return <CheckCircle className="w-4 h-4" />
      default: return <Shield className="w-4 h-4" />
    }
  }

  const getTypeIcon = () => {
    switch (type) {
      case 'url': return <Target className="w-4 h-4" />
      case 'smart': return <Brain className="w-4 h-4" />
      case 'enhanced': return <Zap className="w-4 h-4" />
      default: return <Eye className="w-4 h-4" />
    }
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
    >
      <Card className="shadow-lg border-0 hover:shadow-xl transition-shadow duration-300">
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 bg-gradient-to-br from-primary/20 to-secondary/20 rounded-lg flex items-center justify-center">
                {getTypeIcon()}
              </div>
              <div>
                <CardTitle className="text-lg flex items-center gap-2">
                  {type === 'url' && analysis.url && (
                    <span className="text-sm font-normal text-muted-foreground truncate max-w-[200px]">
                      {analysis.url}
                    </span>
                  )}
                  {type === 'smart' && analysis.input_type && (
                    <span className="text-sm font-normal text-muted-foreground">
                      {analysis.input_type.toUpperCase()}
                    </span>
                  )}
                  {type === 'enhanced' && (
                    <span className="text-sm font-normal text-muted-foreground">
                      Enhanced Analysis
                    </span>
                  )}
                </CardTitle>
                <CardDescription className="flex items-center gap-2">
                  <Badge variant="outline" className="text-xs">
                    {type.toUpperCase()}
                  </Badge>
                  <span className="text-xs text-muted-foreground">
                    {analysis.analysis_time.toFixed(2)}s
                  </span>
                </CardDescription>
              </div>
            </div>
            
            <div className="flex items-center gap-2">
              {getThreatLevelIcon(analysis.threat_level)}
              <Badge variant={getThreatLevelColor(analysis.threat_level) as any}>
                {analysis.threat_level.toUpperCase()}
              </Badge>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {/* Confidence Bar */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Confidence</span>
              <span className="font-medium">{(analysis.confidence * 100).toFixed(1)}%</span>
            </div>
            <div className="w-full bg-muted rounded-full h-2">
              <div 
                className={`h-2 rounded-full transition-all duration-500 ${
                  analysis.confidence > 0.7 ? 'bg-green-500' : 
                  analysis.confidence > 0.4 ? 'bg-yellow-500' : 'bg-red-500'
                }`}
                style={{ width: `${analysis.confidence * 100}%` }}
              />
            </div>
          </div>

          {/* Quick Summary */}
          {type === 'smart' && analysis.response && (
            <div className="p-3 bg-muted/50 rounded-lg">
              <p className="text-sm leading-relaxed">{analysis.response}</p>
            </div>
          )}

          {/* Warnings */}
          {analysis.warnings.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium text-destructive flex items-center gap-2">
                <AlertTriangle className="w-3 h-3" />
                Warnings ({analysis.warnings.length})
              </h4>
              <div className="space-y-1">
                {analysis.warnings.slice(0, 2).map((warning, index) => (
                  <p key={index} className="text-xs text-destructive">
                    • {warning}
                  </p>
                ))}
                {analysis.warnings.length > 2 && (
                  <p className="text-xs text-muted-foreground">
                    +{analysis.warnings.length - 2} more warnings
                  </p>
                )}
              </div>
            </div>
          )}

          {/* Recommendations */}
          {analysis.recommendations.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium text-green-600 flex items-center gap-2">
                <CheckCircle className="w-3 h-3" />
                Recommendations ({analysis.recommendations.length})
              </h4>
              <div className="space-y-1">
                {analysis.recommendations.slice(0, 2).map((rec, index) => (
                  <p key={index} className="text-xs text-green-600">
                    • {rec}
                  </p>
                ))}
                {analysis.recommendations.length > 2 && (
                  <p className="text-xs text-muted-foreground">
                    +{analysis.recommendations.length - 2} more recommendations
                  </p>
                )}
              </div>
            </div>
          )}

          {/* Detection Methods */}
          {analysis.detection_methods.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {analysis.detection_methods.slice(0, 3).map((method, index) => (
                <Badge key={index} variant="outline" className="text-xs">
                  {method}
                </Badge>
              ))}
              {analysis.detection_methods.length > 3 && (
                <Badge variant="outline" className="text-xs">
                  +{analysis.detection_methods.length - 3}
                </Badge>
              )}
            </div>
          )}

          {/* Action Buttons */}
          <div className="flex gap-2 pt-2 border-t">
            {onViewDetails && (
              <Button 
                variant="outline" 
                size="sm" 
                onClick={onViewDetails}
                className="flex-1"
              >
                <Eye className="w-3 h-3 mr-1" />
                View Details
              </Button>
            )}
            
            {analysis.url && (
              <Button 
                variant="outline" 
                size="sm" 
                onClick={() => copyToClipboard(analysis.url!)}
              >
                <Copy className="w-3 h-3" />
              </Button>
            )}
            
            {onShare && (
              <Button 
                variant="outline" 
                size="sm" 
                onClick={onShare}
              >
                <Share2 className="w-3 h-3" />
              </Button>
            )}
            
            {onSave && (
              <Button 
                variant="outline" 
                size="sm" 
                onClick={onSave}
              >
                <Bookmark className="w-3 h-3" />
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
    </motion.div>
  )
} 