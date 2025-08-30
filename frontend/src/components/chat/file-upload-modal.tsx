"use client"

import React, { useState, useRef } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Separator } from '@/components/ui/separator'
import { 
  Upload, 
  File, 
  AlertTriangle, 
  CheckCircle, 
  Clock, 
  Shield,
  X,
  Loader2,
  Download,
  Eye
} from 'lucide-react'

interface FileUploadModalProps {
  isOpen: boolean
  onClose: () => void
  onUpload: (analysisResult: any) => void
  onClear?: () => void
  isLoading?: boolean
}

interface FileAnalysisResult {
  filename: string
  file_size: number
  file_type: string
  analysis: {
    status: string
    is_suspicious: boolean
    confidence: number
    warnings: string[]
    ai_chan_response: string
    using_ollama: boolean
    threat_assessment: {
      risk_level: string
      confidence: number
      risk_factors: string[]
      recommendations: string[]
    }
  }
  virustotal_results: {
    status: string
    is_malicious: boolean
    positives: number
    total: number
    detection_ratio: string
    scan_results: Record<string, any>
  }
  success: boolean
}

export function FileUploadModal({ 
  isOpen, 
  onClose, 
  onUpload, 
  onClear,
  isLoading = false 
}: FileUploadModalProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [dragActive, setDragActive] = useState(false)
  const [analysisResult, setAnalysisResult] = useState<FileAnalysisResult | null>(null)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault()
    e.stopPropagation()
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true)
    } else if (e.type === "dragleave") {
      setDragActive(false)
    }
  }

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setDragActive(false)
    
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setSelectedFile(e.dataTransfer.files[0])
      setError(null)
    }
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0])
      setError(null)
    }
  }

  const handleAnalyze = async () => {
    if (!selectedFile) return

    setIsAnalyzing(true)
    setError(null)
    setAnalysisResult(null)

    try {
      const formData = new FormData()
      formData.append('file', selectedFile)

      // Get auth token
      const token = localStorage.getItem('token')
      
      const response = await fetch('http://localhost:8000/upload/file', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token || ''}`
        },
        body: formData
      })

      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`)
      }

      const result: FileAnalysisResult = await response.json()
      
      if (result.success) {
        setAnalysisResult(result)
        // Call the parent's onUpload with the result
        onUpload(result)
      } else {
        throw new Error('Analysis failed')
      }
    } catch (error) {
      console.error('File analysis error:', error)
      setError(error instanceof Error ? error.message : 'Failed to analyze file')
    } finally {
      setIsAnalyzing(false)
    }
  }

  const handleClear = () => {
    setSelectedFile(null)
    setAnalysisResult(null)
    setError(null)
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
    onClear?.()
  }

  const formatFileSize = (bytes: number) => {
    if (bytes === 0) return '0 Bytes'
    const k = 1024
    const sizes = ['Bytes', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  const getThreatLevelColor = (level: string) => {
    switch (level.toLowerCase()) {
      case 'high': return 'destructive'
      case 'medium': return 'secondary'
      case 'low': return 'default'
      default: return 'default'
    }
  }

  const getThreatLevelIcon = (level: string) => {
    switch (level.toLowerCase()) {
      case 'high': return <AlertTriangle className="w-4 h-4" />
      case 'medium': return <Clock className="w-4 h-4" />
      case 'low': return <CheckCircle className="w-4 h-4" />
      default: return <Shield className="w-4 h-4" />
    }
  }

  if (!isOpen) return null

  return (
    <AnimatePresence>
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        className="fixed inset-0 bg-black/50 backdrop-blur-sm z-50 flex items-center justify-center p-4"
        onClick={onClose}
      >
        <motion.div
          initial={{ scale: 0.95, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          exit={{ scale: 0.95, opacity: 0 }}
          className="w-full max-w-2xl max-h-[90vh] overflow-y-auto"
          onClick={(e) => e.stopPropagation()}
        >
          <Card className="shadow-2xl border-0">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
              <CardTitle className="flex items-center gap-2">
                <File className="w-5 h-5" />
                File Analysis (Beta)
              </CardTitle>
              <Button
                variant="ghost"
                size="sm"
                onClick={onClose}
                className="h-8 w-8 p-0"
              >
                <X className="w-4 h-4" />
              </Button>
            </CardHeader>
            
            <CardContent className="space-y-4">
              {/* File Upload Area */}
              {!analysisResult && (
                <div
                  className={`border-2 border-dashed rounded-lg p-8 text-center transition-colors ${
                    dragActive 
                      ? 'border-primary bg-primary/5' 
                      : 'border-muted-foreground/25 hover:border-primary/50'
                  }`}
                  onDragEnter={handleDrag}
                  onDragLeave={handleDrag}
                  onDragOver={handleDrag}
                  onDrop={handleDrop}
                >
                  <Upload className="w-12 h-12 mx-auto mb-4 text-muted-foreground" />
                  <p className="text-lg font-medium mb-2">
                    {selectedFile ? selectedFile.name : 'Drop your file here'}
                  </p>
                  <p className="text-sm text-muted-foreground mb-4">
                    or click to browse
                  </p>
                  
                  {/* Supported File Types */}
                  <div className="text-xs text-muted-foreground text-left max-w-md mx-auto space-y-2">
                    <p className="font-medium">Supported File Types:</p>
                    <div className="grid grid-cols-1 gap-1">
                      <div><span className="font-medium">🖥️ Executables & Scripts:</span> .exe, .dll, .msi, .bat, .cmd, .ps1, .vbs, .js</div>
                      <div><span className="font-medium">📄 Documents:</span> .pdf, .doc, .docx, .xls, .xlsx, .ppt, .pptx</div>
                      <div><span className="font-medium">📦 Archives:</span> .zip, .rar, .7z, .tar, .gz</div>
                      <div><span className="font-medium">🖼️ Images:</span> .jpg, .jpeg, .png, .gif, .bmp</div>
                      <div><span className="font-medium">📝 Text & Data:</span> .txt, .log, .csv, .json, .xml</div>
                    </div>
                  </div>
                  
                  <Input
                    ref={fileInputRef}
                    type="file"
                    onChange={handleFileSelect}
                    className="hidden"
                    accept="*/*"
                  />
                  
                  <Button
                    variant="outline"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={isAnalyzing}
                  >
                    Choose File
                  </Button>
                </div>
              )}

              {/* Selected File Info */}
              {selectedFile && !analysisResult && (
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-3">
                    <File className="w-8 h-8 text-primary" />
                    <div className="flex-1">
                      <p className="font-medium">{selectedFile.name}</p>
                      <p className="text-sm text-muted-foreground">
                        {formatFileSize(selectedFile.size)} • {selectedFile.type || 'Unknown type'}
                      </p>
                    </div>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={handleClear}
                      disabled={isAnalyzing}
                    >
                      <X className="w-4 h-4" />
                    </Button>
                  </div>
                </div>
              )}

              {/* Error Display */}
              {error && (
                <Alert variant="destructive">
                  <AlertTriangle className="h-4 w-4" />
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}

              {/* Analysis Button */}
              {selectedFile && !analysisResult && (
                <Button
                  onClick={handleAnalyze}
                  disabled={isAnalyzing || isLoading}
                  className="w-full"
                >
                  {isAnalyzing ? (
                    <>
                      <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                      Analyzing File...
                    </>
                  ) : (
                    <>
                      <Eye className="w-4 h-4 mr-2" />
                      Analyze File
                    </>
                  )}
                </Button>
              )}

              {/* Analysis Results */}
              {analysisResult && (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-lg font-semibold">Analysis Results</h3>
                    <Button variant="outline" size="sm" onClick={handleClear}>
                      Analyze Another File
                    </Button>
                  </div>

                  {/* File Info */}
                  <div className="p-4 bg-muted/50 rounded-lg">
                    <div className="flex items-center gap-3">
                      <File className="w-8 h-8 text-primary" />
                      <div>
                        <p className="font-medium">{analysisResult.filename}</p>
                        <p className="text-sm text-muted-foreground">
                          {formatFileSize(analysisResult.file_size)} • {analysisResult.file_type}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Threat Assessment */}
                  <div className="space-y-3">
                    <h4 className="font-semibold">Threat Assessment</h4>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-4 border rounded-lg">
                        <div className="flex items-center gap-2 mb-2">
                          {getThreatLevelIcon(analysisResult.analysis.threat_assessment.risk_level)}
                          <span className="font-medium">AI Analysis</span>
                        </div>
                        <Badge variant={getThreatLevelColor(analysisResult.analysis.threat_assessment.risk_level)}>
                          {analysisResult.analysis.threat_assessment.risk_level.toUpperCase()}
                        </Badge>
                        <p className="text-sm text-muted-foreground mt-1">
                          Confidence: {(analysisResult.analysis.confidence * 100).toFixed(1)}%
                        </p>
                      </div>

                      
                    </div>
                  </div>

                  {/* AI Response */}
                  <div className="p-4 bg-blue-50 border border-blue-200 rounded-lg">
                    <h4 className="font-semibold text-blue-800 mb-2">🤖 AI-chan's Analysis</h4>
                    <p className="text-blue-700 text-sm">{analysisResult.analysis.ai_chan_response}</p>
                  </div>

                  {/* Warnings */}
                  {analysisResult.analysis.warnings.length > 0 && (
                    <div>
                      <h4 className="font-semibold mb-2">Warnings</h4>
                      <div className="space-y-2">
                        {analysisResult.analysis.warnings.map((warning, index) => (
                          <Alert key={index} variant="destructive">
                            <AlertTriangle className="h-4 w-4" />
                            <AlertDescription>{warning}</AlertDescription>
                          </Alert>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Recommendations */}
                  {analysisResult.analysis.threat_assessment.recommendations.length > 0 && (
                    <div>
                      <h4 className="font-semibold mb-2">Recommendations</h4>
                      <div className="space-y-2">
                        {analysisResult.analysis.threat_assessment.recommendations.map((rec, index) => (
                          <div key={index} className="flex items-center gap-2 p-2 bg-green-50 border border-green-200 rounded">
                            <CheckCircle className="w-4 h-4 text-green-600" />
                            <span className="text-sm text-green-800">{rec}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  
                </div>
              )}
            </CardContent>
          </Card>
        </motion.div>
      </motion.div>
    </AnimatePresence>
  )
} 