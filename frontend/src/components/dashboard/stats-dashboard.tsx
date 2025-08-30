"use client"

import React from 'react'
import { motion } from 'framer-motion'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Progress } from '@/components/ui/progress'
import { 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  Target, 
  TrendingUp, 
  Clock, 
  Zap,
  Activity,
  BarChart3,
  Users,
  Globe,
  Database,
  Cpu,
  Brain
} from 'lucide-react'

interface StatCardProps {
  title: string
  value: string | number
  description?: string
  icon: React.ReactNode
  trend?: string
  variant?: 'default' | 'success' | 'warning' | 'destructive'
  className?: string
}

function StatCard({ 
  title, 
  value, 
  description, 
  icon, 
  trend, 
  variant = 'default',
  className = "" 
}: StatCardProps) {
  const getVariantColors = () => {
    switch (variant) {
      case 'success': return 'text-green-600 bg-green-50 border-green-200'
      case 'warning': return 'text-yellow-600 bg-yellow-50 border-yellow-200'
      case 'destructive': return 'text-red-600 bg-red-50 border-red-200'
      default: return 'text-blue-600 bg-blue-50 border-blue-200'
    }
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
    >
      <Card className={`shadow-sm border-0 hover:shadow-md transition-shadow duration-300 ${className}`}>
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div className="flex-1">
              <div className="flex items-center gap-2 mb-2">
                <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${getVariantColors()}`}>
                  {icon}
                </div>
                {trend && (
                  <Badge variant="outline" className="text-xs">
                    {trend}
                  </Badge>
                )}
              </div>
              <h3 className="text-2xl font-bold mb-1">{value}</h3>
              <p className="text-sm text-muted-foreground">{title}</p>
              {description && (
                <p className="text-xs text-muted-foreground mt-1">{description}</p>
              )}
            </div>
          </div>
        </CardContent>
      </Card>
    </motion.div>
  )
}

interface StatsDashboardProps {
  stats: {
    totalAnalyses: number
    suspiciousCount: number
    safeCount: number
    averageConfidence: number
    totalUsers?: number
    activeSessions?: number
    aiEnhancedAnalyses?: number
    responseTime?: number
  }
  className?: string
}

export function StatsDashboard({ stats, className = "" }: StatsDashboardProps) {
  const suspiciousPercentage = stats.totalAnalyses > 0 ? (stats.suspiciousCount / stats.totalAnalyses) * 100 : 0
  const safePercentage = stats.totalAnalyses > 0 ? (stats.safeCount / stats.totalAnalyses) * 100 : 0

  return (
    <div className={`space-y-6 ${className}`}>
      {/* Main Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Analyses"
          value={stats.totalAnalyses.toLocaleString()}
          description="All time security scans"
          icon={<Shield className="w-4 h-4" />}
          trend="+12%"
          variant="default"
        />
        
        <StatCard
          title="Suspicious Detected"
          value={stats.suspiciousCount.toLocaleString()}
          description="Threats identified"
          icon={<AlertTriangle className="w-4 h-4" />}
          variant="destructive"
        />
        
        <StatCard
          title="Safe Content"
          value={stats.safeCount.toLocaleString()}
          description="Verified safe"
          icon={<CheckCircle className="w-4 h-4" />}
          variant="success"
        />
        
        <StatCard
          title="Avg Confidence"
          value={`${stats.averageConfidence.toFixed(1)}%`}
          description="Analysis accuracy"
          icon={<Target className="w-4 h-4" />}
          variant="default"
        />
      </div>

      {/* Additional Stats */}
      {(stats.totalUsers || stats.activeSessions || stats.aiEnhancedAnalyses || stats.responseTime) && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {stats.totalUsers && (
            <StatCard
              title="Active Users"
              value={stats.totalUsers.toLocaleString()}
              description="Currently online"
              icon={<Users className="w-4 h-4" />}
              variant="default"
            />
          )}
          
          {stats.activeSessions && (
            <StatCard
              title="Active Sessions"
              value={stats.activeSessions.toLocaleString()}
              description="Ongoing analyses"
              icon={<Activity className="w-4 h-4" />}
              variant="warning"
            />
          )}
          
          {stats.aiEnhancedAnalyses && (
            <StatCard
              title="AI Enhanced"
              value={stats.aiEnhancedAnalyses.toLocaleString()}
              description="Ollama-powered scans"
              icon={<Brain className="w-4 h-4" />}
              variant="default"
            />
          )}
          
          {stats.responseTime && (
            <StatCard
              title="Avg Response"
              value={`${stats.responseTime}ms`}
              description="Analysis speed"
              icon={<Zap className="w-4 h-4" />}
              variant="success"
            />
          )}
        </div>
      )}

      {/* Threat Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="shadow-sm border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <BarChart3 className="w-5 h-5" />
              Threat Distribution
            </CardTitle>
            <CardDescription>
              Breakdown of analysis results
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 bg-red-500 rounded-full"></div>
                  <span className="text-sm">Suspicious</span>
                </div>
                <span className="text-sm font-medium">{suspiciousPercentage.toFixed(1)}%</span>
              </div>
              <Progress value={suspiciousPercentage} className="h-2" />
              
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 bg-green-500 rounded-full"></div>
                  <span className="text-sm">Safe</span>
                </div>
                <span className="text-sm font-medium">{safePercentage.toFixed(1)}%</span>
              </div>
              <Progress value={safePercentage} className="h-2" />
            </div>
          </CardContent>
        </Card>

        {/* System Status */}
        <Card className="shadow-sm border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="w-5 h-5" />
              System Status
            </CardTitle>
            <CardDescription>
              Current system performance
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 bg-green-500 rounded-full"></div>
                  <span className="text-sm">AI-chan Service</span>
                </div>
                <Badge variant="default" className="text-xs">Online</Badge>
              </div>
              
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 bg-green-500 rounded-full"></div>
                  <span className="text-sm">Haru Service</span>
                </div>
                <Badge variant="default" className="text-xs">Online</Badge>
              </div>
              
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 bg-green-500 rounded-full"></div>
                  <span className="text-sm">Ollama AI</span>
                </div>
                <Badge variant="default" className="text-xs">Enhanced</Badge>
              </div>
              
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 bg-green-500 rounded-full"></div>
                  <span className="text-sm">Database</span>
                </div>
                <Badge variant="default" className="text-xs">Connected</Badge>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Recent Activity */}
      <Card className="shadow-sm border-0">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Clock className="w-5 h-5" />
            Recent Activity
          </CardTitle>
          <CardDescription>
            Latest security analyses and activities
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            <div className="flex items-center gap-3 p-3 bg-muted/50 rounded-lg">
              <div className="w-8 h-8 bg-red-100 rounded-full flex items-center justify-center">
                <AlertTriangle className="w-4 h-4 text-red-600" />
              </div>
              <div className="flex-1">
                <p className="text-sm font-medium">Suspicious URL detected</p>
                <p className="text-xs text-muted-foreground">https://suspicious-site.com</p>
              </div>
              <span className="text-xs text-muted-foreground">2 min ago</span>
            </div>
            
            <div className="flex items-center gap-3 p-3 bg-muted/50 rounded-lg">
              <div className="w-8 h-8 bg-green-100 rounded-full flex items-center justify-center">
                <CheckCircle className="w-4 h-4 text-green-600" />
              </div>
              <div className="flex-1">
                <p className="text-sm font-medium">Safe email verified</p>
                <p className="text-xs text-muted-foreground">legitimate@company.com</p>
              </div>
              <span className="text-xs text-muted-foreground">5 min ago</span>
            </div>
            
            <div className="flex items-center gap-3 p-3 bg-muted/50 rounded-lg">
              <div className="w-8 h-8 bg-blue-100 rounded-full flex items-center justify-center">
                <Brain className="w-4 h-4 text-blue-600" />
              </div>
              <div className="flex-1">
                <p className="text-sm font-medium">AI-enhanced analysis completed</p>
                <p className="text-xs text-muted-foreground">Image analysis with Ollama</p>
              </div>
              <span className="text-xs text-muted-foreground">8 min ago</span>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  )
} 