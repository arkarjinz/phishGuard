'use client';

import React, { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { useRouter } from 'next/navigation';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  XCircle, 
  Clock, 
  Zap,
  Lightbulb,
  LogOut,
  User,
  ExternalLink,
  Copy,
  Bookmark,
  Flag,
  Eye,
  FileText,
  Heart,
  Sparkles,
  Brain,
  Target,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Mail,
  Globe,
  Lock,
  Key,
  Smartphone,
  Wifi,
  Server,
  Bot,
  Camera,
  MapPin,
  BarChart,
  TrendingUp,
  Users,
  Activity,
  Database,
  Cpu,
  Palette,
  MessageCircle,
  History,
  Settings,
  Plus,
  DollarSign,
  ShoppingCart
} from 'lucide-react';
import { useAuth } from '@/lib/auth-context';
import { ProtectedRoute } from '@/components/auth/protected-route';
import { DarkModeToggle } from '@/components/dark-mode-toggle';

interface PhishingLink {
  id: string;
  url: string;
  threatLevel: 'high' | 'medium' | 'low';
  description: string;
  detectedDate: string;
  category: string;
}

interface DidYouKnow {
  id: string;
  fact: string;
  category: string;
  icon: React.ReactNode;
}

interface SecurityCard {
  id: string;
  title: string;
  description: string;
  icon: React.ReactNode;
  category: string;
  tips: string[];
}

export default function DashboardPage() {
  const [currentCardIndex, setCurrentCardIndex] = useState(0);
  const router = useRouter();
  const { user, logout } = useAuth();

  // Top 10 Phishing Links (mock data)
  const topPhishingLinks: PhishingLink[] = [
    {
      id: '1',
      url: 'http://182.118.241.71:36375/bin.sh',
      threatLevel: 'high',
      description: 'Suspicious IP-based URL with potential malware',
      detectedDate: '2024-01-15',
      category: 'Malware Distribution'
    },
    {
      id: '2',
      url: 'https://paypal-secure-verify.com',
      threatLevel: 'high',
      description: 'Fake PayPal verification site',
      detectedDate: '2024-01-14',
      category: 'Credential Harvesting'
    },
    {
      id: '3',
      url: 'http://amazon-account-update.net',
      threatLevel: 'high',
      description: 'Fake Amazon account update page',
      detectedDate: '2024-01-13',
      category: 'Credential Harvesting'
    },
    {
      id: '4',
      url: 'https://microsoft-security-alert.com',
      threatLevel: 'medium',
      description: 'Fake Microsoft security alert',
      detectedDate: '2024-01-12',
      category: 'Social Engineering'
    },
    {
      id: '5',
      url: 'http://bank-login-verify.org',
      threatLevel: 'high',
      description: 'Fake banking login page',
      detectedDate: '2024-01-11',
      category: 'Financial Fraud'
        },
    {
      id: '6',
      url: 'https://netflix-payment-update.com',
      threatLevel: 'medium',
      description: 'Fake Netflix payment update',
      detectedDate: '2024-01-10',
      category: 'Subscription Fraud'
    },
    {
      id: '7',
      url: 'http://google-drive-share.net',
      threatLevel: 'medium',
      description: 'Fake Google Drive sharing link',
      detectedDate: '2024-01-09',
      category: 'Data Theft'
    },
    {
      id: '8',
      url: 'https://apple-id-verify.com',
      threatLevel: 'high',
      description: 'Fake Apple ID verification',
      detectedDate: '2024-01-08',
      category: 'Credential Harvesting'
    },
    {
      id: '9',
      url: 'http://linkedin-connection.net',
      threatLevel: 'low',
      description: 'Suspicious LinkedIn connection request',
      detectedDate: '2024-01-07',
      category: 'Social Engineering'
    },
    {
      id: '10',
      url: 'https://dropbox-file-share.org',
      threatLevel: 'medium',
      description: 'Fake Dropbox file sharing',
      detectedDate: '2024-01-06',
      category: 'Data Theft'
    }
  ];

  // Did You Know Facts
  const didYouKnowFacts: DidYouKnow[] = [
    {
      id: '1',
      fact: '96% of phishing attacks are delivered via email',
      category: 'Email Security',
      icon: <Mail className="w-5 h-5" />
    },
    {
      id: '2',
      fact: 'Phishing attacks increased by 600% during the COVID-19 pandemic',
      category: 'Trends',
      icon: <TrendingUp className="w-5 h-5" />
    },
    {
      id: '3',
      fact: 'The average cost of a phishing attack is $1.6 million',
      category: 'Financial Impact',
      icon: <DollarSign className="w-5 h-5" />
    },
    {
      id: '4',
      fact: '75% of organizations worldwide experienced a phishing attack in 2023',
      category: 'Statistics',
      icon: <BarChart className="w-5 h-5" />
    },
    {
      id: '5',
      fact: 'Spear phishing attacks have a 45% success rate',
      category: 'Targeted Attacks',
      icon: <Target className="w-5 h-5" />
    }
  ];

  // Security Education Cards
  const securityCards: SecurityCard[] = [
    {
      id: '1',
      title: 'Email Security',
      description: 'Learn how to identify and avoid phishing emails',
      icon: <Mail className="w-8 h-8" />,
      category: 'Communication',
      tips: [
        'Check sender email addresses carefully',
        'Look for urgent or threatening language',
        'Never click suspicious links',
        'Verify requests through official channels'
           ]
        },
        {
      id: '2',
      title: 'Password Security',
      description: 'Create strong passwords and protect your accounts',
      icon: <Lock className="w-8 h-8" />,
      category: 'Authentication',
      tips: [
        'Use unique passwords for each account',
        'Enable two-factor authentication',
        'Use a password manager',
        'Never share passwords via email'
      ]
    },
    {
      id: '3',
      title: 'Mobile Security',
      description: 'Keep your mobile devices secure',
      icon: <Smartphone className="w-8 h-8" />,
      category: 'Device Security',
      tips: [
        'Keep apps and OS updated',
        'Use biometric authentication',
        'Be careful with public WiFi',
        'Install apps only from official stores'
      ]
    },
    {
      id: '4',
      title: 'Social Media Safety',
      description: 'Protect yourself on social media platforms',
      icon: <Users className="w-8 h-8" />,
      category: 'Social',
      tips: [
        'Review privacy settings regularly',
        'Be cautious with friend requests',
        'Don\'t overshare personal information',
        'Report suspicious accounts'
      ]
    },
    {
      id: '5',
      title: 'Online Shopping',
      description: 'Shop safely online and avoid scams',
      icon: <ShoppingCart className="w-8 h-8" />,
      category: 'E-commerce',
      tips: [
        'Use secure payment methods',
        'Check website security (HTTPS)',
        'Read reviews and ratings',
        'Be wary of too-good-to-be-true deals'
      ]
    }
  ];

  const nextCard = () => {
    setCurrentCardIndex((prev) => (prev + 1) % securityCards.length);
  };

  const prevCard = () => {
    setCurrentCardIndex((prev) => (prev - 1 + securityCards.length) % securityCards.length);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  const getThreatLevelColor = (level: string) => {
    switch (level) {
      case 'high': return 'destructive';
      case 'medium': return 'secondary';
      case 'low': return 'default';
      default: return 'default';
    }
  };

  return (
    <ProtectedRoute>
      <div className="min-h-screen bg-gradient-to-br from-background via-card to-muted/20">
        {/* Header */}
        <div className="bg-card/80 backdrop-blur-sm border-b sticky top-0 z-50">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div className="flex items-center justify-between h-16">
              <div className="flex items-center gap-4">
                <Shield className="w-8 h-8 text-primary" />
                <h1 className="text-xl font-bold text-foreground">PhishGuard Dashboard</h1>
                </div>
              
              <div className="flex items-center gap-4">
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <User className="w-4 h-4" />
                  <span>{user?.userName || 'User'}</span>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => router.push('/ai-chan')}
                  className="flex items-center gap-2"
                >
                  <Sparkles className="w-4 h-4" />
                  AI-chan
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => router.push('/haru')}
                  className="flex items-center gap-2"
                >
                  <Heart className="w-4 h-4" />
                  Haru
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={logout}
                  className="flex items-center gap-2"
                >
                  <LogOut className="w-4 h-4" />
                  Logout
                </Button>
                <DarkModeToggle />
              </div>
            </div>
          </div>
        </div>

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
            
            {/* Top 10 Phishing Links */}
            <div className="lg:col-span-2">
              <Card className="h-full">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5 text-red-500" />
                    Top 10 Phishing Links
                  </CardTitle>
                  <CardDescription>
                    Recently detected and blocked phishing attempts
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {topPhishingLinks.map((link, index) => (
          <motion.div
                        key={link.id}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: index * 0.1 }}
                        className="flex items-center justify-between p-3 border rounded-lg hover:bg-muted/50 transition-colors"
                      >
                        <div className="flex items-center gap-3">
                          <div className="flex items-center justify-center w-8 h-8 bg-muted rounded-full text-sm font-semibold">
                            {index + 1}
                    </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant={getThreatLevelColor(link.threatLevel)}>
                                {link.threatLevel.toUpperCase()}
                              </Badge>
                              <Badge variant="outline">{link.category}</Badge>
                    </div>
                            <p className="text-sm font-mono text-muted-foreground truncate">
                              {link.url}
                            </p>
                            <p className="text-xs text-gray-500 mt-1">
                              {link.description}
                      </p>
                    </div>
                    </div>
                        <div className="flex items-center gap-2">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => copyToClipboard(link.url)}
                            className="h-8 w-8 p-0"
                          >
                            <Copy className="w-4 h-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => router.push(`/ai-chan?url=${encodeURIComponent(link.url)}`)}
                            className="h-8 w-8 p-0"
                          >
                            <ExternalLink className="w-4 h-4" />
                          </Button>
                  </div>
                      </motion.div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Right Sidebar */}
            <div className="space-y-6">
              
              {/* Did You Know */}
              <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                    <Lightbulb className="w-5 h-5 text-yellow-500" />
                    Did You Know?
                </CardTitle>
              </CardHeader>
              <CardContent>
                  <div className="space-y-4">
                    {didYouKnowFacts.map((fact, index) => (
                  <motion.div
                        key={fact.id}
                        initial={{ opacity: 0, x: 20 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ delay: index * 0.2 }}
                        className="flex items-start gap-3 p-3 bg-primary/10 rounded-lg"
                      >
                        <div className="flex items-center justify-center w-8 h-8 bg-primary/20 rounded-full text-primary">
                          {fact.icon}
                        </div>
                        <div>
                          <p className="text-sm font-medium text-gray-900 mb-1">
                            {fact.fact}
                          </p>
                          <Badge variant="outline" className="text-xs">
                            {fact.category}
                          </Badge>
                        </div>
                      </motion.div>
                        ))}
                      </div>
                </CardContent>
              </Card>

              {/* Security Education Carousel */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Shield className="w-5 h-5 text-green-500" />
                    Security Education
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="relative">
                  <motion.div
                      key={currentCardIndex}
                      initial={{ opacity: 0, x: 50 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={{ opacity: 0, x: -50 }}
                      transition={{ duration: 0.3 }}
                      className="p-4 bg-gradient-to-br from-primary/5 to-secondary/5 rounded-lg border"
                  >
                      <div className="flex items-center gap-3 mb-4">
                        <div className="flex items-center justify-center w-12 h-12 bg-primary/20 rounded-full text-primary">
                          {securityCards[currentCardIndex].icon}
                        </div>
                        <div>
                          <h3 className="font-semibold text-gray-900">
                            {securityCards[currentCardIndex].title}
                          </h3>
                          <p className="text-sm text-muted-foreground">
                            {securityCards[currentCardIndex].description}
                          </p>
                        </div>
                      </div>
                      
                      <div className="space-y-2">
                        <h4 className="text-sm font-medium text-foreground">Key Tips:</h4>
                        <ul className="mt-3 space-y-1">
                          {securityCards[currentCardIndex].tips.map((tip, index) => (
                            <li key={index} className="text-sm text-muted-foreground flex items-start gap-2">
                              <CheckCircle className="w-4 h-4 text-green-500 mt-0.5 flex-shrink-0" />
                              {tip}
                            </li>
                        ))}
                        </ul>
                      </div>
          </motion.div>

                    {/* Carousel Navigation */}
                    <div className="flex items-center justify-between mt-4">
                      <Button 
                        variant="outline"
                        size="sm"
                        onClick={prevCard}
                        className="h-8 w-8 p-0"
                      >
                        <ChevronLeft className="w-4 h-4" />
                      </Button>
                      
                      <div className="flex gap-1">
                        {securityCards.map((_, index) => (
                          <button
                            key={index}
                            onClick={() => setCurrentCardIndex(index)}
                            className={`w-2 h-2 rounded-full transition-colors ${
                              index === currentCardIndex ? 'bg-blue-600' : 'bg-gray-300'
                            }`}
                          />
                        ))}
                  </div>

                      <Button 
                        variant="outline" 
                        size="sm"
                        onClick={nextCard}
                        className="h-8 w-8 p-0"
                      >
                        <ChevronRight className="w-4 h-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
                  </div>
        </div>
      </div>
    </ProtectedRoute>
  );
} 