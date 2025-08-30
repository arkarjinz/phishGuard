"use client"

import React, { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Button } from '@/components/ui/button'
import { 
  Shield, 
  Heart, 
  ArrowRight,
  Crown,
  Sparkles,
  Loader2
} from 'lucide-react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { HaruLoading } from '@/components/haru-loading'
import { AILoading } from '@/components/ai-loading'

const characters = [
  {
    id: 'haru',
    name: 'Haru',
    title: 'Recovery Assistant',
    description: '',
    color: 'from-blue-500/90 to-blue-600/90',
    textColor: 'text-blue-50',
    icon: null,
    route: '/haru',
    position: 'left',
    loadingMessage: 'Haru is waking up...',
    loadingImage: '/images/haruwaking.png'
  },
  {
    id: 'ai-chan',
    name: 'AI',
    title: 'Phishing Detection Expert',
    description: '',
    color: 'from-pink-500/90 to-pink-600/90',
    textColor: 'text-pink-50',
    icon: null,
    route: '/ai-chan',
    position: 'right',
    loadingMessage: 'AI is coming to you...',
    loadingImage: '/images/aiyou.png'
  }
]

export default function GuardiansPage() {
  const router = useRouter()
  const [loadingCharacter, setLoadingCharacter] = useState<string | null>(null)

  const handleCharacterClick = async (character: any) => {
    setLoadingCharacter(character.id)
    
    // Simulate loading time
    await new Promise(resolve => setTimeout(resolve, 2000))
    
    // Add click effect animation
    const button = document.activeElement as HTMLElement
    if (button && button.style) {
      button.style.transform = 'scale(0.95)'
      setTimeout(() => {
        button.style.transform = 'scale(1)'
        setLoadingCharacter(null)
        router.push(character.route)
      }, 150)
    } else {
      setLoadingCharacter(null)
      router.push(character.route)
    }
  }

  return (
    <div className="min-h-screen relative overflow-hidden">
      {/* Background Image */}
      <div 
        className="absolute inset-0 bg-cover bg-center bg-no-repeat"
        style={{ backgroundImage: 'url(/images/AanDH.png)' }}
      />
      
      {/* Subtle dark overlay for better text visibility */}
      <div className="absolute inset-0 bg-black/15" />
      
      {/* Content */}
      <div className="relative z-10 min-h-screen flex flex-col">
        {/* Header */}
        <div className="container mx-auto px-4 py-8">
          <motion.div
            initial={{ opacity: 0, y: -20 }}
            animate={{ opacity: 1, y: 0 }}
            className="text-center mb-8"
          >
            <div className="flex items-center justify-center gap-3 mb-4">
              <div>
                <h1 className="text-5xl font-bold text-white !text-white drop-shadow-[0_2px_4px_rgba(0,0,0,0.8)]">
                  AI Guardians
                </h1>
                <p className="text-white !text-white text-xl drop-shadow-[0_2px_4px_rgba(0,0,0,0.8)] font-medium">
                  Choose your digital protector
                </p>
              </div>
            </div>
          </motion.div>
        </div>

        {/* Character Overlays */}
        <div className="flex-1 flex items-center justify-center px-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-12 max-w-7xl w-full">
            {characters.map((character, index) => (
              <motion.div
                key={character.id}
                initial={{ opacity: 0, y: 20, x: character.position === 'left' ? -50 : 50 }}
                animate={{ opacity: 1, y: 0, x: 0 }}
                transition={{ delay: 0.2 + index * 0.1 }}
                className="flex justify-center"
              >
                <div className="text-center space-y-8 max-w-lg">
                  {/* Character Info */}
                  <div className="space-y-6">
                    {character.icon && (
                      <motion.div 
                        className="flex justify-center"
                        whileHover={{ scale: 1.1, rotate: 5 }}
                        transition={{ type: "spring", stiffness: 300 }}
                      >
                        <div className="w-24 h-24 bg-white/25 backdrop-blur-md rounded-3xl flex items-center justify-center shadow-2xl border-2 border-white/40">
                          <div className="text-white">
                            {character.icon}
                          </div>
                        </div>
                      </motion.div>
                    )}
                    
                    <div className="space-y-3">
                    </div>
                  </div>
                  
                  {/* Button */}
                  <motion.div
                    whileHover={{ scale: 1.05 }}
                    whileTap={{ scale: 0.95 }}
                    className="pt-60"
                  >
                    <Button 
                      onClick={() => handleCharacterClick(character)}
                      disabled={loadingCharacter !== null}
                      className={`w-80 bg-white/30 hover:bg-white/40 backdrop-blur-md border-2 border-white/50 text-white shadow-2xl hover:shadow-3xl transition-all duration-300 h-[70px] text-xl font-semibold`}
                    >
                      <div className="flex items-center gap-4">
                        <Sparkles className="w-7 h-7" />
                        <span className="text-lg">Chat with {character.name}</span>
                        <ArrowRight className="w-7 h-7 group-hover:translate-x-1 transition-transform" />
                      </div>
                    </Button>
                  </motion.div>
                </div>
              </motion.div>
            ))}
          </div>
        </div>

        {/* Footer */}
        <div className="container mx-auto px-4 py-8">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ delay: 0.5 }}
            className="text-center"
          >
            <Button variant="ghost" asChild className="text-white !text-white hover:text-white hover:bg-white/20 text-lg font-medium">
              <Link href="/" className="flex items-center gap-2 mx-auto">
                ← Back to Home
              </Link>
            </Button>
          </motion.div>
        </div>
      </div>

      {/* Loading Components */}
      <AnimatePresence>
        {loadingCharacter === 'haru' && <HaruLoading />}
        {loadingCharacter === 'ai-chan' && <AILoading />}
      </AnimatePresence>
    </div>
  )
} 