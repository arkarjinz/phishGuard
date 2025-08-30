"use client"

import React from 'react'
import { motion } from 'framer-motion'
import Image from 'next/image'

export const HaruLoading = () => {
  return (
    <div className="fixed inset-0 bg-black/50 backdrop-blur-sm z-50 flex items-center justify-center">
      <motion.div
        initial={{ opacity: 0, scale: 0.8 }}
        animate={{ opacity: 1, scale: 1 }}
        exit={{ opacity: 0, scale: 0.8 }}
        className="bg-white/20 backdrop-blur-md rounded-3xl p-8 border-2 border-white/30 shadow-2xl"
      >
        <div className="text-center space-y-6">
          <motion.div
            animate={{ 
              scale: [1, 1.1, 1],
              rotate: [0, 5, -5, 0]
            }}
            transition={{ 
              duration: 2, 
              repeat: Infinity,
              ease: "easeInOut"
            }}
            className="w-32 h-32 mx-auto relative"
          >
            <Image
              src="/images/haruwaking.png"
              alt="Haru is waking up"
              fill
              className="object-contain"
            />
          </motion.div>
          <motion.h2
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.5 }}
            className="text-3xl font-bold text-white drop-shadow-lg"
          >
            Haru is waking up...
          </motion.h2>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ delay: 1 }}
            className="flex justify-center"
          >
            <div className="w-8 h-8 border-4 border-white/30 border-t-white rounded-full animate-spin"></div>
          </motion.div>
        </div>
      </motion.div>
    </div>
  )
} 