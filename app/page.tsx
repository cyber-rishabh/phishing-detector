'use client';

import { useState } from 'react';
import { motion } from 'framer-motion';
import { 
  Shield, 
  Zap, 
  Globe, 
  Lock, 
  Search, 
  AlertTriangle, 
  CheckCircle, 
  Clock,
  BarChart3,
  Users,
  Target,
  Eye
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import URLAnalysisForm from '@/components/URLAnalysisForm';
import AnalysisResult from '@/components/AnalysisResult';
import StatsSection from '@/components/StatsSection';
import FeaturesSection from '@/components/FeaturesSection';

export default function Home() {
  const [analysisResult, setAnalysisResult] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  const handleAnalysis = async (url: string) => {
    setIsAnalyzing(true);
    try {
      const response = await fetch('/api/phishing/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          url,
          user_id: null,
          context: { source: 'web' }
        }),
      });

      if (!response.ok) {
        throw new Error('Analysis failed');
      }

      const result = await response.json();
      setAnalysisResult(result);
      toast.success('URL analyzed successfully!');
    } catch (error) {
      console.error('Analysis error:', error);
      toast.error('Failed to analyze URL. Please try again.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleAnalyzeAnother = () => {
    setAnalysisResult(null);
    // Scroll to the URL input form
    const formSection = document.getElementById('url-analysis-section');
    if (formSection) {
      formSection.scrollIntoView({ behavior: 'smooth' });
    }
  };

  const handleViewDetailedReport = () => {
    // Toggle detailed report view
    // This will be handled in the AnalysisResult component
  };

  return (
    <div className="min-h-screen">
      {/* Hero Section */}
      <section className="relative overflow-hidden bg-gradient-to-br from-primary-900 via-primary-800 to-purple-900 text-white">
        <div className="absolute inset-0 bg-black/20"></div>
        <div className="relative z-10 container mx-auto px-4 py-20 lg:py-32">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8 }}
            className="text-center max-w-4xl mx-auto"
          >
            <motion.div
              initial={{ scale: 0.8 }}
              animate={{ scale: 1 }}
              transition={{ duration: 0.6, delay: 0.2 }}
              className="inline-flex items-center gap-2 bg-white/10 backdrop-blur-sm border border-white/20 rounded-full px-6 py-2 mb-8"
            >
              <Shield className="w-5 h-5 text-primary-200" />
              <span className="text-primary-100 font-medium">AI-Powered Security</span>
            </motion.div>
            
            <h1 className="text-5xl lg:text-7xl font-bold mb-6 leading-tight">
              <span className="gradient-text">PhishDet</span>
              <br />
              <span className="text-4xl lg:text-5xl text-white/90">
                Advanced Phishing Detection
              </span>
            </h1>
            
            <p className="text-xl lg:text-2xl text-primary-100 mb-12 max-w-3xl mx-auto leading-relaxed">
              Protect yourself from sophisticated phishing attacks with our cutting-edge AI technology. 
              Real-time analysis, instant results, and comprehensive threat detection.
            </p>

            <motion.div
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.8, delay: 0.4 }}
              className="flex flex-col sm:flex-row gap-4 justify-center items-center"
            >
              <button className="btn-primary text-lg px-8 py-4">
                <Zap className="w-5 h-5 mr-2" />
                Get Started Free
              </button>
              <button className="btn-secondary text-lg px-8 py-4">
                <Eye className="w-5 h-5 mr-2" />
                Watch Demo
              </button>
            </motion.div>
          </motion.div>
        </div>

        {/* Floating Elements */}
        <motion.div
          animate={{ y: [0, -10, 0] }}
          transition={{ duration: 4, repeat: Infinity, ease: "easeInOut" }}
          className="absolute top-20 left-10 text-primary-300/30"
        >
          <Shield className="w-16 h-16" />
        </motion.div>
        <motion.div
          animate={{ y: [0, 10, 0] }}
          transition={{ duration: 5, repeat: Infinity, ease: "easeInOut", delay: 1 }}
          className="absolute top-40 right-20 text-purple-300/30"
        >
          <Globe className="w-12 h-12" />
        </motion.div>
        <motion.div
          animate={{ y: [0, -15, 0] }}
          transition={{ duration: 6, repeat: Infinity, ease: "easeInOut", delay: 2 }}
          className="absolute bottom-20 left-1/4 text-primary-200/30"
        >
          <Lock className="w-14 h-14" />
        </motion.div>
      </section>

      {/* URL Analysis Section */}
      <section id="url-analysis-section" className="py-20 bg-white/50 backdrop-blur-sm">
        <div className="container mx-auto px-4">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            whileInView={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
            viewport={{ once: true }}
            className="text-center mb-16"
          >
            <h2 className="text-4xl lg:text-5xl font-bold mb-6 gradient-text">
              Analyze Any URL Instantly
            </h2>
            <p className="text-xl text-dark-600 max-w-2xl mx-auto">
              Our advanced AI analyzes URLs in real-time to detect phishing attempts, 
              suspicious patterns, and security threats.
            </p>
          </motion.div>

          <div className="max-w-4xl mx-auto">
            <URLAnalysisForm onAnalyze={handleAnalysis} isAnalyzing={isAnalyzing} />
            
            {analysisResult && (
              <motion.div
                initial={{ opacity: 0, scale: 0.95 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.5 }}
                className="mt-8"
              >
                <AnalysisResult 
                  result={analysisResult} 
                  onAnalyzeAnother={handleAnalyzeAnother}
                  onViewDetailedReport={handleViewDetailedReport}
                />
              </motion.div>
            )}
          </div>
        </div>
      </section>

      {/* Features Section */}
      <FeaturesSection />

      {/* Stats Section */}
      <StatsSection />
    </div>
  );
}
