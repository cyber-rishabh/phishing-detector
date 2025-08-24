'use client';

import { useState } from 'react';
import { motion } from 'framer-motion';
import { Search, AlertCircle, Globe, Shield } from 'lucide-react';

interface URLAnalysisFormProps {
  onAnalyze: (url: string) => void;
  isAnalyzing: boolean;
}

export default function URLAnalysisForm({ onAnalyze, isAnalyzing }: URLAnalysisFormProps) {
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');

  const validateURL = (url: string) => {
    try {
      new URL(url);
      return true;
    } catch {
      return false;
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (!url.trim()) {
      setError('Please enter a URL to analyze');
      return;
    }

    if (!validateURL(url)) {
      setError('Please enter a valid URL (e.g., https://example.com)');
      return;
    }

    onAnalyze(url.trim());
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6 }}
      className="glass-effect rounded-2xl p-8 shadow-2xl"
    >
      <div className="text-center mb-8">
        <div className="inline-flex items-center justify-center w-16 h-16 bg-primary-100 rounded-full mb-4">
          <Search className="w-8 h-8 text-primary-600" />
        </div>
        <h3 className="text-2xl font-bold text-dark-900 mb-2">
          Enter URL to Analyze
        </h3>
        <p className="text-dark-600">
          Our AI will scan the URL for phishing indicators and security threats
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6">
        <div>
          <div className="relative">
            <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
              <Globe className="h-5 w-5 text-dark-400" />
            </div>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="input-field pl-12 text-lg"
              disabled={isAnalyzing}
            />
          </div>
          {error && (
            <motion.div
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              className="flex items-center gap-2 mt-2 text-danger-600 text-sm"
            >
              <AlertCircle className="w-4 h-4" />
              {error}
            </motion.div>
          )}
        </div>

        <motion.button
          type="submit"
          disabled={isAnalyzing}
          whileHover={{ scale: 1.02 }}
          whileTap={{ scale: 0.98 }}
          className="w-full btn-primary text-lg py-4 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {isAnalyzing ? (
            <div className="flex items-center justify-center gap-2">
              <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin"></div>
              Analyzing URL...
            </div>
          ) : (
            <div className="flex items-center justify-center gap-2">
              <Shield className="w-5 h-5" />
              Analyze for Threats
            </div>
          )}
        </motion.button>
      </form>

      {/* Quick Examples */}
      <div className="mt-8 pt-6 border-t border-gray-200">
        <p className="text-sm text-dark-500 mb-3 text-center">Try these examples:</p>
        <div className="flex flex-wrap gap-2 justify-center">
          {[
            'https://google.com',
            'https://paypal.com',
            'https://amazon.com'
          ].map((exampleUrl) => (
            <button
              key={exampleUrl}
              onClick={() => setUrl(exampleUrl)}
              className="px-3 py-1 text-xs bg-primary-50 text-primary-700 rounded-full hover:bg-primary-100 transition-colors"
            >
              {exampleUrl}
            </button>
          ))}
        </div>
      </div>

      {/* Security Badge */}
      <div className="mt-6 text-center">
        <div className="inline-flex items-center gap-2 bg-success-50 text-success-700 px-4 py-2 rounded-full">
          <Shield className="w-4 h-4" />
          <span className="text-sm font-medium">100% Secure Analysis</span>
        </div>
      </div>
    </motion.div>
  );
}
