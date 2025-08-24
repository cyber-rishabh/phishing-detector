'use client';

import { useState } from 'react';
import { motion } from 'framer-motion';
import { 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  Clock, 
  Globe, 
  BarChart3,
  Info,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  X
} from 'lucide-react';

interface AnalysisResultProps {
  result: any;
  onAnalyzeAnother: () => void;
  onViewDetailedReport: () => void;
}

const getRiskColor = (riskLevel: string) => {
  switch (riskLevel?.toLowerCase()) {
    case 'safe':
      return 'risk-safe';
    case 'low':
      return 'risk-low';
    case 'medium':
      return 'risk-medium';
    case 'high':
      return 'risk-high';
    case 'critical':
      return 'risk-critical';
    default:
      return 'risk-safe';
  }
};

const getRiskIcon = (riskLevel: string) => {
  switch (riskLevel?.toLowerCase()) {
    case 'safe':
      return <CheckCircle className="w-5 h-5 text-success-600" />;
    case 'low':
      return <AlertTriangle className="w-5 h-5 text-warning-600" />;
    case 'medium':
      return <AlertTriangle className="w-5 h-5 text-orange-600" />;
    case 'high':
      return <AlertTriangle className="w-5 h-5 text-danger-600" />;
    case 'critical':
      return <AlertTriangle className="w-5 h-5 text-red-900" />;
    default:
      return <Shield className="w-5 h-5 text-success-600" />;
  }
};

const getRiskMessage = (riskLevel: string) => {
  switch (riskLevel?.toLowerCase()) {
    case 'safe':
      return 'This URL appears to be safe and legitimate.';
    case 'low':
      return 'This URL has some suspicious characteristics but may be safe.';
    case 'medium':
      return 'This URL shows concerning patterns and should be approached with caution.';
    case 'high':
      return 'This URL is highly suspicious and likely a phishing attempt.';
    case 'critical':
      return 'This URL is extremely dangerous and should be avoided at all costs.';
    default:
      return 'Analysis completed. Please review the results carefully.';
  }
};

export default function AnalysisResult({ result, onAnalyzeAnother, onViewDetailedReport }: AnalysisResultProps) {
  const riskLevel = result?.risk_level || 'unknown';
  const confidenceScore = result?.confidence_score || 0;
  const processingTime = result?.processing_time || 0;
  const [showDetailedReport, setShowDetailedReport] = useState(false);
  const [expandedCategories, setExpandedCategories] = useState<{ [key: string]: boolean }>({});

  const handleViewDetailedReport = () => {
    const newShowDetailedReport = !showDetailedReport;
    setShowDetailedReport(newShowDetailedReport);
    
    // If opening the detailed report, expand the first category by default
    if (newShowDetailedReport && Object.keys(expandedCategories).length === 0) {
      const firstCategory = Object.keys(categorizedFeatures)[0];
      if (firstCategory) {
        setExpandedCategories({ [firstCategory]: true });
      }
    }
    
    // Scroll to top of the result section when opening detailed report
    if (newShowDetailedReport) {
      const resultSection = document.querySelector('[data-result-section]');
      if (resultSection) {
        resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  };

  const toggleCategory = (category: string) => {
    setExpandedCategories(prev => ({
      ...prev,
      [category]: !prev[category]
    }));
  };

  const expandAllCategories = () => {
    const allExpanded: { [key: string]: boolean } = {};
    Object.keys(categorizedFeatures).forEach(category => {
      allExpanded[category] = true;
    });
    setExpandedCategories(allExpanded);
  };

  const collapseAllCategories = () => {
    setExpandedCategories({});
  };

  // Group features by category for better organization
  const categorizeFeatures = (features: any) => {
    if (!features) return {};
    
    const categories: { [key: string]: string[] } = {
      'URL Structure': ['url_length', 'domain_length', 'subdomain_count', 'path_depth', 'query_param_count', 'fragment_length'],
      'Security': ['has_https', 'has_port', 'has_ip_address', 'suspicious_tld'],
      'Content Analysis': ['suspicious_patterns', 'suspicious_keywords', 'digit_ratio', 'special_char_ratio', 'consecutive_chars'],
      'Technical': ['domain_age_estimate', 'url_entropy', 'path_entropy', 'query_entropy']
    };

    const categorized: { [key: string]: { [key: string]: any } } = {};
    Object.entries(categories).forEach(([category, featureKeys]) => {
      categorized[category] = {};
      featureKeys.forEach(key => {
        if (features[key] !== undefined) {
          categorized[category][key] = features[key];
        }
      });
    });

    return categorized;
  };

  const categorizedFeatures = categorizeFeatures(result?.features);

  // Helper function to get feature descriptions
  const getFeatureDescription = (featureKey: string): string => {
    const descriptions: { [key: string]: string } = {
      'url_length': 'Total characters in URL',
      'domain_length': 'Number of characters in domain',
      'subdomain_count': 'Number of subdomains',
      'path_depth': 'Number of path levels',
      'query_param_count': 'Number of query parameters',
      'fragment_length': 'Length of URL fragment',
      'has_https': 'Uses secure HTTPS protocol',
      'has_port': 'Contains port number',
      'has_ip_address': 'Domain is an IP address',
      'suspicious_tld': 'Suspicious top-level domain',
      'suspicious_patterns': 'Suspicious brand patterns',
      'suspicious_keywords': 'Suspicious keywords found',
      'digit_ratio': 'Ratio of digits in URL',
      'special_char_ratio': 'Ratio of special characters',
      'consecutive_chars': 'Maximum consecutive repeated chars',
      'domain_age_estimate': 'Estimated domain age (years)',
      'url_entropy': 'URL randomness measure',
      'path_entropy': 'Path randomness measure',
      'query_entropy': 'Query parameters randomness'
    };
    return descriptions[featureKey] || 'URL analysis feature';
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.5 }}
      className="glass-effect rounded-2xl p-8 shadow-2xl"
      data-result-section
    >
      {/* Header */}
      <div className="text-center mb-8">
        <div className="inline-flex items-center justify-center w-16 h-16 bg-primary-100 rounded-full mb-4">
          {getRiskIcon(riskLevel)}
        </div>
        <h3 className="text-2xl font-bold text-dark-900 mb-2">
          Analysis Complete
        </h3>
        <p className="text-dark-600">
          {getRiskMessage(riskLevel)}
        </p>
      </div>

      {/* Risk Level Badge */}
      <div className="text-center mb-8">
        <span className={`risk-badge ${getRiskColor(riskLevel)} text-lg px-6 py-3`}>
          {riskLevel.toUpperCase()} RISK
        </span>
      </div>

      {/* Results Grid */}
      <div className="grid md:grid-cols-2 gap-6 mb-8">
        {/* URL Info */}
        <div className="bg-white/50 rounded-xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Globe className="w-5 h-5 text-primary-600" />
            <h4 className="font-semibold text-dark-900">Analyzed URL</h4>
          </div>
          <div className="flex items-center gap-2">
            <a 
              href={result?.url} 
              target="_blank" 
              rel="noopener noreferrer"
              className="text-primary-600 hover:text-primary-700 break-all"
            >
              {result?.url}
            </a>
            <ExternalLink className="w-4 h-4 text-primary-600" />
          </div>
        </div>

        {/* Confidence Score */}
        <div className="bg-white/50 rounded-xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <BarChart3 className="w-5 h-5 text-primary-600" />
            <h4 className="font-semibold text-dark-900">Confidence Score</h4>
          </div>
          <div className="text-2xl font-bold text-primary-600">
            {(confidenceScore * 100).toFixed(1)}%
          </div>
          <div className="w-full bg-gray-200 rounded-full h-2 mt-2">
            <div 
              className="bg-primary-600 h-2 rounded-full transition-all duration-500"
              style={{ width: `${confidenceScore * 100}%` }}
            ></div>
          </div>
        </div>

        {/* Processing Time */}
        <div className="bg-white/50 rounded-xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Clock className="w-5 h-5 text-primary-600" />
            <h4 className="font-semibold text-dark-900">Processing Time</h4>
          </div>
          <div className="text-2xl font-bold text-primary-600">
            {(processingTime * 1000).toFixed(0)}ms
          </div>
          <p className="text-sm text-dark-500">Lightning fast analysis</p>
        </div>

        {/* Model Version */}
        <div className="bg-white/50 rounded-xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-5 h-5 text-primary-600" />
            <h4 className="font-semibold text-dark-900">AI Model</h4>
          </div>
          <div className="text-lg font-semibold text-primary-600">
            {result?.model_version || 'Rule-based v1.0'}
          </div>
          <p className="text-sm text-dark-500">Latest security algorithms</p>
        </div>
      </div>

      {/* Warnings Section */}
      {result?.warnings && result.warnings.length > 0 && (
        <div className="bg-warning-50 border border-warning-200 rounded-xl p-6 mb-6">
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle className="w-5 h-5 text-warning-600" />
            <h4 className="font-semibold text-warning-800">Security Warnings</h4>
          </div>
          <ul className="space-y-2">
            {result.warnings.map((warning: string, index: number) => (
              <li key={index} className="flex items-start gap-2 text-warning-700">
                <div className="w-1.5 h-1.5 bg-warning-600 rounded-full mt-2 flex-shrink-0"></div>
                {warning}
              </li>
            ))}
          </ul>
        </div>
      )}



      {/* Action Buttons */}
      <div className="flex flex-col sm:flex-row gap-4 mt-8">
        <button className="btn-primary flex-1" onClick={onAnalyzeAnother}>
          <Shield className="w-5 h-5 mr-2" />
          Analyze Another URL
        </button>
        <button className="btn-secondary flex-1" onClick={handleViewDetailedReport}>
          <BarChart3 className="w-5 h-5 mr-2" />
          {showDetailedReport ? 'Hide Detailed Report' : 'View Detailed Report'}
        </button>
      </div>

      {/* Detailed Report Section */}
      {showDetailedReport && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: 'auto' }}
          exit={{ opacity: 0, height: 0 }}
          transition={{ duration: 0.3 }}
          className="mt-8 border-t border-gray-200 pt-8 relative"
        >
          {/* Close Button */}
          <button
            onClick={handleViewDetailedReport}
            className="absolute top-6 right-6 p-2 rounded-full bg-gray-100 hover:bg-gray-200 transition-colors"
            title="Close detailed report"
          >
            <X className="w-4 h-4 text-gray-600" />
          </button>

          <div className="text-center mb-6">
            <h4 className="text-xl font-bold text-dark-900 mb-2">Detailed Analysis Report</h4>
            <p className="text-dark-600">Comprehensive breakdown of all detected features and security indicators</p>
            
            {/* Expand/Collapse All Controls */}
            <div className="flex justify-center gap-3 mt-4">
              <button
                onClick={expandAllCategories}
                className="px-4 py-2 bg-primary-100 text-primary-700 rounded-lg hover:bg-primary-200 transition-colors text-sm font-medium"
              >
                Expand All
              </button>
              <button
                onClick={collapseAllCategories}
                className="px-4 py-2 bg-gray-100 text-gray-700 rounded-lg hover:bg-gray-200 transition-colors text-sm font-medium"
              >
                Collapse All
              </button>
            </div>
          </div>

          {/* Risk Assessment Summary */}
          <div className="bg-gradient-to-r from-primary-50 to-purple-50 rounded-xl p-6 mb-6">
            <h5 className="text-lg font-semibold text-dark-900 mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5 text-primary-600" />
              Risk Assessment Summary
            </h5>
            <div className="grid md:grid-cols-3 gap-4">
              <div className="text-center">
                <div className="text-2xl font-bold text-primary-600">{riskLevel.toUpperCase()}</div>
                <div className="text-sm text-dark-600">Risk Level</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-primary-600">{(confidenceScore * 100).toFixed(1)}%</div>
                <div className="text-sm text-dark-600">Confidence</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-primary-600">{result?.warnings?.length || 0}</div>
                <div className="text-sm text-dark-600">Warnings</div>
              </div>
            </div>
          </div>

          {/* Categorized Features */}
          {Object.entries(categorizedFeatures).map(([category, features]) => (
            <div key={category} className="bg-white/70 rounded-xl p-6 mb-4 shadow-sm border border-gray-100">
              <div className="flex justify-between items-center mb-4">
                <div className="flex items-center gap-3">
                  <h5 className="text-lg font-semibold text-dark-900 flex items-center gap-2">
                    <Info className="w-5 h-5 text-primary-600" />
                    {category}
                  </h5>
                  <span className="px-2 py-1 bg-primary-100 text-primary-700 text-xs font-medium rounded-full">
                    {Object.keys(features).length} features
                  </span>
                </div>
                <button
                  onClick={() => toggleCategory(category)}
                  className="p-2 rounded-full hover:bg-gray-200 transition-colors flex items-center gap-2 text-sm text-gray-600 hover:text-gray-800"
                  title={expandedCategories[category] ? 'Collapse' : 'Expand'}
                >
                  {expandedCategories[category] ? 'Collapse' : 'Expand'}
                  {expandedCategories[category] ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                </button>
              </div>
              {expandedCategories[category] ? (
                <motion.div
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  exit={{ opacity: 0, height: 0 }}
                  transition={{ duration: 0.2 }}
                  className="grid md:grid-cols-2 lg:grid-cols-3 gap-4"
                >
                  {Object.entries(features).map(([key, value]) => (
                    <div key={key} className="bg-white/80 rounded-lg p-4 border border-gray-100 hover:shadow-md transition-shadow">
                      <div className="text-sm font-medium text-dark-700 mb-1 capitalize">
                        {key.replace(/_/g, ' ')}
                      </div>
                      <div className="text-lg font-semibold text-primary-600">
                        {typeof value === 'boolean' ? (value ? 'Yes' : 'No') : 
                         typeof value === 'number' && value < 1 ? value.toFixed(3) : 
                         typeof value === 'number' && value > 100 ? value.toLocaleString() :
                         String(value)}
                      </div>
                      <div className="text-xs text-dark-500 mt-1">
                        {getFeatureDescription(key)}
                      </div>
                    </div>
                  ))}
                </motion.div>
              ) : (
                <div className="text-sm text-gray-500 italic">
                  Click 'Expand' to view {Object.keys(features).length} features in this category
                </div>
              )}
            </div>
          ))}

          {/* Warnings Section (Enhanced) */}
          {result?.warnings && result.warnings.length > 0 && (
            <div className="bg-warning-50 border border-warning-200 rounded-xl p-6">
              <h5 className="text-lg font-semibold text-warning-800 mb-4 flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-warning-600" />
                Security Warnings & Recommendations
              </h5>
              <div className="space-y-3">
                {result.warnings.map((warning: string, index: number) => (
                  <div key={index} className="flex items-start gap-3 p-3 bg-warning-100 rounded-lg">
                    <div className="w-2 h-2 bg-warning-600 rounded-full mt-2 flex-shrink-0"></div>
                    <div className="text-warning-800">{warning}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Analysis Metadata */}
          <div className="bg-gray-50 rounded-xl p-6 mt-6">
            <h5 className="text-lg font-semibold text-dark-900 mb-4 flex items-center gap-2">
              <Clock className="w-5 h-5 text-primary-600" />
              Analysis Information
            </h5>
            <div className="grid md:grid-cols-2 gap-4 text-sm">
              <div>
                <span className="font-medium text-dark-700">Analysis Time:</span>
                <span className="text-dark-600 ml-2">{new Date().toLocaleString()}</span>
              </div>
              <div>
                <span className="font-medium text-dark-700">Processing Time:</span>
                <span className="text-dark-600 ml-2">{(processingTime * 1000).toFixed(0)}ms</span>
              </div>
              <div>
                <span className="font-medium text-dark-700">AI Model:</span>
                <span className="text-dark-600 ml-2">{result?.model_version || 'Rule-based v1.0'}</span>
              </div>
              <div>
                <span className="font-medium text-dark-700">Analysis ID:</span>
                <span className="text-dark-600 ml-2">{Math.random().toString(36).substr(2, 9).toUpperCase()}</span>
              </div>
            </div>
          </div>
        </motion.div>
      )}
    </motion.div>
  );
}
