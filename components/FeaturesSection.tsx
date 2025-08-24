'use client';

import { motion } from 'framer-motion';
import { 
  Shield, 
  Zap, 
  Globe, 
  Lock, 
  Brain, 
  BarChart3,
  Users,
  Target,
  Clock,
  CheckCircle,
  AlertTriangle,
  Database
} from 'lucide-react';

const features = [
  {
    icon: <Brain className="w-8 h-8" />,
    title: "AI-Powered Detection",
    description: "Advanced machine learning algorithms that continuously learn and adapt to new phishing techniques.",
    color: "from-blue-500 to-purple-600"
  },
  {
    icon: <Zap className="w-8 h-8" />,
    title: "Real-Time Analysis",
    description: "Instant URL scanning with results delivered in milliseconds for immediate threat assessment.",
    color: "from-yellow-500 to-orange-600"
  },
  {
    icon: <Globe className="w-8 h-8" />,
    title: "Global Threat Database",
    description: "Access to millions of known phishing URLs and continuously updated threat intelligence.",
    color: "from-green-500 to-teal-600"
  },
  {
    icon: <Lock className="w-8 h-8" />,
    title: "Multi-Layer Security",
    description: "Combines URL analysis, domain reputation, SSL verification, and behavioral patterns.",
    color: "from-red-500 to-pink-600"
  },
  {
    icon: <BarChart3 className="w-8 h-8" />,
    title: "Detailed Analytics",
    description: "Comprehensive reports with confidence scores, risk levels, and actionable insights.",
    color: "from-indigo-500 to-blue-600"
  },
  {
    icon: <Users className="w-8 h-8" />,
    title: "Team Collaboration",
    description: "Share analysis results, collaborate on threat assessment, and maintain security awareness.",
    color: "from-purple-500 to-pink-600"
  }
];

const stats = [
  { label: "URLs Analyzed", value: "2.5M+", icon: <Target className="w-6 h-6" /> },
  { label: "Threats Detected", value: "150K+", icon: <AlertTriangle className="w-6 h-6" /> },
  { label: "Accuracy Rate", value: "99.8%", icon: <CheckCircle className="w-6 h-6" /> },
  { label: "Response Time", value: "<100ms", icon: <Clock className="w-6 h-6" /> }
];

export default function FeaturesSection() {
  return (
    <section className="py-20 bg-gradient-to-br from-dark-50 to-white">
      <div className="container mx-auto px-4">
        {/* Section Header */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="text-center mb-20"
        >
          <h2 className="text-4xl lg:text-5xl font-bold mb-6 gradient-text">
            Why Choose PhishDet?
          </h2>
          <p className="text-xl text-dark-600 max-w-3xl mx-auto">
            Our cutting-edge technology combines artificial intelligence, machine learning, 
            and comprehensive threat databases to provide the most accurate phishing detection available.
          </p>
        </motion.div>

        {/* Features Grid */}
        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-8 mb-20">
          {features.map((feature, index) => (
            <motion.div
              key={index}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: index * 0.1 }}
              viewport={{ once: true }}
              className="group"
            >
              <div className="glass-effect rounded-2xl p-8 h-full card-hover">
                <div className={`inline-flex items-center justify-center w-16 h-16 bg-gradient-to-r ${feature.color} rounded-2xl mb-6 text-white group-hover:scale-110 transition-transform duration-300`}>
                  {feature.icon}
                </div>
                <h3 className="text-xl font-bold text-dark-900 mb-4">
                  {feature.title}
                </h3>
                <p className="text-dark-600 leading-relaxed">
                  {feature.description}
                </p>
              </div>
            </motion.div>
          ))}
        </div>

        {/* Stats Section */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="glass-effect rounded-2xl p-8 mb-20"
        >
          <div className="text-center mb-12">
            <h3 className="text-3xl font-bold text-dark-900 mb-4">
              Trusted by Security Professionals
            </h3>
            <p className="text-dark-600">
              Our platform has processed millions of URLs and helped protect countless organizations
            </p>
          </div>
          
          <div className="grid grid-cols-2 md:grid-cols-4 gap-8">
            {stats.map((stat, index) => (
              <motion.div
                key={index}
                initial={{ opacity: 0, scale: 0.8 }}
                whileInView={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.5, delay: index * 0.1 }}
                viewport={{ once: true }}
                className="text-center"
              >
                <div className="inline-flex items-center justify-center w-16 h-16 bg-primary-100 rounded-2xl mb-4 text-primary-600">
                  {stat.icon}
                </div>
                <div className="text-3xl font-bold text-dark-900 mb-2">
                  {stat.value}
                </div>
                <div className="text-dark-600 font-medium">
                  {stat.label}
                </div>
              </motion.div>
            ))}
          </div>
        </motion.div>

        {/* Technology Stack */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="text-center"
        >
          <h3 className="text-2xl font-bold text-dark-900 mb-8">
            Built with Modern Technology
          </h3>
          <div className="flex flex-wrap justify-center items-center gap-8 text-dark-500">
            <div className="flex items-center gap-2">
              <Database className="w-6 h-6 text-primary-600" />
              <span>PostgreSQL</span>
            </div>
            <div className="flex items-center gap-2">
              <Zap className="w-6 h-6 text-primary-600" />
              <span>FastAPI</span>
            </div>
            <div className="flex items-center gap-2">
              <Brain className="w-6 h-6 text-primary-600" />
              <span>Machine Learning</span>
            </div>
            <div className="flex items-center gap-2">
              <Globe className="w-6 h-6 text-primary-600" />
              <span>Next.js</span>
            </div>
            <div className="flex items-center gap-2">
              <Shield className="w-6 h-6 text-primary-600" />
              <span>Redis</span>
            </div>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
