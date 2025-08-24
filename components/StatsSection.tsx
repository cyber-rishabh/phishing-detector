'use client';

import { motion } from 'framer-motion';
import { 
  Shield, 
  Users, 
  Globe, 
  Clock,
  TrendingUp,
  Award
} from 'lucide-react';

const stats = [
  {
    icon: <Shield className="w-8 h-8" />,
    value: "99.8%",
    label: "Detection Accuracy",
    description: "Industry-leading accuracy in phishing detection",
    color: "from-green-500 to-emerald-600"
  },
  {
    icon: <Clock className="w-8 h-8" />,
    value: "<100ms",
    label: "Response Time",
    description: "Lightning-fast analysis and results",
    color: "from-blue-500 to-cyan-600"
  },
  {
    icon: <Globe className="w-8 h-8" />,
    value: "150+",
    label: "Countries Protected",
    description: "Global threat intelligence coverage",
    color: "from-purple-500 to-pink-600"
  },
  {
    icon: <Users className="w-8 h-8" />,
    value: "50K+",
    label: "Active Users",
    description: "Trusted by security professionals worldwide",
    color: "from-orange-500 to-red-600"
  }
];

const achievements = [
  {
    icon: <Award className="w-6 h-6" />,
    title: "Best Security Solution 2024",
    description: "Recognized by Cybersecurity Excellence Awards"
  },
  {
    icon: <TrendingUp className="w-6 h-6" />,
    title: "99.9% Uptime",
    description: "Enterprise-grade reliability and performance"
  },
  {
    icon: <Shield className="w-6 h-6" />,
    title: "SOC 2 Type II Certified",
    description: "Highest standards of security and compliance"
  }
];

export default function StatsSection() {
  return (
    <section className="py-20 bg-gradient-to-br from-primary-900 via-primary-800 to-purple-900 text-white relative overflow-hidden">
      {/* Background Pattern */}
      <div className="absolute inset-0 opacity-10">
        <div className="absolute inset-0" style={{
          backgroundImage: `url("data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%23ffffff' fill-opacity='0.1'%3E%3Ccircle cx='30' cy='30' r='2'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E")`,
        }}></div>
      </div>

      <div className="relative z-10 container mx-auto px-4">
        {/* Section Header */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="text-center mb-20"
        >
          <h2 className="text-4xl lg:text-5xl font-bold mb-6">
            Trusted by Security Professionals
          </h2>
          <p className="text-xl text-primary-100 max-w-3xl mx-auto">
            Our platform has been battle-tested in real-world scenarios, 
            protecting organizations from sophisticated cyber threats.
          </p>
        </motion.div>

        {/* Stats Grid */}
        <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-8 mb-20">
          {stats.map((stat, index) => (
            <motion.div
              key={index}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: index * 0.1 }}
              viewport={{ once: true }}
              className="text-center group"
            >
              <div className="glass-effect rounded-2xl p-8 h-full card-hover">
                <div className={`inline-flex items-center justify-center w-20 h-20 bg-gradient-to-r ${stat.color} rounded-2xl mb-6 text-white group-hover:scale-110 transition-transform duration-300`}>
                  {stat.icon}
                </div>
                <div className="text-4xl font-bold mb-2">
                  {stat.value}
                </div>
                <div className="text-lg font-semibold mb-3 text-primary-100">
                  {stat.label}
                </div>
                <p className="text-primary-200 text-sm leading-relaxed">
                  {stat.description}
                </p>
              </div>
            </motion.div>
          ))}
        </div>

        {/* Achievements Section */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="glass-effect rounded-2xl p-8 mb-16"
        >
          <div className="text-center mb-12">
            <h3 className="text-3xl font-bold mb-4">
              Industry Recognition & Achievements
            </h3>
            <p className="text-primary-200">
              Our commitment to excellence has been recognized by leading cybersecurity organizations
            </p>
          </div>
          
          <div className="grid md:grid-cols-3 gap-8">
            {achievements.map((achievement, index) => (
              <motion.div
                key={index}
                initial={{ opacity: 0, scale: 0.8 }}
                whileInView={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.5, delay: index * 0.1 }}
                viewport={{ once: true }}
                className="text-center"
              >
                <div className="inline-flex items-center justify-center w-16 h-16 bg-primary-100/20 rounded-2xl mb-4 text-primary-200">
                  {achievement.icon}
                </div>
                <h4 className="text-xl font-bold mb-2">
                  {achievement.title}
                </h4>
                <p className="text-primary-200">
                  {achievement.description}
                </p>
              </motion.div>
            ))}
          </div>
        </motion.div>

        {/* Call to Action */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          viewport={{ once: true }}
          className="text-center"
        >
          <div className="glass-effect rounded-2xl p-12 max-w-4xl mx-auto">
            <h3 className="text-3xl font-bold mb-4">
              Ready to Protect Your Organization?
            </h3>
            <p className="text-lg text-primary-200 mb-8">
              Join thousands of security professionals who trust PhishDet to keep their 
              organizations safe from phishing attacks.
            </p>
            <div className="flex flex-col sm:flex-row gap-4 justify-center">
              <button className="btn-primary text-lg px-8 py-4">
                <Shield className="w-5 h-5 mr-2" />
                Start Free Trial
              </button>
              <button className="btn-secondary text-lg px-8 py-4">
                <Users className="w-5 h-5 mr-2" />
                Schedule Demo
              </button>
            </div>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
