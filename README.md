# 🛡️ PhishDet - Advanced AI-Powered Phishing Detection System

A sophisticated, real-time phishing detection platform that uses advanced AI algorithms and rule-based analysis to identify malicious URLs and protect users from sophisticated phishing attacks.

## 🌟 Features

### **Frontend (Next.js)**
- **Modern, Responsive UI** - Beautiful, mobile-friendly interface built with Next.js 14
- **Real-time Analysis** - Instant URL scanning with live progress indicators
- **Interactive Results** - Expandable detailed reports with categorized feature analysis
- **Smooth Animations** - Framer Motion powered transitions and micro-interactions
- **Toast Notifications** - User feedback for all actions and errors

### **Backend (FastAPI)**
- **Advanced URL Analysis** - **40+ security features** extracted from each URL
- **Rule-based Classification** - Sophisticated 13-rule phishing detection system
- **Real-time Processing** - Sub-second analysis with detailed logging
- **RESTful API** - Clean, documented endpoints for easy integration
- **Comprehensive Logging** - Detailed audit trail for all analysis requests

### **Security Features**
- **Multi-layered Detection** - URL structure, content analysis, and technical indicators
- **Brand Impersonation Detection** - Identifies fake versions of popular services
- **Suspicious Pattern Recognition** - Detects common phishing techniques
- **Risk Scoring** - Dynamic risk assessment with confidence levels
- **Warning System** - Detailed explanations of detected threats

## 🚀 **NEW: Advanced Security Features (40+ Total)**

### **1. DNS Record Analysis (MX, TXT, NS patterns)**
- **MX Records Analysis** - Mail server configuration and priority assessment
- **TXT Records Scanning** - Suspicious pattern detection in DNS text records
- **NS Records Diversity** - Nameserver provider analysis and reputation scoring
- **A/AAAA Records** - IPv4/IPv6 address resolution and count analysis
- **Suspicious DNS Patterns** - Detection of fast-flux and dynamic DNS indicators

### **2. Domain Age and Registration Patterns**
- **Domain Age Estimation** - Heuristic-based age assessment using multiple indicators
- **Registration Pattern Analysis** - Suspicious domain naming convention detection
- **New Domain Detection** - Identification of recently registered domains
- **Pattern Scoring** - Risk assessment based on domain structure and characteristics

### **3. IP Geolocation and ASN Analysis**
- **IP Address Resolution** - Multiple IP address detection and analysis
- **Geolocation Data** - Country, region, city, and ISP information
- **ASN Information** - Autonomous System Number and provider details
- **IP Reputation Scoring** - Risk assessment based on IP characteristics

### **4. Fast-flux Detection**
- **IP Rotation Detection** - Identification of rapidly changing IP addresses
- **Dynamic DNS Detection** - Recognition of dynamic DNS service usage
- **Fast-flux Scoring** - Risk assessment based on multiple indicators
- **Suspicious Pattern Recognition** - Detection of known fast-flux techniques

### **5. DNS Response Time Analysis**
- **Response Time Measurement** - DNS query performance analysis
- **Reliability Assessment** - Multiple query success rate calculation
- **Performance Scoring** - Risk assessment based on DNS behavior
- **Slow Response Detection** - Identification of suspicious delays

### **6. Certificate Chain Validation**
- **SSL Certificate Analysis** - Comprehensive certificate validation
- **Expiration Detection** - Certificate expiry date analysis
- **Issuer Verification** - Certificate authority reputation assessment
- **Trust Score Calculation** - Overall certificate security scoring

### **7. TLS Handshake Patterns**
- **TLS Version Detection** - Protocol version identification and assessment
- **Cipher Suite Analysis** - Encryption algorithm strength evaluation
- **Security Scoring** - Overall TLS configuration security assessment
- **Weak Configuration Detection** - Identification of vulnerable settings

## 🏗️ Architecture Overview

```
phishdet/
├── packages/
│   ├── api/                    # FastAPI Backend
│   │   ├── app/
│   │   │   ├── main.py        # FastAPI application entry point
│   │   │   ├── routers/       # API route definitions
│   │   │   ├── services/      # Business logic services
│   │   │   ├── utils/         # Utility functions and helpers
│   │   │   └── models/        # Data models and schemas
│   │   ├── requirements.txt   # Python dependencies
│   │   └── start.py          # Backend startup script
│   └── web/                   # Next.js Frontend (if using monorepo)
├── components/                 # React components
├── app/                       # Next.js app directory
├── styles/                    # CSS and styling
├── package.json              # Frontend dependencies
└── README.md                 # This file
```

## 🚀 Quick Start

### **Prerequisites**
- Python 3.8+ 
- Node.js 18+
- npm or yarn

### **1. Clone and Setup**
```bash
git clone https://github.com/cyber-rishabh/phishing-detector.git
cd phishing-detector
```

### **2. Backend Setup**
```bash
# Navigate to API directory
cd packages/api

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the backend server
python start.py
```

The backend will start on `http://localhost:8001`

### **3. Frontend Setup**
```bash
# From the root directory
npm install

# Start development server
npm run dev
```

The frontend will start on `http://localhost:3000`

## 🔧 How It Works

### **1. URL Analysis Process**

#### **Feature Extraction (40+ Features)**
The system analyzes URLs by extracting comprehensive security-relevant features:

- **URL Structure (8 features)**: Length, domain details, subdomain count, path depth
- **Security Indicators (6 features)**: HTTPS usage, port numbers, IP addresses, TLD analysis
- **Content Analysis (5 features)**: Suspicious patterns, keywords, character ratios
- **Parameter Analysis (8 features)**: Query parameters, encoding, suspicious values
- **Brand Similarity (6 features)**: Jaccard, Cosine similarity, impersonation detection
- **Character Analysis (10 features)**: Entropy, frequency, consecutive patterns
- **Language Detection (10 features)**: Multi-language support and analysis
- **Subdomain Analysis (6 features)**: Reputation, entropy, pattern analysis
- **TLD Risk Assessment (6 features)**: Risk scoring, reputation, age estimation
- **URL Complexity (5 features)**: Structure, path, query complexity metrics
- **Redirect Patterns (4 features)**: Redirect detection and analysis
- **DNS Records (7 features)**: MX, TXT, NS, A, AAAA record analysis
- **Domain Age (8 features)**: Registration patterns and age estimation
- **IP Geolocation (5 features)**: Location, ASN, reputation analysis
- **Fast-flux Detection (4 features)**: IP rotation and dynamic DNS detection
- **DNS Timing (4 features)**: Response time and reliability analysis
- **Certificate Validation (8 features)**: SSL/TLS certificate analysis
- **TLS Patterns (7 features)**: Handshake and security configuration analysis

#### **Phishing Detection Algorithm**
The system uses a sophisticated rule-based classifier with 13 detection rules:

1. **URL Length Analysis** - Extremely long URLs are suspicious
2. **Subdomain Count** - Excessive subdomains indicate potential threats
3. **Suspicious Patterns** - Brand impersonation detection
4. **Suspicious Keywords** - Phishing-related terms
5. **Special Character Ratio** - Unusual character usage
6. **Digit Ratio** - Excessive numbers in URLs
7. **Consecutive Characters** - Repeated character patterns
8. **HTTPS Presence** - Security protocol usage
9. **Path Depth** - Complex URL structures
10. **Query Parameters** - Excessive parameters
11. **Suspicious TLDs** - Known malicious top-level domains
12. **URL Entropy** - Randomness measurement
13. **IP Address Usage** - Direct IP access

#### **Risk Assessment**
- **Safe**: 0.0 - 0.3 (Legitimate URLs)
- **Low**: 0.3 - 0.5 (Minor concerns)
- **Medium**: 0.5 - 0.7 (Moderate risk)
- **High**: 0.7 - 0.9 (High risk)
- **Critical**: 0.9 - 1.0 (Extreme danger)

### **2. Frontend-Backend Communication**

```
User Input → Frontend → API Proxy → Backend Analysis → Results → Frontend Display
```

1. **User enters URL** in the frontend form
2. **Frontend sends POST request** to `/api/phishing/analyze`
3. **API proxy forwards request** to backend FastAPI server
4. **Backend processes URL** using the phishing detection service
5. **Results returned** with risk level, confidence, and detailed features
6. **Frontend displays results** in organized, interactive format

## 📁 File Structure Deep Dive

### **Backend Core Files**

#### **`packages/api/app/main.py`**
- FastAPI application configuration
- CORS settings and middleware
- API route registration

#### **`packages/api/app/routers/phishing.py`**
- `/phishing/analyze` endpoint
- Request validation and response formatting
- Error handling and logging

#### **`packages/api/app/services/phishing_detector.py`**
- Core phishing detection logic
- Rule-based classifier implementation
- Risk scoring and confidence calculation

#### **`packages/api/app/utils/url_analyzer.py`**
- **40+ advanced feature extraction methods**
- DNS record analysis and validation
- SSL/TLS certificate analysis
- IP geolocation and ASN analysis
- Fast-flux detection algorithms
- Domain age and registration analysis

### **Frontend Core Files**

#### **`app/page.tsx`**
- Main application page
- State management for analysis results
- Navigation and user interaction handlers

#### **`components/URLAnalysisForm.tsx`**
- URL input form component
- Form validation and submission
- Loading states and error handling

#### **`components/AnalysisResult.tsx`**
- Results display component
- Detailed report with expandable sections
- Interactive feature categorization

#### **`components/StatsSection.tsx`**
- Statistics and metrics display
- Animated counters and visualizations

#### **`components/FeaturesSection.tsx`**
- Feature highlights and capabilities
- Interactive demonstration elements

## 🎯 API Endpoints

### **POST `/phishing/analyze`**
Analyzes a URL for phishing indicators with **40+ advanced features**.

**Request Body:**
```json
{
  "url": "https://example.com",
  "user_id": null,
  "context": {
    "source": "web"
  }
}
```

**Response:**
```json
{
  "url": "https://example.com",
  "risk_level": "safe",
  "risk_score": 0.15,
  "confidence_score": 0.85,
  "warnings": [],
  "features": {
    "url_length": 23,
    "has_https": true,
    "suspicious_patterns": 0,
    "url_entropy": 3.45,
    "mx_record_count": 2,
    "dns_response_time": 0.023,
    "certificate_trust_score": 0.8,
    "tls_security_score": 0.9,
    "fast_flux_score": 0.1,
    "ip_reputation": 0.7
  },
  "processing_time": 0.002,
  "model_version": "rule-based-v2.0"
}
```

### **GET `/health/`**
Health check endpoint for monitoring.

## 🎨 UI Components

### **Analysis Result Display**
- **Risk Level Badge** - Color-coded risk indicators
- **Confidence Score** - Visual progress bar
- **Feature Grid** - Organized analysis results
- **Warning Section** - Security alerts and recommendations

### **Detailed Report**
- **Expandable Categories** - Collapsible feature sections
- **Feature Cards** - Individual feature display with descriptions
- **Bulk Controls** - Expand/collapse all functionality
- **Metadata Section** - Analysis information and timestamps

### **Interactive Elements**
- **Smooth Scrolling** - Automatic navigation to relevant sections
- **Hover Effects** - Enhanced user experience
- **Loading States** - Visual feedback during analysis
- **Toast Notifications** - Success and error messages

## 🔒 Security Features

### **Input Validation**
- URL format validation
- Length and character restrictions
- Malicious input filtering

### **Rate Limiting**
- Request throttling to prevent abuse
- IP-based rate limiting
- DDoS protection measures

### **Data Sanitization**
- XSS prevention
- SQL injection protection
- Output encoding

## 🧪 Testing

### **Backend Testing**
```bash
cd packages/api
python test_advanced_features.py
```

The test script includes:
- **40+ feature verification**
- Legitimate URL testing
- Known phishing URL testing
- Edge case validation
- Performance benchmarking

### **Frontend Testing**
```bash
npm run test
npm run test:watch
```

## 📊 Performance

### **Backend Performance**
- **Average Response Time**: < 50ms (with DNS/SSL analysis)
- **Concurrent Requests**: 50+ simultaneous analyses
- **Memory Usage**: < 200MB per analysis
- **CPU Usage**: Moderate impact due to advanced features

### **Frontend Performance**
- **First Load**: < 2 seconds
- **Analysis Display**: < 100ms
- **Bundle Size**: Optimized with Next.js
- **Mobile Performance**: Responsive and fast

## 🚀 Deployment

### **Backend Deployment**
```bash
# Production build
cd packages/api
pip install -r requirements.txt
gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker

# Environment variables
export PORT=8001
export LOG_LEVEL=info
export CORS_ORIGINS=http://localhost:3000
```

### **Frontend Deployment**
```bash
# Build for production
npm run build

# Start production server
npm start

# Or deploy to Vercel
vercel --prod
```

## 🔧 Configuration

### **Environment Variables**
```bash
# Backend
PORT=8001
LOG_LEVEL=info
CORS_ORIGINS=http://localhost:3000
ENVIRONMENT=development

# Frontend
NEXT_PUBLIC_API_URL=http://localhost:8001
NEXT_PUBLIC_APP_NAME=PhishDet
```

### **Customization Options**
- **Risk Thresholds** - Adjustable risk level boundaries
- **Feature Weights** - Customizable rule importance
- **Pattern Lists** - Configurable suspicious patterns
- **UI Themes** - Customizable color schemes
- **DNS Settings** - Configurable resolver settings
- **SSL Validation** - Customizable certificate validation

## 🤝 Contributing

### **Development Setup**
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

### **Code Style**
- **Python**: Follow PEP 8 guidelines
- **TypeScript**: Use strict mode and proper typing
- **React**: Follow React best practices
- **CSS**: Use Tailwind CSS classes

## 📈 Roadmap

### **Phase 1 (Current)**
- ✅ Basic phishing detection
- ✅ Rule-based classification
- ✅ Web interface
- ✅ API endpoints
- ✅ **40+ Advanced Features**
- ✅ DNS Analysis
- ✅ SSL/TLS Validation
- ✅ IP Geolocation
- ✅ Fast-flux Detection

### **Phase 2 (Next)**
- 🔄 Machine learning integration
- 🔄 Real-time threat intelligence
- 🔄 Browser extension
- 🔄 Mobile app
- 🔄 Advanced WHOIS integration
- 🔄 Real-time reputation databases

### **Phase 3 (Future)**
- 📋 Advanced AI models
- 📋 Global threat database
- 📋 Enterprise features
- 📋 API marketplace
- 📋 Blockchain-based reputation
- 📋 Zero-day threat detection

## 🐛 Troubleshooting

### **Common Issues**

#### **Backend Won't Start**
```bash
# Check Python version
python --version

# Verify virtual environment
source .venv/bin/activate  # or .venv\Scripts\activate on Windows

# Install missing dependencies
pip install -r requirements.txt

# Check DNS resolver
python -c "import dns.resolver; print('DNS resolver OK')"
```

#### **Frontend Build Errors**
```bash
# Clear cache
npm run clean

# Reinstall dependencies
rm -rf node_modules package-lock.json
npm install
```

#### **API Connection Issues**
```bash
# Check backend is running
curl http://localhost:8001/health/

# Verify CORS settings
# Check firewall/antivirus settings
```

#### **DNS Analysis Issues**
```bash
# Check DNS resolver configuration
# Verify network connectivity
# Check firewall rules for DNS queries
```

### **Logs and Debugging**
```bash
# Backend logs
tail -f packages/api/logs/app.log

# Frontend logs
# Check browser console and network tab
```

## 📞 Support

### **Getting Help**
- **Issues**: Create a GitHub issue
- **Discussions**: Use GitHub discussions
- **Documentation**: Check this README and code comments

### **Community**
- **Discord**: Join our community server
- **Twitter**: Follow for updates
- **Blog**: Read technical articles

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **FastAPI** - Modern, fast web framework
- **Next.js** - React framework for production
- **Tailwind CSS** - Utility-first CSS framework
- **Framer Motion** - Animation library
- **Lucide React** - Beautiful icons
- **dnspython** - DNS toolkit for Python
- **Python SSL/TLS** - Secure socket layer implementation

---

**Made with ❤️ for a safer internet**

*PhishDet - Protecting users from phishing attacks with 40+ advanced security features.*
