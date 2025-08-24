#!/usr/bin/env python3
"""
Test script to verify improved phishing detection
"""
import requests
import json

# Test URLs with different characteristics
test_urls = [
    "http://paypal-secure-verify-account.tk/login/secure",  # High risk: suspicious TLD + brand + keywords
    "https://www.google.com",  # Low risk: legitimate domain
    "http://192.168.1.1/login",  # High risk: IP address + login
    "https://www.amazon.com",  # Low risk: legitimate domain
    "http://secure-banking-verify.ml/account/update",  # Critical risk: suspicious TLD + multiple keywords
    "https://github.com",  # Low risk: legitimate domain
    "http://fake-paypal-login.xyz/secure/verify",  # High risk: suspicious TLD + brand + keywords
    "https://www.microsoft.com",  # Low risk: legitimate domain
]

def test_url(url):
    """Test a single URL"""
    try:
        response = requests.post(
            "http://localhost:8001/phishing/analyze",
            json={"url": url},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            print(f"\n🔗 URL: {url}")
            print(f"   Risk Level: {result['risk_level']}")
            print(f"   Risk Score: {result['risk_score']:.3f}")
            print(f"   Confidence: {result['confidence_score']:.3f}")
            print(f"   Warnings: {len(result['warnings'])}")
            if result['warnings']:
                for warning in result['warnings']:
                    print(f"     ⚠️  {warning}")
        else:
            print(f"\n❌ Failed to analyze {url}: {response.status_code}")
            
    except Exception as e:
        print(f"\n❌ Error testing {url}: {e}")

def main():
    """Main test function"""
    print("🧪 Testing Improved Phishing Detection")
    print("=" * 50)
    
    # Check if API is running
    try:
        health_response = requests.get("http://localhost:8001/health/", timeout=5)
        if health_response.status_code == 200:
            print("✅ API is running and healthy")
        else:
            print("❌ API health check failed")
            return
    except Exception as e:
        print(f"❌ Cannot connect to API: {e}")
        print("Make sure the API is running on port 8001")
        return
    
    print(f"\nTesting {len(test_urls)} URLs...")
    
    for url in test_urls:
        test_url(url)
    
    print("\n" + "=" * 50)
    print("🎯 Test completed! Check if different URLs now give different results.")

if __name__ == "__main__":
    main()
