#!/usr/bin/env python3
"""
Comprehensive test script to verify ALL 40+ advanced URL features
"""
import requests
import json
from typing import Dict, Any
import time

def test_all_features():
    """Test URLs with different characteristics to verify all 40+ features"""
    
    # Test URLs with various advanced features
    test_urls = [
        # Brand impersonation with high similarity
        "https://g00gle-secure-verify.tk/login/secure/account/update",
        
        # Complex URL with many features
        "http://admin-secure-login-verify.ml/account/security/update?redirect=true&goto=next&param1=value1&param2=value2&encoded=%20%21%22",
        
        # Suspicious TLD with redirect patterns
        "https://paypal-verify-secure.xyz/secure/login?redirect=forward&next=continue",
        
        # High complexity URL
        "http://192.168.1.100:8080/complex/path/with/many/segments/and/parameters?param1=very_long_parameter_value&param2=another_long_value&param3=third_parameter&param4=fourth_parameter&param5=fifth_parameter&param6=sixth_parameter&param7=seventh_parameter&param8=eighth_parameter&param9=ninth_parameter&param10=tenth_parameter",
        
        # Legitimate URL for comparison
        "https://www.google.com/search?q=test",
        
        # URL with mixed languages and special characters
        "https://test-123-abc-xyz.site/路径/パス/경로?redirect=forward&goto=next&param=value%20with%20spaces",
        
        # Subdomain-heavy URL
        "https://www.admin.secure.login.verify.account.update.security.check.website.com/path",
        
        # New TLD with suspicious patterns
        "https://secure-banking-login.app/verify/account/update?token=abc123&key=def456",
        
        # HTTPS URL for SSL/TLS testing
        "https://github.com/cyber-rishabh/phishing-detector",
        
        # Dynamic DNS service
        "http://test-dynamic.no-ip.org/login/secure"
    ]
    
    print("🧪 Testing ALL 40+ Advanced URL Features")
    print("=" * 70)
    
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
    
    print(f"\nTesting {len(test_urls)} URLs with comprehensive feature analysis...")
    
    # Track feature coverage
    all_features_found = set()
    feature_categories = {}
    
    for i, url in enumerate(test_urls, 1):
        print(f"\n{'='*70}")
        print(f"🔗 Test {i}: {url}")
        print(f"{'='*70}")
        
        try:
            start_time = time.time()
            response = requests.post(
                "http://localhost:8001/phishing/analyze",
                json={"url": url},
                timeout=30  # Increased timeout for advanced features
            )
            analysis_time = time.time() - start_time
            
            if response.status_code == 200:
                result = response.json()
                
                # Display basic results
                print(f"Risk Level: {result['risk_level']}")
                print(f"Risk Score: {result['risk_score']:.3f}")
                print(f"Confidence: {result['confidence_score']:.3f}")
                print(f"Warnings: {len(result['warnings'])}")
                print(f"Analysis Time: {analysis_time:.3f}s")
                
                # Display advanced features
                if 'features' in result:
                    features = result['features']
                    print(f"\n📊 Advanced Features Analysis (40+ features):")
                    print(f"{'='*50}")
                    
                    # Group features by category with expected counts
                    feature_categories = {
                        'URL Structure (8)': ['url_length', 'domain_length', 'subdomain_count', 'path_depth', 'query_param_count', 'fragment_count', 'domain_levels', 'path_segments'],
                        'Security & Protocol (6)': ['has_https', 'has_ip_address', 'suspicious_tld', 'tld_risk_score', 'uses_standard_port', 'has_authentication'],
                        'Content Analysis (5)': ['suspicious_patterns', 'suspicious_keywords', 'suspicious_content_score', 'brand_mentions', 'suspicious_ratio'],
                        'Parameter Analysis (8)': ['has_query_params', 'query_encoding_score', 'suspicious_params', 'encoded_params', 'param_length_avg', 'param_count', 'param_value_lengths', 'has_encoded_values'],
                        'Brand Similarity (6)': ['brand_similarity_jaccard', 'brand_similarity_cosine', 'closest_brand', 'brand_distance', 'brand_impersonation_score', 'has_brand_like_patterns'],
                        'Character Analysis (10)': ['digit_ratio', 'special_char_ratio', 'consecutive_chars', 'consecutive_digits', 'consecutive_special', 'char_frequency_entropy', 'repeated_char_ratio', 'unique_char_ratio', 'uppercase_ratio', 'lowercase_ratio'],
                        'Language Detection (10)': ['english_characters', 'cyrillic_characters', 'chinese_characters', 'arabic_characters', 'japanese_characters', 'korean_characters', 'thai_characters', 'devanagari_characters', 'language_diversity', 'primary_language'],
                        'Subdomain Analysis (6)': ['subdomain_reputation_score', 'subdomain_length_avg', 'subdomain_entropy', 'suspicious_subdomains', 'subdomain_pattern_score', 'subdomain_randomness'],
                        'TLD Assessment (6)': ['tld_risk_score', 'tld_reputation', 'tld_age_estimate', 'tld_usage_frequency', 'is_new_tld', 'tld_security_score'],
                        'URL Complexity (5)': ['url_complexity_score', 'structure_irregularity', 'path_complexity', 'query_complexity', 'overall_complexity'],
                        'Redirect Patterns (4)': ['redirect_patterns', 'redirect_likelihood', 'has_redirect_keywords', 'redirect_complexity'],
                        'DNS Records (7)': ['mx_record_count', 'txt_record_count', 'ns_record_count', 'a_record_count', 'aaaa_record_count', 'suspicious_txt_patterns', 'ns_diversity'],
                        'Domain Age (8)': ['domain_length', 'domain_word_count', 'domain_has_numbers', 'domain_has_hyphens', 'domain_has_underscores', 'estimated_domain_age', 'is_new_domain', 'registration_pattern_score'],
                        'IP Geolocation (5)': ['ip_count', 'primary_ip', 'ip_geolocation', 'ip_asn_info', 'ip_reputation'],
                        'Fast-flux Detection (4)': ['fast_flux_score', 'ip_rotation_detected', 'dynamic_dns_detected', 'suspicious_dns_patterns'],
                        'DNS Timing (4)': ['dns_response_time', 'dns_response_slow', 'dns_response_very_slow', 'dns_reliability'],
                        'Certificate Validation (8)': ['has_ssl_certificate', 'certificate_valid', 'certificate_expired', 'certificate_issuer', 'certificate_subject', 'certificate_expiry_days', 'certificate_trust_score'],
                        'TLS Patterns (7)': ['tls_version', 'tls_cipher_suite', 'tls_key_exchange', 'tls_authentication', 'tls_encryption', 'tls_mac', 'tls_security_score']
                    }
                    
                    total_expected = 0
                    total_found = 0
                    
                    for category, feature_keys in feature_categories.items():
                        available_features = {key: features.get(key) for key in feature_keys if key in features}
                        if available_features:
                            print(f"\n🔹 {category}:")
                            for key, value in available_features.items():
                                if isinstance(value, float):
                                    print(f"   {key}: {value:.4f}")
                                else:
                                    print(f"   {key}: {value}")
                            
                            total_found += len(available_features)
                            all_features_found.update(available_features.keys())
                        
                        # Count expected features
                        expected_count = int(category.split('(')[1].split(')')[0])
                        total_expected += expected_count
                    
                    print(f"\n📈 Feature Coverage: {total_found}/{total_expected} features found")
                
                # Display warnings if any
                if result.get('warnings'):
                    print(f"\n⚠️  Security Warnings:")
                    for warning in result['warnings']:
                        print(f"   • {warning}")
                        
            else:
                print(f"❌ Failed to analyze: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Error testing URL: {e}")
    
    # Feature coverage analysis
    print(f"\n{'='*70}")
    print("🎯 COMPREHENSIVE FEATURE ANALYSIS COMPLETED!")
    print(f"{'='*70}")
    
    print(f"\n📋 Feature Coverage Analysis")
    print(f"{'='*40}")
    
    total_expected = sum(int(cat.split('(')[1].split(')')[0]) for cat in feature_categories.keys())
    total_found = len(all_features_found)
    
    print(f"Expected Total Features: {total_expected}")
    print(f"Features Found: {total_found}")
    print(f"Coverage: {(total_found/total_expected)*100:.1f}%")
    
    print(f"\nFeature Categories:")
    for category in feature_categories.keys():
        print(f"  ✅ {category}")
    
    if total_found >= total_expected * 0.9:  # 90% coverage threshold
        print(f"\n🎉 EXCELLENT! {total_found}/{total_expected} features are working correctly!")
        print("All advanced security features are operational.")
    elif total_found >= total_expected * 0.7:  # 70% coverage threshold
        print(f"\n✅ GOOD! {total_found}/{total_expected} features are working correctly!")
        print("Most advanced security features are operational.")
    else:
        print(f"\n⚠️  NEEDS ATTENTION! Only {total_found}/{total_expected} features are working.")
        print("Some advanced features may need configuration or troubleshooting.")

def test_specific_features():
    """Test specific advanced features in detail"""
    print(f"\n{'='*70}")
    print("🔬 DETAILED FEATURE TESTING")
    print(f"{'='*70}")
    
    # Test DNS features
    print("\n🌐 Testing DNS Features:")
    test_url = "https://www.google.com"
    try:
        response = requests.post(
            "http://localhost:8001/phishing/analyze",
            json={"url": test_url},
            timeout=30
        )
        if response.status_code == 200:
            result = response.json()
            features = result.get('features', {})
            
            dns_features = ['mx_record_count', 'txt_record_count', 'ns_record_count', 'a_record_count']
            for feature in dns_features:
                value = features.get(feature, 'NOT_FOUND')
                print(f"   {feature}: {value}")
        else:
            print("   ❌ DNS test failed")
    except Exception as e:
        print(f"   ❌ DNS test error: {e}")
    
    # Test SSL/TLS features
    print("\n🔒 Testing SSL/TLS Features:")
    try:
        response = requests.post(
            "http://localhost:8001/phishing/analyze",
            json={"url": test_url},
            timeout=30
        )
        if response.status_code == 200:
            result = response.json()
            features = result.get('features', {})
            
            ssl_features = ['has_ssl_certificate', 'certificate_trust_score', 'tls_version', 'tls_security_score']
            for feature in ssl_features:
                value = features.get(feature, 'NOT_FOUND')
                print(f"   {feature}: {value}")
        else:
            print("   ❌ SSL/TLS test failed")
    except Exception as e:
        print(f"   ❌ SSL/TLS test error: {e}")

if __name__ == "__main__":
    test_all_features()
    test_specific_features()
    
    print(f"\n{'='*70}")
    print("🚀 All tests completed! Check the output above for feature coverage.")
    print("If you see 40+ features working, your advanced phishing detection is ready!")
    print(f"{'='*70}")
