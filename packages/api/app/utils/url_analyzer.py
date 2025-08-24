import re
import math
from urllib.parse import urlparse, parse_qs, unquote
from typing import Dict, Any, List, Tuple
import hashlib
from collections import Counter
import unicodedata
import socket
import time
import ssl
import dns.resolver
import dns.reversename
import dns.exception
import requests
from datetime import datetime, timedelta

class URLAnalyzer:
    def __init__(self):
        # Enhanced suspicious patterns for brand impersonation
        self.suspicious_patterns = [
            'paypal', 'ebay', 'amazon', 'google', 'microsoft', 'apple', 'netflix',
            'facebook', 'twitter', 'instagram', 'linkedin', 'youtube', 'whatsapp',
            'telegram', 'discord', 'slack', 'zoom', 'teams', 'dropbox', 'onedrive',
            'gmail', 'outlook', 'yahoo', 'hotmail', 'icloud', 'github', 'gitlab',
            'bitbucket', 'stackoverflow', 'reddit', 'quora', 'medium', 'wordpress',
            'shopify', 'woocommerce', 'stripe', 'square', 'venmo', 'cashapp',
            'robinhood', 'coinbase', 'binance', 'kraken', 'metamask', 'trustwallet',
            'bankofamerica', 'chase', 'wellsfargo', 'citibank', 'usbank', 'pnc',
            'capitalone', 'americanexpress', 'discover', 'mastercard', 'visa'
        ]
        
        # Enhanced suspicious keywords
        self.suspicious_keywords = [
            'login', 'signin', 'signin', 'account', 'verify', 'confirm', 'update',
            'security', 'password', 'credential', 'authentication', 'authorization',
            'secure', 'ssl', 'certificate', 'validation', 'verification', 'check',
            'scan', 'protect', 'defend', 'guard', 'shield', 'lock', 'unlock',
            'reset', 'recover', 'restore', 'backup', 'sync', 'connect', 'link',
            'authorize', 'approve', 'grant', 'permit', 'allow', 'enable', 'activate',
            'suspend', 'block', 'ban', 'restrict', 'limit', 'quota', 'usage',
            'billing', 'payment', 'invoice', 'receipt', 'transaction', 'transfer',
            'withdraw', 'deposit', 'balance', 'statement', 'report', 'history'
        ]
        
        # Enhanced suspicious TLDs with risk scores
        self.suspicious_tlds = {
            'tk': 0.9, 'ml': 0.9, 'ga': 0.9, 'cf': 0.9, 'gq': 0.9,
            'xyz': 0.8, 'top': 0.8, 'club': 0.8, 'site': 0.8, 'online': 0.8,
            'tech': 0.7, 'app': 0.7, 'dev': 0.7, 'io': 0.6, 'ai': 0.6,
            'co': 0.5, 'cc': 0.5, 'ws': 0.5, 'biz': 0.4, 'info': 0.4
        }
        
        # Known legitimate brands for similarity comparison
        self.known_brands = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple', 'netflix',
            'paypal', 'ebay', 'github', 'twitter', 'instagram', 'linkedin',
            'youtube', 'whatsapp', 'telegram', 'discord', 'slack', 'zoom',
            'dropbox', 'gmail', 'outlook', 'yahoo', 'hotmail', 'icloud'
        ]
        
        # Common redirect patterns
        self.redirect_patterns = [
            r'redirect', r'goto', r'jump', r'link', r'url', r'forward',
            r'next', r'continue', r'proceed', r'go', r'move', r'pass',
            r'transfer', r'route', r'path', r'way', r'direction'
        ]
        
        # Language detection patterns
        self.language_patterns = {
            'english': re.compile(r'[a-zA-Z]{3,}'),
            'cyrillic': re.compile(r'[а-яА-Я]{3,}'),
            'chinese': re.compile(r'[\u4e00-\u9fff]{2,}'),
            'arabic': re.compile(r'[\u0600-\u06ff]{2,}'),
            'japanese': re.compile(r'[\u3040-\u309f\u30a0-\u30ff]{2,}'),
            'korean': re.compile(r'[\uac00-\ud7af]{2,}'),
            'thai': re.compile(r'[\u0e00-\u0e7f]{2,}'),
            'devanagari': re.compile(r'[\u0900-\u097f]{2,}')
        }
        
        # DNS resolver configuration
        self.dns_resolver = dns.resolver.Resolver()
        self.dns_resolver.timeout = 5
        self.dns_resolver.lifetime = 10
        
        # Suspicious DNS patterns
        self.suspicious_dns_patterns = [
            r'fast-flux', r'dynamic', r'rotating', r'proxy', r'vpn',
            r'tor', r'hidden', r'anonymous', r'stealth', r'cloak'
        ]
        
        # Suspicious certificate patterns
        self.suspicious_cert_patterns = [
            r'self-signed', r'expired', r'invalid', r'unknown', r'untrusted',
            r'wildcard', r'mismatch', r'revoked', r'blacklisted'
        ]

    def analyze_url(self, url: str) -> Dict[str, Any]:
        """Comprehensive URL analysis with 40+ advanced features"""
        try:
            parsed = urlparse(url)
            
            features = {}
            
            # Basic URL features
            features.update(self._extract_basic_features(url, parsed))
            
            # Advanced URL structure features
            features.update(self._extract_structure_features(url, parsed))
            
            # Security and protocol features
            features.update(self._extract_security_features(url, parsed))
            
            # Content analysis features
            features.update(self._extract_content_features(url, parsed))
            
            # Parameter and encoding features
            features.update(self._extract_parameter_features(url, parsed))
            
            # Brand similarity features
            features.update(self._extract_brand_similarity_features(url, parsed))
            
            # Character analysis features
            features.update(self._extract_character_features(url, parsed))
            
            # Language detection features
            features.update(self._extract_language_features(url, parsed))
            
            # Subdomain reputation features
            features.update(self._extract_subdomain_features(url, parsed))
            
            # TLD risk assessment
            features.update(self._extract_tld_risk_features(url, parsed))
            
            # URL complexity metrics
            features.update(self._extract_complexity_features(url, parsed))
            
            # Redirect pattern detection
            features.update(self._extract_redirect_features(url, parsed))
            
            # NEW: DNS record analysis
            features.update(self._extract_dns_features(url, parsed))
            
            # NEW: Domain age and registration patterns
            features.update(self._extract_domain_age_features(url, parsed))
            
            # NEW: IP geolocation and ASN analysis
            features.update(self._extract_ip_geolocation_features(url, parsed))
            
            # NEW: Fast-flux detection
            features.update(self._extract_fast_flux_features(url, parsed))
            
            # NEW: DNS response time analysis
            features.update(self._extract_dns_timing_features(url, parsed))
            
            # NEW: Certificate chain validation
            features.update(self._extract_certificate_features(url, parsed))
            
            # NEW: TLS handshake patterns
            features.update(self._extract_tls_features(url, parsed))
            
            return features
            
        except Exception as e:
            raise Exception(f"URL analysis failed: {str(e)}")

    def _extract_basic_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract basic URL features"""
        return {
            'url_length': len(url),
            'domain_length': len(parsed.netloc) if parsed.netloc else 0,
            'path_length': len(parsed.path) if parsed.path else 0,
            'query_length': len(parsed.query) if parsed.query else 0,
            'fragment_length': len(parsed.fragment) if parsed.fragment else 0,
            'has_https': parsed.scheme == 'https',
            'has_port': bool(parsed.port),
            'port_number': parsed.port if parsed.port else 0
        }

    def _extract_structure_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract advanced URL structure features"""
        domain_parts = parsed.netloc.split('.') if parsed.netloc else []
        
        return {
            'subdomain_count': max(0, len(domain_parts) - 2),
            'path_depth': len([p for p in parsed.path.split('/') if p]) if parsed.path else 0,
            'query_param_count': len(parse_qs(parsed.query)) if parsed.query else 0,
            'fragment_count': len(parsed.fragment.split('#')) if parsed.fragment else 1,
            'domain_levels': len(domain_parts),
            'path_segments': len([p for p in parsed.path.split('/') if p]) if parsed.path else 0,
            'has_subdomain': len(domain_parts) > 2,
            'subdomain_depth': max(0, len(domain_parts) - 2)
        }

    def _extract_security_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract security-related features"""
        return {
            'has_ip_address': bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}$', parsed.netloc)),
            'ip_address': parsed.netloc if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', parsed.netloc) else None,
            'suspicious_tld': self._check_suspicious_tld(parsed.netloc),
            'tld_risk_score': self._get_tld_risk_score(parsed.netloc),
            'uses_standard_port': self._check_standard_port(parsed.scheme, parsed.port),
            'has_authentication': '@' in parsed.netloc if parsed.netloc else False
        }

    def _extract_content_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract content analysis features"""
        suspicious_pattern_count = self._count_suspicious_patterns(url)
        suspicious_keyword_count = self._count_suspicious_keywords(url)
        
        return {
            'suspicious_patterns': suspicious_pattern_count,
            'suspicious_keywords': suspicious_keyword_count,
            'suspicious_content_score': (suspicious_pattern_count + suspicious_keyword_count) / 2,
            'brand_mentions': self._count_brand_mentions(url),
            'suspicious_ratio': (suspicious_pattern_count + suspicious_keyword_count) / len(url) if url else 0
        }

    def _extract_parameter_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract parameter and encoding analysis features"""
        if not parsed.query:
            return {
                'has_query_params': False,
                'query_encoding_score': 0,
                'suspicious_params': 0,
                'encoded_params': 0,
                'param_length_avg': 0
            }
        
        params = parse_qs(parsed.query)
        param_values = [v[0] for v in params.values() if v]
        
        return {
            'has_query_params': True,
            'query_encoding_score': self._calculate_encoding_score(parsed.query),
            'suspicious_params': self._count_suspicious_parameters(params),
            'encoded_params': self._count_encoded_parameters(parsed.query),
            'param_length_avg': sum(len(v) for v in param_values) / len(param_values) if param_values else 0,
            'param_count': len(params),
            'param_value_lengths': [len(v[0]) for v in params.values() if v],
            'has_encoded_values': '%' in parsed.query
        }

    def _extract_brand_similarity_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract brand similarity features using Jaccard and Cosine similarity"""
        domain = parsed.netloc.lower() if parsed.netloc else ''
        
        return {
            'brand_similarity_jaccard': self._calculate_jaccard_similarity(domain),
            'brand_similarity_cosine': self._calculate_cosine_similarity(domain),
            'closest_brand': self._find_closest_brand(domain),
            'brand_distance': self._calculate_brand_distance(domain),
            'brand_impersonation_score': self._calculate_impersonation_score(domain),
            'has_brand_like_patterns': self._has_brand_like_patterns(domain)
        }

    def _extract_character_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract advanced character analysis features"""
        if not url:
            return {}
        
        char_counts = Counter(url.lower())
        total_chars = len(url)
        
        return {
            'digit_ratio': sum(char_counts[c] for c in '0123456789') / total_chars,
            'special_char_ratio': sum(char_counts[c] for c in '!@#$%^&*()_+-=[]{}|;:,.<>?') / total_chars,
            'consecutive_chars': self._find_max_consecutive_chars(url),
            'consecutive_digits': self._find_max_consecutive_digits(url),
            'consecutive_special': self._find_max_consecutive_special(url),
            'char_frequency_entropy': self._calculate_char_frequency_entropy(char_counts, total_chars),
            'repeated_char_ratio': self._calculate_repeated_char_ratio(char_counts, total_chars),
            'unique_char_ratio': len(char_counts) / total_chars,
            'uppercase_ratio': sum(1 for c in url if c.isupper()) / total_chars,
            'lowercase_ratio': sum(1 for c in url if c.islower()) / total_chars
        }

    def _extract_language_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract language detection features"""
        features = {}
        
        for lang, pattern in self.language_patterns.items():
            matches = pattern.findall(url)
            features[f'{lang}_characters'] = len(''.join(matches))
            features[f'{lang}_ratio'] = len(''.join(matches)) / len(url) if url else 0
        
        # Overall language diversity
        features['language_diversity'] = sum(1 for lang in self.language_patterns.keys() 
                                           if features.get(f'{lang}_characters', 0) > 0)
        features['primary_language'] = self._detect_primary_language(features)
        
        return features

    def _extract_subdomain_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract subdomain reputation and analysis features"""
        domain_parts = parsed.netloc.split('.') if parsed.netloc else []
        subdomains = domain_parts[:-2] if len(domain_parts) > 2 else []
        
        return {
            'subdomain_reputation_score': self._calculate_subdomain_reputation(subdomains),
            'subdomain_length_avg': sum(len(sd) for sd in subdomains) / len(subdomains) if subdomains else 0,
            'subdomain_entropy': self._calculate_subdomain_entropy(subdomains),
            'suspicious_subdomains': self._count_suspicious_subdomains(subdomains),
            'subdomain_pattern_score': self._analyze_subdomain_patterns(subdomains),
            'subdomain_randomness': self._calculate_subdomain_randomness(subdomains)
        }

    def _extract_tld_risk_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract TLD risk assessment features"""
        tld = parsed.netloc.split('.')[-1] if parsed.netloc and '.' in parsed.netloc else ''
        
        return {
            'tld_risk_score': self.suspicious_tlds.get(tld.lower(), 0.1),
            'tld_reputation': self._get_tld_reputation(tld),
            'tld_age_estimate': self._estimate_tld_age(tld),
            'tld_usage_frequency': self._get_tld_usage_frequency(tld),
            'is_new_tld': self._is_new_tld(tld),
            'tld_security_score': self._calculate_tld_security_score(tld)
        }

    def _extract_complexity_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract URL complexity metrics"""
        return {
            'url_complexity_score': self._calculate_url_complexity(url, parsed),
            'structure_irregularity': self._calculate_structure_irregularity(parsed),
            'path_complexity': self._calculate_path_complexity(parsed.path),
            'query_complexity': self._calculate_query_complexity(parsed.query),
            'overall_complexity': self._calculate_overall_complexity(url, parsed)
        }

    def _extract_redirect_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract redirect pattern detection features"""
        return {
            'redirect_patterns': self._count_redirect_patterns(url),
            'redirect_likelihood': self._calculate_redirect_likelihood(url),
            'has_redirect_keywords': self._has_redirect_keywords(url),
            'redirect_complexity': self._calculate_redirect_complexity(url)
        }

    # Helper methods for advanced features
    def _calculate_jaccard_similarity(self, domain: str) -> float:
        """Calculate Jaccard similarity with known brands"""
        if not domain:
            return 0.0
        
        domain_chars = set(domain)
        max_similarity = 0.0
        
        for brand in self.known_brands:
            brand_chars = set(brand)
            intersection = len(domain_chars.intersection(brand_chars))
            union = len(domain_chars.union(brand_chars))
            similarity = intersection / union if union > 0 else 0.0
            max_similarity = max(max_similarity, similarity)
        
        return max_similarity

    def _calculate_cosine_similarity(self, domain: str) -> float:
        """Calculate Cosine similarity with known brands"""
        if not domain:
            return 0.0
        
        domain_chars = Counter(domain)
        max_similarity = 0.0
        
        for brand in self.known_brands:
            brand_chars = Counter(brand)
            
            # Calculate dot product
            dot_product = sum(domain_chars[char] * brand_chars[char] for char in set(domain_chars) & set(brand_chars))
            
            # Calculate magnitudes
            domain_magnitude = math.sqrt(sum(count ** 2 for count in domain_chars.values()))
            brand_magnitude = math.sqrt(sum(count ** 2 for count in brand_chars.values()))
            
            # Calculate cosine similarity
            if domain_magnitude > 0 and brand_magnitude > 0:
                similarity = dot_product / (domain_magnitude * brand_magnitude)
                max_similarity = max(max_similarity, similarity)
        
        return max_similarity

    def _find_closest_brand(self, domain: str) -> str:
        """Find the closest known brand to the domain"""
        if not domain:
            return ''
        
        closest_brand = ''
        min_distance = float('inf')
        
        for brand in self.known_brands:
            distance = self._levenshtein_distance(domain, brand)
            if distance < min_distance:
                min_distance = distance
                closest_brand = brand
        
        return closest_brand

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance between two strings"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]

    def _calculate_brand_distance(self, domain: str) -> float:
        """Calculate normalized distance to closest brand"""
        closest_brand = self._find_closest_brand(domain)
        if not closest_brand:
            return 1.0
        
        distance = self._levenshtein_distance(domain, closest_brand)
        max_len = max(len(domain), len(closest_brand))
        return distance / max_len if max_len > 0 else 1.0

    def _calculate_impersonation_score(self, domain: str) -> float:
        """Calculate brand impersonation likelihood score"""
        jaccard = self._calculate_jaccard_similarity(domain)
        cosine = self._calculate_cosine_similarity(domain)
        distance = self._calculate_brand_distance(domain)
        
        # Weighted combination of similarity metrics
        impersonation_score = (jaccard * 0.4 + cosine * 0.4 + (1 - distance) * 0.2)
        return min(impersonation_score, 1.0)

    def _has_brand_like_patterns(self, domain: str) -> bool:
        """Check if domain has brand-like patterns"""
        for brand in self.known_brands:
            if brand in domain or domain in brand:
                return True
            if self._levenshtein_distance(domain, brand) <= 2:
                return True
        return False

    def _calculate_encoding_score(self, query: str) -> float:
        """Calculate encoding complexity score"""
        if not query:
            return 0.0
        
        encoded_chars = query.count('%')
        total_chars = len(query)
        return encoded_chars / total_chars if total_chars > 0 else 0.0

    def _count_suspicious_parameters(self, params: Dict[str, List[str]]) -> int:
        """Count suspicious parameter names"""
        suspicious_param_keywords = ['id', 'token', 'key', 'secret', 'password', 'auth', 'login']
        count = 0
        
        for param_name in params.keys():
            param_lower = param_name.lower()
            if any(keyword in param_lower for keyword in suspicious_param_keywords):
                count += 1
        
        return count

    def _count_encoded_parameters(self, query: str) -> int:
        """Count encoded parameter values"""
        return query.count('%')

    def _find_max_consecutive_chars(self, text: str) -> int:
        """Find maximum consecutive repeated characters"""
        if not text:
            return 0
        
        max_consecutive = 1
        current_consecutive = 1
        
        for i in range(1, len(text)):
            if text[i] == text[i-1]:
                current_consecutive += 1
                max_consecutive = max(max_consecutive, current_consecutive)
            else:
                current_consecutive = 1
        
        return max_consecutive

    def _find_max_consecutive_digits(self, text: str) -> int:
        """Find maximum consecutive digits"""
        if not text:
            return 0
        
        max_consecutive = 0
        current_consecutive = 0
        
        for char in text:
            if char.isdigit():
                current_consecutive += 1
                max_consecutive = max(max_consecutive, current_consecutive)
            else:
                current_consecutive = 0
        
        return max_consecutive

    def _find_max_consecutive_special(self, text: str) -> int:
        """Find maximum consecutive special characters"""
        if not text:
            return 0
        
        special_chars = '!@#$%^&*()_+-=[]{}|;:,.<>?'
        max_consecutive = 0
        current_consecutive = 0
        
        for char in text:
            if char in special_chars:
                current_consecutive += 1
                max_consecutive = max(max_consecutive, current_consecutive)
            else:
                current_consecutive = 0
        
        return max_consecutive

    def _calculate_char_frequency_entropy(self, char_counts: Counter, total_chars: int) -> float:
        """Calculate character frequency entropy"""
        if total_chars == 0:
            return 0.0
        
        entropy = 0.0
        for count in char_counts.values():
            if count > 0:
                probability = count / total_chars
                entropy -= probability * math.log2(probability)
        
        return entropy

    def _calculate_repeated_char_ratio(self, char_counts: Counter, total_chars: int) -> float:
        """Calculate ratio of repeated characters"""
        if total_chars == 0:
            return 0.0
        
        repeated_chars = sum(count - 1 for count in char_counts.values() if count > 1)
        return repeated_chars / total_chars

    def _detect_primary_language(self, features: Dict[str, Any]) -> str:
        """Detect primary language based on character counts"""
        language_scores = {}
        
        for lang in self.language_patterns.keys():
            score = features.get(f'{lang}_characters', 0)
            language_scores[lang] = score
        
        if not language_scores:
            return 'unknown'
        
        return max(language_scores, key=language_scores.get)

    def _calculate_subdomain_reputation(self, subdomains: List[str]) -> float:
        """Calculate subdomain reputation score"""
        if not subdomains:
            return 0.0
        
        suspicious_subdomain_keywords = ['www', 'mail', 'ftp', 'admin', 'login', 'secure', 'api']
        suspicious_count = 0
        
        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            if any(keyword in subdomain_lower for keyword in suspicious_subdomain_keywords):
                suspicious_count += 1
        
        return suspicious_count / len(subdomains)

    def _calculate_subdomain_entropy(self, subdomains: List[str]) -> float:
        """Calculate subdomain entropy"""
        if not subdomains:
            return 0.0
        
        total_length = sum(len(sd) for sd in subdomains)
        if total_length == 0:
            return 0.0
        
        entropy = 0.0
        for subdomain in subdomains:
            if len(subdomain) > 0:
                probability = len(subdomain) / total_length
                entropy -= probability * math.log2(probability)
        
        return entropy

    def _count_suspicious_subdomains(self, subdomains: List[str]) -> int:
        """Count suspicious subdomains"""
        suspicious_keywords = ['admin', 'login', 'secure', 'verify', 'update', 'account']
        count = 0
        
        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            if any(keyword in subdomain_lower for keyword in suspicious_keywords):
                count += 1
        
        return count

    def _analyze_subdomain_patterns(self, subdomains: List[str]) -> float:
        """Analyze subdomain patterns for suspiciousness"""
        if not subdomains:
            return 0.0
        
        pattern_score = 0.0
        
        for subdomain in subdomains:
            # Check for random-looking subdomains
            if len(subdomain) > 10 and self._is_random_looking(subdomain):
                pattern_score += 0.3
            
            # Check for suspicious patterns
            if re.search(r'\d{3,}', subdomain):
                pattern_score += 0.2
            
            # Check for mixed case (potential obfuscation)
            if subdomain != subdomain.lower() and subdomain != subdomain.upper():
                pattern_score += 0.1
        
        return min(pattern_score, 1.0)

    def _is_random_looking(self, text: str) -> bool:
        """Check if text looks random"""
        if len(text) < 6:
            return False
        
        # Check character distribution
        char_counts = Counter(text.lower())
        unique_ratio = len(char_counts) / len(text)
        
        # Random text tends to have more unique characters
        return unique_ratio > 0.7

    def _calculate_subdomain_randomness(self, subdomains: List[str]) -> float:
        """Calculate subdomain randomness score"""
        if not subdomains:
            return 0.0
        
        randomness_scores = []
        
        for subdomain in subdomains:
            if len(subdomain) < 3:
                continue
            
            # Calculate entropy for this subdomain
            char_counts = Counter(subdomain.lower())
            entropy = 0.0
            
            for count in char_counts.values():
                if count > 0:
                    probability = count / len(subdomain)
                    entropy -= probability * math.log2(probability)
            
            # Normalize entropy (max entropy for lowercase letters is log2(26) ≈ 4.7)
            normalized_entropy = entropy / 4.7
            randomness_scores.append(normalized_entropy)
        
        return sum(randomness_scores) / len(randomness_scores) if randomness_scores else 0.0

    def _get_tld_reputation(self, tld: str) -> float:
        """Get TLD reputation score"""
        # This would typically connect to a reputation database
        # For now, return a basic score based on common knowledge
        high_reputation_tlds = ['com', 'org', 'edu', 'gov', 'net']
        medium_reputation_tlds = ['co', 'io', 'ai', 'dev', 'tech']
        
        if tld.lower() in high_reputation_tlds:
            return 0.9
        elif tld.lower() in medium_reputation_tlds:
            return 0.6
        else:
            return 0.3

    def _estimate_tld_age(self, tld: str) -> int:
        """Estimate TLD age in years (simplified)"""
        # This would typically connect to a TLD database
        # For now, return basic estimates
        old_tlds = {'com': 1985, 'org': 1985, 'net': 1985, 'edu': 1985, 'gov': 1985}
        return old_tlds.get(tld.lower(), 2010)

    def _get_tld_usage_frequency(self, tld: str) -> float:
        """Get TLD usage frequency score"""
        # This would typically connect to usage statistics
        # For now, return basic scores
        common_tlds = ['com', 'org', 'net', 'edu', 'gov']
        if tld.lower() in common_tlds:
            return 0.9
        else:
            return 0.3

    def _is_new_tld(self, tld: str) -> bool:
        """Check if TLD is relatively new"""
        # This would typically connect to a TLD database
        # For now, use basic logic
        new_tlds = {'xyz', 'top', 'club', 'site', 'online', 'tech', 'app', 'dev'}
        return tld.lower() in new_tlds

    def _calculate_tld_security_score(self, tld: str) -> float:
        """Calculate TLD security score"""
        # This would typically connect to security databases
        # For now, return basic scores
        secure_tlds = ['gov', 'edu', 'mil']
        if tld.lower() in secure_tlds:
            return 0.9
        elif tld.lower() == 'com':
            return 0.7
        else:
            return 0.5

    def _calculate_url_complexity(self, url: str, parsed) -> float:
        """Calculate overall URL complexity score"""
        complexity_factors = [
            len(url) / 100,  # Length factor
            len(parsed.path.split('/')) / 10,  # Path depth factor
            len(parse_qs(parsed.query)) / 20,  # Query parameter factor
            (1 if parsed.fragment else 0) * 0.1,  # Fragment factor
            (1 if parsed.port else 0) * 0.1,  # Port factor
        ]
        
        return min(sum(complexity_factors), 1.0)

    def _calculate_structure_irregularity(self, parsed) -> float:
        """Calculate URL structure irregularity score"""
        irregularities = 0.0
        
        # Check for unusual port usage
        if parsed.port and parsed.port not in [80, 443, 8080, 8443]:
            irregularities += 0.3
        
        # Check for unusual path patterns
        if parsed.path and len(parsed.path) > 100:
            irregularities += 0.2
        
        # Check for excessive query parameters
        if parsed.query and len(parse_qs(parsed.query)) > 10:
            irregularities += 0.2
        
        return min(irregularities, 1.0)

    def _calculate_path_complexity(self, path: str) -> float:
        """Calculate path complexity score"""
        if not path:
            return 0.0
        
        segments = [p for p in path.split('/') if p]
        complexity = 0.0
        
        for segment in segments:
            if len(segment) > 20:
                complexity += 0.2
            if re.search(r'\d{3,}', segment):
                complexity += 0.1
            if re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', segment):
                complexity += 0.1
        
        return min(complexity, 1.0)

    def _calculate_query_complexity(self, query: str) -> float:
        """Calculate query complexity score"""
        if not query:
            return 0.0
        
        complexity = 0.0
        
        # Length complexity
        if len(query) > 200:
            complexity += 0.3
        
        # Parameter count complexity
        param_count = len(parse_qs(query))
        if param_count > 10:
            complexity += 0.3
        
        # Encoding complexity
        if '%' in query:
            complexity += 0.2
        
        # Special character complexity
        special_chars = len(re.findall(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', query))
        if special_chars > 5:
            complexity += 0.2
        
        return min(complexity, 1.0)

    def _calculate_overall_complexity(self, url: str, parsed) -> float:
        """Calculate overall URL complexity score"""
        complexity_scores = [
            self._calculate_url_complexity(url, parsed),
            self._calculate_structure_irregularity(parsed),
            self._calculate_path_complexity(parsed.path),
            self._calculate_query_complexity(parsed.query)
        ]
        
        return sum(complexity_scores) / len(complexity_scores)

    def _count_redirect_patterns(self, url: str) -> int:
        """Count redirect patterns in URL"""
        if not url:
            return 0
        
        count = 0
        for pattern in self.redirect_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                count += 1
        
        return count

    def _calculate_redirect_likelihood(self, url: str) -> float:
        """Calculate likelihood of URL being a redirect"""
        redirect_score = 0.0
        
        # Check for redirect keywords
        if self._has_redirect_keywords(url):
            redirect_score += 0.4
        
        # Check for redirect patterns
        pattern_count = self._count_redirect_patterns(url)
        redirect_score += min(pattern_count * 0.2, 0.4)
        
        # Check for suspicious TLDs (often used for redirects)
        parsed = urlparse(url)
        tld = parsed.netloc.split('.')[-1] if parsed.netloc and '.' in parsed.netloc else ''
        if tld.lower() in ['tk', 'ml', 'ga', 'cf', 'gq']:
            redirect_score += 0.2
        
        return min(redirect_score, 1.0)

    def _has_redirect_keywords(self, url: str) -> bool:
        """Check if URL contains redirect keywords"""
        redirect_keywords = ['redirect', 'goto', 'jump', 'link', 'forward', 'next']
        url_lower = url.lower()
        return any(keyword in url_lower for keyword in redirect_keywords)

    def _calculate_redirect_complexity(self, url: str) -> float:
        """Calculate redirect complexity score"""
        complexity = 0.0
        
        # Check for multiple redirect indicators
        redirect_indicators = 0
        for pattern in self.redirect_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                redirect_indicators += 1
        
        if redirect_indicators > 1:
            complexity += 0.3
        
        # Check for encoded redirect parameters
        if '%' in url and any(keyword in url.lower() for keyword in ['redirect', 'goto', 'jump']):
            complexity += 0.4
        
        # Check for suspicious redirect domains
        parsed = urlparse(url)
        if parsed.netloc and any(tld in parsed.netloc.lower() for tld in ['tk', 'ml', 'ga']):
            complexity += 0.3
        
        return min(complexity, 1.0)

    def _check_suspicious_tld(self, netloc: str) -> bool:
        """Check if TLD is suspicious"""
        if not netloc or '.' not in netloc:
            return False
        
        tld = netloc.split('.')[-1].lower()
        return tld in self.suspicious_tlds

    def _get_tld_risk_score(self, netloc: str) -> float:
        """Get TLD risk score"""
        if not netloc or '.' not in netloc:
            return 0.1
        
        tld = netloc.split('.')[-1].lower()
        return self.suspicious_tlds.get(tld, 0.1)

    def _check_standard_port(self, scheme: str, port: int) -> bool:
        """Check if port is standard for the scheme"""
        if not port:
            return True
        
        standard_ports = {'http': 80, 'https': 443, 'ftp': 21, 'ssh': 22}
        return port == standard_ports.get(scheme, 0)

    def _count_suspicious_patterns(self, url: str) -> int:
        """Count suspicious patterns in URL"""
        if not url:
            return 0
        
        count = 0
        url_lower = url.lower()
        
        for pattern in self.suspicious_patterns:
            if pattern in url_lower:
                count += 1
        
        return count

    def _count_suspicious_keywords(self, url: str) -> int:
        """Count suspicious keywords in URL"""
        if not url:
            return 0
        
        count = 0
        url_lower = url.lower()
        
        for keyword in self.suspicious_keywords:
            if keyword in url_lower:
                count += 1
        
        return count

    def _count_brand_mentions(self, url: str) -> int:
        """Count brand mentions in URL"""
        if not url:
            return 0
        
        count = 0
        url_lower = url.lower()
        
        for brand in self.known_brands:
            if brand in url_lower:
                count += 1
        
        return count

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0
        
        char_counts = Counter(text)
        entropy = 0.0
        
        for count in char_counts.values():
            if count > 0:
                probability = count / len(text)
                entropy -= probability * math.log2(probability)
        
        return entropy

    # NEW: DNS Record Analysis Methods
    def _extract_dns_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract DNS record analysis features"""
        try:
            domain = parsed.netloc if parsed.netloc else ''
            if not domain or '.' not in domain:
                return {}
            
            features = {}
            
            # MX Records
            try:
                mx_records = self.dns_resolver.resolve(domain, 'MX')
                features['mx_record_count'] = len(mx_records)
                features['mx_records'] = [str(mx.exchange) for mx in mx_records]
                features['mx_priority_avg'] = sum(mx.preference for mx in mx_records) / len(mx_records)
            except:
                features['mx_record_count'] = 0
                features['mx_records'] = []
                features['mx_priority_avg'] = 0
            
            # TXT Records
            try:
                txt_records = self.dns_resolver.resolve(domain, 'TXT')
                features['txt_record_count'] = len(txt_records)
                features['txt_records'] = [str(txt) for txt in txt_records]
                features['suspicious_txt_patterns'] = self._count_suspicious_dns_patterns(features.get('txt_records', []))
            except:
                features['txt_record_count'] = 0
                features['txt_records'] = []
                features['suspicious_txt_patterns'] = 0
            
            # NS Records
            try:
                ns_records = self.dns_resolver.resolve(domain, 'NS')
                features['ns_record_count'] = len(ns_records)
                features['ns_records'] = [str(ns) for ns in ns_records]
                features['ns_diversity'] = self._calculate_ns_diversity(features.get('ns_records', []))
            except:
                features['ns_record_count'] = 0
                features['ns_records'] = []
                features['ns_diversity'] = 0
            
            # A Records
            try:
                a_records = self.dns_resolver.resolve(domain, 'A')
                features['a_record_count'] = len(a_records)
                features['a_records'] = [str(ip) for ip in a_records]
            except:
                features['a_record_count'] = 0
                features['a_records'] = []
            
            # AAAA Records (IPv6)
            try:
                aaaa_records = self.dns_resolver.resolve(domain, 'AAAA')
                features['aaaa_record_count'] = len(aaaa_records)
                features['has_ipv6'] = len(aaaa_records) > 0
            except:
                features['aaaa_record_count'] = 0
                features['has_ipv6'] = False
            
            return features
            
        except Exception as e:
            return {
                'mx_record_count': 0, 'mx_records': [], 'mx_priority_avg': 0,
                'txt_record_count': 0, 'txt_records': [], 'suspicious_txt_patterns': 0,
                'ns_record_count': 0, 'ns_records': [], 'ns_diversity': 0,
                'a_record_count': 0, 'a_records': [],
                'aaaa_record_count': 0, 'has_ipv6': False
            }

    def _extract_domain_age_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract domain age and registration pattern features"""
        try:
            domain = parsed.netloc if parsed.netloc else ''
            if not domain or '.' not in domain:
                return {}
            
            features = {}
            
            # Domain registration patterns
            features['domain_length'] = len(domain)
            features['domain_word_count'] = len(domain.split('.'))
            features['domain_has_numbers'] = any(c.isdigit() for c in domain)
            features['domain_has_hyphens'] = '-' in domain
            features['domain_has_underscores'] = '_' in domain
            
            # Estimated domain age (simplified heuristic)
            features['estimated_domain_age'] = self._estimate_domain_age(domain)
            features['is_new_domain'] = features['estimated_domain_age'] < 365  # Less than 1 year
            
            # Registration pattern analysis
            features['registration_pattern_score'] = self._analyze_registration_patterns(domain)
            
            return features
            
        except Exception as e:
            return {
                'domain_length': 0, 'domain_word_count': 0, 'domain_has_numbers': False,
                'domain_has_hyphens': False, 'domain_has_underscores': False,
                'estimated_domain_age': 0, 'is_new_domain': False,
                'registration_pattern_score': 0.0
            }

    def _extract_ip_geolocation_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract IP geolocation and ASN analysis features"""
        try:
            domain = parsed.netloc if parsed.netloc else ''
            if not domain or '.' not in domain:
                return {}
            
            features = {}
            
            # Get IP addresses
            try:
                ip_addresses = socket.gethostbyname_ex(domain)[2]
                features['ip_count'] = len(ip_addresses)
                features['primary_ip'] = ip_addresses[0] if ip_addresses else None
                
                # Basic geolocation (simplified)
                if ip_addresses:
                    features['ip_geolocation'] = self._get_basic_geolocation(ip_addresses[0])
                    features['ip_asn_info'] = self._get_basic_asn_info(ip_addresses[0])
                    features['ip_reputation'] = self._get_ip_reputation_score(ip_addresses[0])
                else:
                    features['ip_geolocation'] = {}
                    features['ip_asn_info'] = {}
                    features['ip_reputation'] = 0.5
                    
            except Exception as e:
                features['ip_count'] = 0
                features['primary_ip'] = None
                features['ip_geolocation'] = {}
                features['ip_asn_info'] = {}
                features['ip_reputation'] = 0.5
            
            return features
            
        except Exception as e:
            return {
                'ip_count': 0, 'primary_ip': None, 'ip_geolocation': {},
                'ip_asn_info': {}, 'ip_reputation': 0.5
            }

    def _extract_fast_flux_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract fast-flux detection features"""
        try:
            domain = parsed.netloc if parsed.netloc else ''
            if not domain or '.' not in domain:
                return {}
            
            features = {}
            
            # Fast-flux indicators
            features['fast_flux_score'] = self._calculate_fast_flux_score(domain)
            features['ip_rotation_detected'] = features['fast_flux_score'] > 0.7
            features['dynamic_dns_detected'] = self._detect_dynamic_dns(domain)
            
            # Suspicious DNS patterns
            features['suspicious_dns_patterns'] = self._count_suspicious_dns_patterns([domain])
            
            return features
            
        except Exception as e:
            return {
                'fast_flux_score': 0.0, 'ip_rotation_detected': False,
                'dynamic_dns_detected': False, 'suspicious_dns_patterns': 0
            }

    def _extract_dns_timing_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract DNS response time analysis features"""
        try:
            domain = parsed.netloc if parsed.netloc else ''
            if not domain or '.' not in domain:
                return {}
            
            features = {}
            
            # DNS response time measurements
            start_time = time.time()
            try:
                socket.gethostbyname(domain)
                dns_time = time.time() - start_time
                features['dns_response_time'] = dns_time
                features['dns_response_slow'] = dns_time > 1.0  # More than 1 second
                features['dns_response_very_slow'] = dns_time > 5.0  # More than 5 seconds
            except:
                features['dns_response_time'] = -1
                features['dns_response_slow'] = False
                features['dns_response_very_slow'] = False
            
            # DNS reliability
            features['dns_reliability'] = self._calculate_dns_reliability(domain)
            
            return features
            
        except Exception as e:
            return {
                'dns_response_time': -1, 'dns_response_slow': False,
                'dns_response_very_slow': False, 'dns_reliability': 0.5
            }

    def _extract_certificate_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract certificate chain validation features"""
        try:
            if parsed.scheme != 'https':
                return {
                    'has_ssl_certificate': False, 'certificate_valid': False,
                    'certificate_expired': False, 'certificate_self_signed': False,
                    'certificate_issuer': None, 'certificate_subject': None,
                    'certificate_expiry_days': -1, 'certificate_trust_score': 0.0
                }
            
            domain = parsed.netloc if parsed.netloc else ''
            if not domain:
                return {}
            
            features = {}
            
            try:
                # SSL certificate analysis
                context = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        
                        features['has_ssl_certificate'] = True
                        features['certificate_valid'] = True
                        features['certificate_issuer'] = dict(x[0] for x in cert['issuer'])
                        features['certificate_subject'] = dict(x[0] for x in cert['subject'])
                        
                        # Check expiration
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_until_expiry = (not_after - datetime.now()).days
                        features['certificate_expiry_days'] = days_until_expiry
                        features['certificate_expired'] = days_until_expiry < 0
                        
                        # Trust score calculation
                        features['certificate_trust_score'] = self._calculate_certificate_trust_score(cert)
                        
            except Exception as e:
                features['has_ssl_certificate'] = False
                features['certificate_valid'] = False
                features['certificate_expired'] = False
                features['certificate_issuer'] = None
                features['certificate_subject'] = None
                features['certificate_expiry_days'] = -1
                features['certificate_trust_score'] = 0.0
            
            return features
            
        except Exception as e:
            return {
                'has_ssl_certificate': False, 'certificate_valid': False,
                'certificate_expired': False, 'certificate_issuer': None,
                'certificate_subject': None, 'certificate_expiry_days': -1,
                'certificate_trust_score': 0.0
            }

    def _extract_tls_features(self, url: str, parsed) -> Dict[str, Any]:
        """Extract TLS handshake pattern features"""
        try:
            if parsed.scheme != 'https':
                return {
                    'tls_version': None, 'tls_cipher_suite': None,
                    'tls_key_exchange': None, 'tls_authentication': None,
                    'tls_encryption': None, 'tls_mac': None,
                    'tls_security_score': 0.0
                }
            
            domain = parsed.netloc if parsed.netloc else ''
            if not domain:
                return {}
            
            features = {}
            
            try:
                # TLS handshake analysis
                context = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cipher = ssock.cipher()
                        features['tls_version'] = ssock.version()
                        features['tls_cipher_suite'] = cipher[0] if cipher else None
                        features['tls_key_exchange'] = cipher[1] if cipher else None
                        features['tls_authentication'] = cipher[2] if cipher else None
                        
                        # Parse cipher suite components
                        if cipher and cipher[0]:
                            cipher_parts = cipher[0].split('_')
                            if len(cipher_parts) >= 3:
                                features['tls_encryption'] = cipher_parts[-2]
                                features['tls_mac'] = cipher_parts[-1]
                        
                        # Security score calculation
                        features['tls_security_score'] = self._calculate_tls_security_score(
                            features.get('tls_version'), features.get('tls_cipher_suite')
                        )
                        
            except Exception as e:
                features['tls_version'] = None
                features['tls_cipher_suite'] = None
                features['tls_key_exchange'] = None
                features['tls_authentication'] = None
                features['tls_encryption'] = None
                features['tls_mac'] = None
                features['tls_security_score'] = 0.0
            
            return features
            
        except Exception as e:
            return {
                'tls_version': None, 'tls_cipher_suite': None,
                'tls_key_exchange': None, 'tls_authentication': None,
                'tls_encryption': None, 'tls_mac': None,
                'tls_security_score': 0.0
            }

    # Helper methods for new features
    def _count_suspicious_dns_patterns(self, records: List[str]) -> int:
        """Count suspicious patterns in DNS records"""
        count = 0
        for record in records:
            record_lower = record.lower()
            for pattern in self.suspicious_dns_patterns:
                if re.search(pattern, record_lower, re.IGNORECASE):
                    count += 1
        return count

    def _calculate_ns_diversity(self, ns_records: List[str]) -> float:
        """Calculate nameserver diversity score"""
        if not ns_records:
            return 0.0
        
        # Check if nameservers are from different providers
        providers = set()
        for ns in ns_records:
            if 'cloudflare' in ns.lower():
                providers.add('cloudflare')
            elif 'godaddy' in ns.lower():
                providers.add('godaddy')
            elif 'namecheap' in ns.lower():
                providers.add('namecheap')
            elif 'google' in ns.lower():
                providers.add('google')
            else:
                providers.add('other')
        
        return len(providers) / len(ns_records)

    def _estimate_domain_age(self, domain: str) -> int:
        """Estimate domain age in days (simplified heuristic)"""
        # This is a simplified heuristic - in production, you'd use WHOIS data
        suspicious_indicators = 0
        
        if any(tld in domain.lower() for tld in ['tk', 'ml', 'ga', 'cf', 'gq']):
            suspicious_indicators += 1
        
        if len(domain) > 30:
            suspicious_indicators += 1
        
        if re.search(r'\d{3,}', domain):
            suspicious_indicators += 1
        
        # Return estimated age based on indicators
        if suspicious_indicators >= 2:
            return 30  # Likely new
        elif suspicious_indicators == 1:
            return 180  # Possibly new
        else:
            return 1000  # Likely established

    def _analyze_registration_patterns(self, domain: str) -> float:
        """Analyze domain registration patterns for suspiciousness"""
        score = 0.0
        
        # Check for random-looking patterns
        if len(domain) > 25:
            score += 0.3
        
        # Check for excessive numbers
        digit_count = sum(1 for c in domain if c.isdigit())
        if digit_count > len(domain) * 0.3:
            score += 0.2
        
        # Check for mixed case (potential obfuscation)
        if domain != domain.lower() and domain != domain.upper():
            score += 0.1
        
        # Check for suspicious TLDs
        if any(tld in domain.lower() for tld in ['tk', 'ml', 'ga', 'cf', 'gq']):
            score += 0.4
        
        return min(score, 1.0)

    def _get_basic_geolocation(self, ip: str) -> Dict[str, Any]:
        """Get basic IP geolocation information"""
        try:
            # This would typically use a geolocation service
            # For now, return basic information
            return {
                'country': 'Unknown',
                'region': 'Unknown',
                'city': 'Unknown',
                'isp': 'Unknown',
                'latitude': 0.0,
                'longitude': 0.0
            }
        except:
            return {
                'country': 'Unknown',
                'region': 'Unknown',
                'city': 'Unknown',
                'isp': 'Unknown',
                'latitude': 0.0,
                'longitude': 0.0
            }

    def _get_basic_asn_info(self, ip: str) -> Dict[str, Any]:
        """Get basic ASN information"""
        try:
            # This would typically use an ASN lookup service
            # For now, return basic information
            return {
                'asn': 'Unknown',
                'asn_name': 'Unknown',
                'asn_description': 'Unknown'
            }
        except:
            return {
                'asn': 'Unknown',
                'asn_name': 'Unknown',
                'asn_description': 'Unknown'
            }

    def _get_ip_reputation_score(self, ip: str) -> float:
        """Get IP reputation score"""
        try:
            # This would typically use a reputation service
            # For now, return a basic score
            return 0.5
        except:
            return 0.5

    def _calculate_fast_flux_score(self, domain: str) -> float:
        """Calculate fast-flux detection score"""
        score = 0.0
        
        try:
            # Check for multiple IP addresses
            ip_addresses = socket.gethostbyname_ex(domain)[2]
            if len(ip_addresses) > 3:
                score += 0.4
            
            # Check for suspicious TLDs (often used in fast-flux)
            if any(tld in domain.lower() for tld in ['tk', 'ml', 'ga', 'cf', 'gq']):
                score += 0.3
            
            # Check for dynamic DNS patterns
            if self._detect_dynamic_dns(domain):
                score += 0.3
                
        except:
            pass
        
        return min(score, 1.0)

    def _detect_dynamic_dns(self, domain: str) -> bool:
        """Detect if domain uses dynamic DNS services"""
        dynamic_dns_indicators = [
            'dyndns', 'no-ip', 'dynu', 'freedns', 'changeip',
            'duckdns', 'afraid', 'tunnelbroker', 'tunnelr'
        ]
        
        domain_lower = domain.lower()
        return any(indicator in domain_lower for indicator in dynamic_dns_indicators)

    def _calculate_dns_reliability(self, domain: str) -> float:
        """Calculate DNS reliability score"""
        try:
            # Test multiple DNS queries
            success_count = 0
            total_tests = 3
            
            for _ in range(total_tests):
                try:
                    socket.gethostbyname(domain)
                    success_count += 1
                except:
                    pass
                time.sleep(0.1)
            
            return success_count / total_tests
            
        except:
            return 0.5

    def _calculate_certificate_trust_score(self, cert: Dict) -> float:
        """Calculate SSL certificate trust score"""
        score = 0.0
        
        try:
            # Check expiration
            not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            days_until_expiry = (not_after - datetime.now()).days
            
            if days_until_expiry > 30:
                score += 0.3
            elif days_until_expiry > 0:
                score += 0.1
            
            # Check issuer (simplified)
            issuer = str(cert.get('issuer', ''))
            if 'Let\'s Encrypt' in issuer or 'DigiCert' in issuer or 'Comodo' in issuer:
                score += 0.4
            elif 'self-signed' not in issuer.lower():
                score += 0.2
            
            # Check subject alternative names
            if 'subjectAltName' in cert:
                score += 0.3
                
        except:
            pass
        
        return min(score, 1.0)

    def _calculate_tls_security_score(self, tls_version: str, cipher_suite: str) -> float:
        """Calculate TLS security score"""
        score = 0.0
        
        try:
            # Check TLS version
            if tls_version == 'TLSv1.3':
                score += 0.5
            elif tls_version == 'TLSv1.2':
                score += 0.3
            elif tls_version == 'TLSv1.1':
                score += 0.1
            
            # Check cipher suite strength
            if cipher_suite:
                if 'AES256' in cipher_suite:
                    score += 0.3
                elif 'AES128' in cipher_suite:
                    score += 0.2
                
                if 'GCM' in cipher_suite:
                    score += 0.2
                elif 'CBC' in cipher_suite:
                    score += 0.1
                    
        except:
            pass
        
        return min(score, 1.0)
