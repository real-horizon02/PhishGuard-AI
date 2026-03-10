"""
PhishGuard AI - Feature Extraction Engine
Extracts features from URLs and webpage metadata for ML classification.
"""

import re
import math
from urllib.parse import urlparse


# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.buzz',
    '.club', '.work', '.click', '.link', '.info', '.online',
    '.site', '.website', '.space', '.fun', '.icu', '.monster'
}

# Legitimate brand keywords often spoofed
BRAND_KEYWORDS = [
    'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
    'facebook', 'instagram', 'twitter', 'linkedin', 'dropbox',
    'icloud', 'chase', 'wellsfargo', 'bankofamerica', 'citibank',
    'hsbc', 'steam', 'whatsapp', 'snapchat', 'yahoo', 'outlook',
    'coinbase', 'binance', 'blockchain'
]

# Phishing action keywords
PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'verify', 'confirm', 'secure',
    'account', 'update', 'suspend', 'alert', 'unlock', 'restore',
    'recover', 'validate', 'authenticate', 'credential', 'password',
    'billing', 'payment', 'invoice', 'refund', 'reward', 'prize',
    'winner', 'lottery', 'gift-card', 'free', 'urgent', 'expire',
    'limited', 'act-now', 'click-here', 'submit'
]


def extract_url_features(url: str) -> dict:
    """Extract numerical features from a URL for ML classification."""
    
    try:
        parsed = urlparse(url if '://' in url else f'http://{url}')
    except Exception:
        parsed = urlparse(f'http://{url}')
    
    domain = parsed.netloc or parsed.path.split('/')[0]
    path = parsed.path or ''
    full_url = url.lower()
    
    features = {}
    
    # === URL Structure Features ===
    features['url_length'] = len(url)
    features['domain_length'] = len(domain)
    features['path_length'] = len(path)
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_underscores'] = url.count('_')
    features['num_slashes'] = url.count('/')
    features['num_digits_in_domain'] = sum(c.isdigit() for c in domain)
    features['num_special_chars'] = sum(not c.isalnum() and c not in './-_:' for c in url)
    features['has_https'] = 1 if parsed.scheme == 'https' else 0
    features['has_ip_address'] = 1 if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain) else 0
    features['has_port'] = 1 if ':' in domain and not domain.startswith('[') else 0
    features['num_subdomains'] = max(0, domain.count('.') - 1)
    features['has_at_symbol'] = 1 if '@' in url else 0
    features['has_double_slash_redirect'] = 1 if '//' in path else 0
    
    # === Query/Fragment Features ===
    features['query_length'] = len(parsed.query)
    features['num_query_params'] = parsed.query.count('=')
    features['has_fragment'] = 1 if parsed.fragment else 0
    
    # === TLD Features ===
    tld = '.' + domain.split('.')[-1] if '.' in domain else ''
    features['suspicious_tld'] = 1 if tld.lower() in SUSPICIOUS_TLDS else 0
    
    # === Entropy (randomness measure) ===
    features['url_entropy'] = _calculate_entropy(url)
    features['domain_entropy'] = _calculate_entropy(domain)
    
    # === Brand Spoofing Detection ===
    brand_count = sum(1 for brand in BRAND_KEYWORDS if brand in full_url)
    features['brand_keyword_count'] = brand_count
    features['has_brand_with_suspicious_tld'] = 1 if brand_count > 0 and features['suspicious_tld'] else 0
    
    # === Phishing Keyword Detection ===
    phishing_count = sum(1 for kw in PHISHING_KEYWORDS if kw in full_url)
    features['phishing_keyword_count'] = phishing_count
    
    # === Character Distribution ===
    features['digit_ratio'] = sum(c.isdigit() for c in url) / max(len(url), 1)
    features['alpha_ratio'] = sum(c.isalpha() for c in url) / max(len(url), 1)
    features['special_ratio'] = sum(not c.isalnum() for c in url) / max(len(url), 1)
    
    # === Suspicious Patterns ===
    features['has_hex_chars'] = 1 if re.search(r'%[0-9a-fA-F]{2}', url) else 0
    features['consecutive_digits'] = len(max(re.findall(r'\d+', domain), key=len, default=''))
    features['has_shortening_service'] = 1 if any(s in domain for s in ['bit.ly', 'goo.gl', 'tinyurl', 't.co', 'ow.ly', 'is.gd']) else 0
    
    return features


def _calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    
    return round(entropy, 4)


def extract_page_features(page_data: dict) -> dict:
    """
    Extract features from webpage metadata.
    page_data should contain keys like:
      - has_login_form, num_hidden_inputs, num_iframes,
        num_external_scripts, has_redirect, num_forms
    """
    features = {}
    features['has_login_form'] = page_data.get('has_login_form', 0)
    features['num_hidden_inputs'] = page_data.get('num_hidden_inputs', 0)
    features['num_iframes'] = page_data.get('num_iframes', 0)
    features['num_external_scripts'] = page_data.get('num_external_scripts', 0)
    features['has_redirect'] = page_data.get('has_redirect', 0)
    features['num_forms'] = page_data.get('num_forms', 0)
    features['has_password_field'] = page_data.get('has_password_field', 0)
    features['has_file_upload'] = page_data.get('has_file_upload', 0)
    
    return features


def get_feature_names():
    """Return ordered list of feature names used by the model."""
    sample = extract_url_features('http://example.com')
    page_sample = extract_page_features({})
    return list(sample.keys()) + list(page_sample.keys())


def features_to_vector(url_features: dict, page_features: dict = None) -> list:
    """Convert feature dicts to an ordered feature vector."""
    if page_features is None:
        page_features = extract_page_features({})
    
    combined = {**url_features, **page_features}
    names = get_feature_names()
    return [combined.get(name, 0) for name in names]


if __name__ == '__main__':
    # Test feature extraction
    test_urls = [
        'https://www.google.com',
        'http://paypal-login-secure.xyz/verify/account',
        'https://192.168.1.1:8080/admin',
        'http://bit.ly/2xYz3Ab',
        'https://secure-bankofamerica.tk/signin/credentials',
    ]
    
    for url in test_urls:
        feats = extract_url_features(url)
        print(f"\n{'='*60}")
        print(f"URL: {url}")
        print(f"Features ({len(feats)}):")
        for k, v in feats.items():
            print(f"  {k}: {v}")
