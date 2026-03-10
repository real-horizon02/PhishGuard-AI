"""
PhishGuard AI - Prediction Module
Loads the trained model and provides prediction functions.
"""

import os
import joblib
from feature_extraction import extract_url_features, extract_page_features, features_to_vector, get_feature_names


# Global model cache
_model_data = None


def _load_model():
    """Load the trained model from disk."""
    global _model_data
    
    if _model_data is not None:
        return _model_data
    
    model_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'models', 'phishing_model.pkl')
    
    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model not found at {model_path}. Run train_model.py first."
        )
    
    _model_data = joblib.load(model_path)
    print(f"[✓] Model loaded (accuracy: {_model_data['accuracy']:.4f})")
    return _model_data


def predict_url(url: str, page_data: dict = None) -> dict:
    """
    Predict the phishing risk score for a URL.
    
    Args:
        url: The URL to analyze
        page_data: Optional dict with page features (has_login_form, etc.)
    
    Returns:
        dict with risk_score, threat_level, reasons, and is_phishing
    """
    model_data = _load_model()
    model = model_data['model']
    
    # Extract features
    url_features = extract_url_features(url)
    page_features = extract_page_features(page_data or {})
    feature_vector = features_to_vector(url_features, page_features)
    
    # Predict
    probabilities = model.predict_proba([feature_vector])[0]
    phishing_prob = probabilities[1]  # Probability of being phishing
    risk_score = int(round(phishing_prob * 100))
    
    # Determine threat level
    if risk_score >= 80:
        threat_level = 'CRITICAL'
    elif risk_score >= 60:
        threat_level = 'HIGH'
    elif risk_score >= 40:
        threat_level = 'MEDIUM'
    elif risk_score >= 20:
        threat_level = 'LOW'
    else:
        threat_level = 'SAFE'
    
    # Generate human-readable reasons
    reasons = _generate_reasons(url_features, page_features, risk_score)
    
    return {
        'url': url,
        'risk_score': risk_score,
        'threat_level': threat_level,
        'is_phishing': risk_score >= 50,
        'reasons': reasons,
        'features': {
            'url': url_features,
            'page': page_features,
        }
    }


def predict_batch(urls: list, page_data_list: list = None) -> list:
    """Predict risk scores for multiple URLs."""
    if page_data_list is None:
        page_data_list = [None] * len(urls)
    
    return [
        predict_url(url, page_data)
        for url, page_data in zip(urls, page_data_list)
    ]


def _generate_reasons(url_feats: dict, page_feats: dict, risk_score: int) -> list:
    """Generate human-readable explanation for the prediction."""
    reasons = []
    
    # URL-based reasons
    if url_feats.get('suspicious_tld'):
        reasons.append('Uses a suspicious top-level domain commonly associated with phishing')
    
    if url_feats.get('has_brand_with_suspicious_tld'):
        reasons.append('Contains brand name with suspicious domain — likely impersonation')
    
    if url_feats.get('brand_keyword_count', 0) > 0 and not url_feats.get('has_https'):
        reasons.append('References a known brand without HTTPS encryption')
    
    if url_feats.get('phishing_keyword_count', 0) >= 2:
        reasons.append(f'URL contains {url_feats["phishing_keyword_count"]} phishing-related keywords')
    
    if url_feats.get('has_ip_address'):
        reasons.append('Uses raw IP address instead of a domain name')
    
    if url_feats.get('url_length', 0) > 75:
        reasons.append('Unusually long URL — commonly used to hide malicious intent')
    
    if url_feats.get('num_subdomains', 0) >= 3:
        reasons.append('Excessive number of subdomains in the URL')
    
    if url_feats.get('num_hyphens', 0) >= 3:
        reasons.append('Excessive hyphens in domain — common phishing pattern')
    
    if url_feats.get('has_at_symbol'):
        reasons.append('Contains @ symbol — may redirect to a different destination')
    
    if url_feats.get('has_double_slash_redirect'):
        reasons.append('Contains redirect pattern in URL path')
    
    if url_feats.get('url_entropy', 0) > 4.5:
        reasons.append('High URL randomness — may indicate auto-generated phishing URL')
    
    if not url_feats.get('has_https'):
        reasons.append('No HTTPS encryption detected')
    
    if url_feats.get('has_shortening_service'):
        reasons.append('Uses URL shortening service — destination is hidden')
    
    # Page-based reasons
    if page_feats.get('has_login_form') and page_feats.get('num_hidden_inputs', 0) > 2:
        reasons.append('Login form with hidden input fields detected — possible credential harvesting')
    
    if page_feats.get('num_iframes', 0) > 1:
        reasons.append('Multiple iframes detected — may load malicious content')
    
    if page_feats.get('num_external_scripts', 0) > 5:
        reasons.append('Excessive external scripts loaded from unknown domains')
    
    if page_feats.get('has_redirect'):
        reasons.append('Page performs suspicious redirects')
    
    if page_feats.get('has_password_field') and page_feats.get('has_login_form'):
        reasons.append('Password input on potential phishing page')
    
    # Always provide at least one reason
    if not reasons:
        if risk_score >= 50:
            reasons.append('URL pattern matches known phishing characteristics')
        else:
            reasons.append('No significant threats detected')
    
    return reasons[:5]  # Return top 5 reasons max


if __name__ == '__main__':
    # Test predictions
    test_urls = [
        'https://www.google.com',
        'http://paypal-login-secure.xyz/verify/account',
        'https://www.amazon.com/products',
        'http://secure-bankofamerica.tk/signin/credentials',
        'https://github.com/user/repo',
    ]
    
    print("=" * 60)
    print("  PhishGuard AI - Prediction Test")
    print("=" * 60)
    
    for url in test_urls:
        result = predict_url(url)
        print(f"\nURL: {url}")
        print(f"  Risk Score: {result['risk_score']}")
        print(f"  Threat Level: {result['threat_level']}")
        print(f"  Is Phishing: {result['is_phishing']}")
        print(f"  Reasons:")
        for reason in result['reasons']:
            print(f"    • {reason}")
