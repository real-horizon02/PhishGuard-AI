"""
PhishGuard AI - Model Training Script
Trains an ensemble classifier (Random Forest + Gradient Boosting) for phishing URL detection.
"""

import os
import sys
import random
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib

from feature_extraction import extract_url_features, extract_page_features, features_to_vector, get_feature_names


# ============================================================
# Synthetic Data Generation
# ============================================================

LEGIT_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'apple.com',
    'microsoft.com', 'netflix.com', 'linkedin.com', 'twitter.com', 'instagram.com',
    'github.com', 'stackoverflow.com', 'reddit.com', 'wikipedia.org', 'yahoo.com',
    'outlook.com', 'paypal.com', 'ebay.com', 'bbc.co.uk', 'nytimes.com',
    'cnn.com', 'walmart.com', 'target.com', 'bestbuy.com', 'chase.com',
    'bankofamerica.com', 'wellsfargo.com', 'dropbox.com', 'zoom.us', 'slack.com',
    'notion.so', 'figma.com', 'adobe.com', 'spotify.com', 'twitch.tv',
    'medium.com', 'dev.to', 'heroku.com', 'vercel.app', 'netlify.app',
]

LEGIT_PATHS = [
    '/', '/about', '/contact', '/blog', '/products', '/help', '/login',
    '/signup', '/pricing', '/features', '/docs', '/api', '/settings',
    '/profile', '/dashboard', '/search', '/news', '/support', '/terms',
    '/privacy', '/careers', '/en/home', '/store', '/download',
]

PHISHING_TEMPLATES = [
    'http://{brand}-login-secure.{tld}/verify/account',
    'http://secure-{brand}.{tld}/signin/credentials',
    'http://{brand}-account-verify.{tld}/update',
    'http://{brand}-security-alert.{tld}/confirm',
    'http://{brand}-billing-update.{tld}/payment',
    'http://www.{brand}-support.{tld}/recover-account',
    'http://{brand}-password-reset.{tld}/authenticate',
    'http://{brand}.{tld}/login/secure/update',
    'http://login-{brand}.{tld}/account/verify',
    'http://{brand}-invoice.{tld}/billing/refund',
    'http://{brand}-reward.{tld}/prize/claim',
    'http://customer-{brand}.{tld}/helpdesk',
    'http://{brand}-unlock.{tld}/restore/access',
    'http://confirm-{brand}.{tld}/validate',
    'http://{random}.{tld}/{brand}/login',
]

PHISHING_BRANDS = [
    'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
    'facebook', 'chase', 'wellsfargo', 'bankofamerica', 'dropbox',
    'icloud', 'linkedin', 'instagram', 'coinbase', 'binance',
]

PHISHING_TLDS = ['xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'buzz', 'club', 'online', 'site']


def generate_random_string(length=8):
    chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
    return ''.join(random.choice(chars) for _ in range(length))


def generate_legit_urls(count=2500):
    """Generate realistic legitimate URLs."""
    urls = []
    for _ in range(count):
        domain = random.choice(LEGIT_DOMAINS)
        path = random.choice(LEGIT_PATHS)
        scheme = 'https' if random.random() > 0.1 else 'http'
        
        # Sometimes add query params
        query = ''
        if random.random() > 0.7:
            query = f'?q={generate_random_string(5)}'
            if random.random() > 0.5:
                query += f'&page={random.randint(1, 10)}'
        
        # Sometimes add www
        www = 'www.' if random.random() > 0.5 else ''
        
        url = f'{scheme}://{www}{domain}{path}{query}'
        urls.append(url)
    
    return urls


def generate_phishing_urls(count=2500):
    """Generate realistic phishing URLs."""
    urls = []
    for _ in range(count):
        template = random.choice(PHISHING_TEMPLATES)
        brand = random.choice(PHISHING_BRANDS)
        tld = random.choice(PHISHING_TLDS)
        rand_str = generate_random_string(random.randint(5, 12))
        
        url = template.format(brand=brand, tld=tld, random=rand_str)
        
        # Sometimes add more suspicious elements
        if random.random() > 0.6:
            url += f'/{generate_random_string(6)}'
        if random.random() > 0.7:
            url += f'?id={generate_random_string(10)}&token={generate_random_string(16)}'
        
        urls.append(url)
    
    return urls


def generate_page_features(is_phishing: bool) -> dict:
    """Generate synthetic page features."""
    if is_phishing:
        return {
            'has_login_form': 1 if random.random() > 0.3 else 0,
            'num_hidden_inputs': random.randint(1, 8) if random.random() > 0.4 else 0,
            'num_iframes': random.randint(1, 4) if random.random() > 0.5 else 0,
            'num_external_scripts': random.randint(2, 10) if random.random() > 0.3 else random.randint(0, 2),
            'has_redirect': 1 if random.random() > 0.4 else 0,
            'num_forms': random.randint(1, 4),
            'has_password_field': 1 if random.random() > 0.3 else 0,
            'has_file_upload': 1 if random.random() > 0.8 else 0,
        }
    else:
        return {
            'has_login_form': 1 if random.random() > 0.8 else 0,
            'num_hidden_inputs': random.randint(0, 2) if random.random() > 0.7 else 0,
            'num_iframes': random.randint(0, 1) if random.random() > 0.8 else 0,
            'num_external_scripts': random.randint(0, 3),
            'has_redirect': 1 if random.random() > 0.9 else 0,
            'num_forms': random.randint(0, 2),
            'has_password_field': 1 if random.random() > 0.85 else 0,
            'has_file_upload': 1 if random.random() > 0.9 else 0,
        }


def generate_dataset(n_samples=5000):
    """Generate complete training dataset."""
    print(f"[*] Generating {n_samples} training samples...")
    
    n_legit = n_samples // 2
    n_phish = n_samples - n_legit
    
    legit_urls = generate_legit_urls(n_legit)
    phish_urls = generate_phishing_urls(n_phish)
    
    records = []
    
    for url in legit_urls:
        url_feats = extract_url_features(url)
        page_feats = generate_page_features(is_phishing=False)
        vector = features_to_vector(url_feats, page_feats)
        records.append(vector + [0])  # label=0 for legitimate
    
    for url in phish_urls:
        url_feats = extract_url_features(url)
        page_feats = generate_page_features(is_phishing=True)
        vector = features_to_vector(url_feats, page_feats)
        records.append(vector + [1])  # label=1 for phishing
    
    columns = get_feature_names() + ['label']
    df = pd.DataFrame(records, columns=columns)
    
    # Ensure all columns are numeric
    for col in df.columns:
        df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
    
    return df


# ============================================================
# Model Training
# ============================================================

def train_model():
    """Train the phishing detection ensemble model."""
    
    print("=" * 60)
    print("  PhishGuard AI - Model Training")
    print("=" * 60)
    
    # Generate dataset
    df = generate_dataset(2000)
    
    print(f"\n[*] Dataset shape: {df.shape}")
    print(f"[*] Label distribution:\n{df['label'].value_counts().to_string()}")
    
    # Split features and labels
    X = df.drop('label', axis=1).values
    y = df['label'].values
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"\n[*] Training set: {X_train.shape[0]} samples")
    print(f"[*] Test set: {X_test.shape[0]} samples")
    
    # Create ensemble classifier
    rf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    
    gb = GradientBoostingClassifier(
        n_estimators=80,
        max_depth=6,
        learning_rate=0.1,
        min_samples_split=5,
        random_state=42
    )
    
    ensemble = VotingClassifier(
        estimators=[('rf', rf), ('gb', gb)],
        voting='soft'
    )
    
    # Train
    print("\n[*] Training ensemble model (Random Forest + Gradient Boosting)...")
    ensemble.fit(X_train, y_train)
    
    # Evaluate
    y_pred = ensemble.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\n{'='*60}")
    print(f"  MODEL EVALUATION")
    print(f"{'='*60}")
    print(f"\n  Accuracy: {accuracy:.4f}")
    print(f"\n  Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    
    print(f"  Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"    TN={cm[0][0]}  FP={cm[0][1]}")
    print(f"    FN={cm[1][0]}  TP={cm[1][1]}")
    
    # Cross-validation (3-fold for speed)
    print(f"\n[*] Running 3-fold cross-validation...")
    cv_scores = cross_val_score(ensemble, X, y, cv=3, scoring='accuracy')
    print(f"  CV Accuracy: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
    
    # Save model
    model_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'models')
    os.makedirs(model_dir, exist_ok=True)
    model_path = os.path.join(model_dir, 'phishing_model.pkl')
    
    joblib.dump({
        'model': ensemble,
        'feature_names': get_feature_names(),
        'accuracy': accuracy,
        'cv_scores': cv_scores.tolist(),
    }, model_path)
    
    print(f"\n[✓] Model saved to: {model_path}")
    print(f"[✓] Training complete!")
    
    return ensemble


if __name__ == '__main__':
    random.seed(42)
    np.random.seed(42)
    train_model()
