"""Quick model training with 200 samples for fast verification."""
import os, sys, random
sys.stdout.reconfigure(line_buffering=True) if hasattr(sys.stdout, 'reconfigure') else None
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
from feature_extraction import extract_url_features, extract_page_features, features_to_vector, get_feature_names

random.seed(42)
np.random.seed(42)

print("[*] Generating 200 training samples...")

LEGIT = ['https://google.com', 'https://youtube.com', 'https://facebook.com', 'https://amazon.com',
         'https://apple.com', 'https://github.com', 'https://reddit.com', 'https://wikipedia.org',
         'https://linkedin.com', 'https://twitter.com', 'https://netflix.com', 'https://microsoft.com',
         'https://stackoverflow.com', 'https://medium.com', 'https://bbc.co.uk', 'https://cnn.com',
         'https://nytimes.com', 'https://spotify.com', 'https://zoom.us', 'https://slack.com',
         'https://www.google.com/search?q=test', 'https://www.amazon.com/products',
         'https://www.paypal.com/login', 'https://www.chase.com/online', 'https://mail.google.com']

PHISH = ['http://paypal-login-secure.xyz/verify', 'http://secure-bankofamerica.tk/signin',
         'http://apple-id-confirm.ga/verify', 'http://microsoft-account-verify.ml/update',
         'http://netflix-update-billing.xyz/payment', 'http://amazon-customer-verify.tk/account',
         'http://chase-secure-login.ml/authenticate', 'http://facebook-security-check.cf/confirm',
         'http://google3-security.cf/unlock', 'http://instagram-verify.xyz/login',
         'http://coinbase-verify.xyz/wallet', 'http://binance-alert.cf/secure',
         'http://dropbox-file-share.ga/view', 'http://icloud-unlock.cf/restore',
         'http://linkedin-security.ml/update', 'http://wells-fargo-alert.ga/verify',
         'http://crypto-airdrop.tk/claim', 'http://nft-mint-exclusive.ml/connect',
         'http://tax-refund-gov.xyz/form', 'http://stimulus-check.tk/apply',
         'http://login-paypal.buzz/secure/verify', 'http://192.168.1.1:8080/admin/login',
         'http://confirm-apple.site/validate/id', 'http://customer-amazon.online/helpdesk',
         'http://webmail-outlook.top/auth/signin']

records = []
names = get_feature_names()

for _ in range(4):  # 100 legit
    for url in LEGIT:
        uf = extract_url_features(url)
        pf = extract_page_features({'has_login_form': random.choice([0,0,0,1]), 'num_hidden_inputs': random.randint(0,1),
                                     'num_external_scripts': random.randint(0,3)})
        v = features_to_vector(uf, pf)
        records.append([float(x) for x in v] + [0])

for _ in range(4):  # 100 phish
    for url in PHISH:
        uf = extract_url_features(url)
        pf = extract_page_features({'has_login_form': random.choice([1,1,1,0]), 'num_hidden_inputs': random.randint(1,5),
                                     'num_iframes': random.randint(0,3), 'num_external_scripts': random.randint(2,8),
                                     'has_redirect': random.choice([0,1]), 'has_password_field': random.choice([1,1,0])})
        v = features_to_vector(uf, pf)
        records.append([float(x) for x in v] + [1])

print(f"[*] Total samples: {len(records)}")
X = np.array([r[:-1] for r in records], dtype=float)
y = np.array([r[-1] for r in records], dtype=int)

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"[*] Training: {len(X_train)}, Testing: {len(X_test)}")

rf = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)
print("[*] Training Random Forest...")
rf.fit(X_train, y_train)

acc = accuracy_score(y_test, rf.predict(X_test))
print(f"[✓] Accuracy: {acc:.4f}")

os.makedirs('../models', exist_ok=True)
joblib.dump({'model': rf, 'feature_names': names, 'accuracy': acc, 'cv_scores': [acc]},
            '../models/phishing_model.pkl')
print("[✓] Model saved to models/phishing_model.pkl")
