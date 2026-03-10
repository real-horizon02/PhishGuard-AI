# 🛡️ PhishGuard AI — Intelligent Web Threat Detection System

> **Real-time AI-powered browser protection against phishing, malicious links, credential harvesting, and dangerous downloads.**

---

## 🏗️ Architecture

```
Chrome Extension  →  Feature Extraction Engine  →  AI Threat Detection Model
       ↓                                                      ↓
  User Browser   ←  Real-time Alerts              Supabase Backend
                                                          ↓
                                              Security Dashboard (SOC)
```

## 📁 Project Structure

```
PhishGuard AI/
├── ai-engine/                 # Python ML model + API server
│   ├── feature_extraction.py  # 30+ URL/page feature extraction
│   ├── train_model.py         # Ensemble classifier training
│   ├── predict.py             # Risk prediction module
│   ├── server.py              # Flask API server
│   └── requirements.txt
│
├── extension/                 # Chrome Extension (Manifest V3)
│   ├── manifest.json          # Extension configuration
│   ├── background.js          # Service worker (navigation, downloads)
│   ├── content.js             # Page analysis, link scanning, form detection
│   ├── content.css            # Injected styles (tooltips, warnings)
│   ├── popup.html/js/css      # Extension popup UI
│   ├── threat_intel.js        # Local blacklist matching
│   ├── supabase_client.js     # Backend communication
│   └── icons/                 # Extension icons
│
├── dashboard/                 # React Security Dashboard
│   ├── src/
│   │   ├── App.jsx            # SOC-style main layout
│   │   ├── components/        # ThreatGauge, ThreatStats, AttackTimeline, etc.
│   │   └── lib/               # Supabase client, mock data
│   ├── package.json
│   └── vite.config.js
│
├── supabase/                  # Database & Edge Functions
│   ├── schema.sql             # Tables: users, incidents, threat_reports, etc.
│   └── edge-functions/        # Serverless URL analysis
│
├── threat_intelligence/       # Threat Intel Data
│   ├── blacklist_domains.txt
│   ├── blacklist_ips.txt
│   └── phishing_keywords.txt
│
├── models/                    # Trained ML models
│   └── phishing_model.pkl     # (generated after training)
│
└── README.md
```

---

## 🚀 Quick Start

### 1. AI Engine

```bash
cd ai-engine
pip install -r requirements.txt

# Train the model
python train_model.py

# Start the API server
python server.py
```

The AI server runs on `http://localhost:5000` with endpoints:
- `POST /analyze` — Analyze a single URL
- `POST /analyze-batch` — Batch analyze multiple URLs
- `GET /health` — Health check

### 2. Chrome Extension

1. Open Chrome → `chrome://extensions/`
2. Enable **Developer mode** (top-right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. The PhishGuard AI icon appears in your toolbar

### 3. Security Dashboard

```bash
cd dashboard
npm install
npm run dev
```

Dashboard opens at `http://localhost:5173`

### 4. Supabase Setup (Optional)

1. Create a project at [supabase.com](https://supabase.com).
2. Run `supabase/schema.sql` in the SQL Editor to set up the database.
3. Configure environment variables. We have already pre-filled the **Supabase URL** in the following files:
   - [.env](file:///e:/PhishGuard%20AI/.env) (Root)
   - [dashboard/.env](file:///e:/PhishGuard%20AI/dashboard/.env) (Vite-prefix)
4. **Action Required**: Open these `.env` files and replace `your-anon-key-here` with your **Project API Key** (Anon Key) from the Supabase Dashboard.
5. Update Supabase keys in the extension if using the cloud backend:
   - `extension/background.js`
   - `extension/supabase_client.js`

---

## 🎯 Key Features

### Real-Time Browsing Protection
- Monitors all visited websites
- Calculates real-time browsing risk score
- Shows badge indicator on the extension icon

### Pre-Click Link Analysis
- Scans all links on every webpage
- Displays risk badges beside suspicious links
- Hover tooltips with threat details

### Email Phishing Detection
- Supports Gmail, Outlook Web, Yahoo Mail
- Scans email content and links
- Alerts on suspicious sender domains

### File Download Security
- Intercepts file downloads
- Checks for dangerous file types (`.exe`, `.bat`, `.scr`, etc.)
- Verifies download source reputation

### Sensitive Action Protection
- Detects password and credit card inputs
- Warns before form submission on suspicious sites
- Full-screen security warning overlay

### AI-Powered Detection
- 30+ URL and webpage features extracted
- Random Forest + Gradient Boosting ensemble classifier
- Risk score 0–100 with human-readable reasons

### SOC-Style Dashboard
- Dark mode cybersecurity theme
- Animated threat gauge
- Attack timeline with severity colors
- Threat analytics charts (Recharts)
- Sortable incident table
- Real-time updates via Supabase

---

## 🧠 AI Model

The phishing detection model uses an **ensemble** of Random Forest and Gradient Boosting classifiers trained on synthetic data with realistic phishing patterns.

**Features extracted:**
- URL structure (length, dots, hyphens, special chars)
- Domain analysis (TLD, subdomains, entropy)
- Brand spoofing detection (PayPal, Apple, Google, etc.)
- Phishing keyword matching
- Page analysis (login forms, hidden inputs, iframes, external scripts)

**Output:**
```json
{
  "risk_score": 94,
  "threat_level": "CRITICAL",
  "is_phishing": true,
  "reasons": [
    "Domain is in known phishing blacklist",
    "Possible impersonation of PayPal",
    "Uses suspicious top-level domain"
  ]
}
```

---

## 🔒 Threat Intelligence

Local threat intelligence includes:
- **50+ known phishing domains**
- **30+ malicious IP addresses**
- **70+ phishing URL keywords**

These provide instant pre-ML detection for known threats.

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Chrome Extension | JavaScript, Manifest V3 |
| AI Engine | Python, Scikit-learn, Flask |
| Dashboard | React 18, Vite, Tailwind CSS 4, Recharts |
| Backend | Supabase (PostgreSQL, Auth, Realtime, Edge Functions) |
| ML Model | Random Forest + Gradient Boosting Ensemble |

---

## 📋 API Reference

### `POST /analyze`
```json
{
  "url": "http://paypal-login-secure.xyz/verify",
  "page_data": {
    "has_login_form": 1,
    "num_hidden_inputs": 3
  }
}
```

### `POST /analyze-batch`
```json
{
  "urls": [
    "https://google.com",
    "http://paypal-login-secure.xyz"
  ]
}
```

### `POST /threat-intel/check`
```json
{
  "domain": "paypal-login-secure.xyz"
}
```

---

## 📄 License

MIT License — Built for hackathon demonstration purposes.

---

<p align="center">
  <strong>🛡️ PhishGuard AI</strong> — Protecting users from threats they can't see.
</p>
