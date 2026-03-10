-- ============================================================
-- PhishGuard AI - Supabase Database Schema
-- Run this SQL in your Supabase SQL Editor
-- ============================================================

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ============================================================
-- Users Table
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
  id UUID DEFAULT uuid_generate_v4() PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT,
  avatar_url TEXT,
  settings JSONB DEFAULT '{
    "notifications": true,
    "auto_block": false,
    "sensitivity": "medium",
    "real_time_scan": true
  }'::jsonb,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================
-- Incidents Table
-- Stores detected security threats
-- ============================================================
CREATE TABLE IF NOT EXISTS incidents (
  id UUID DEFAULT uuid_generate_v4() PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  domain TEXT NOT NULL,
  url TEXT NOT NULL,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  threat_level TEXT NOT NULL CHECK (threat_level IN ('SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  threat_type TEXT DEFAULT 'phishing' CHECK (threat_type IN ('phishing', 'malware', 'credential_harvesting', 'suspicious_redirect', 'dangerous_download', 'malicious_script', 'other')),
  reasons JSONB DEFAULT '[]'::jsonb,
  page_features JSONB DEFAULT '{}'::jsonb,
  action_taken TEXT DEFAULT 'detected' CHECK (action_taken IN ('detected', 'blocked', 'user_proceeded', 'reported')),
  detected_at TIMESTAMPTZ DEFAULT NOW(),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Index for fast queries
CREATE INDEX IF NOT EXISTS idx_incidents_detected_at ON incidents(detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_threat_level ON incidents(threat_level);
CREATE INDEX IF NOT EXISTS idx_incidents_domain ON incidents(domain);
CREATE INDEX IF NOT EXISTS idx_incidents_user_id ON incidents(user_id);

-- ============================================================
-- Threat Reports Table
-- User-submitted threat reports
-- ============================================================
CREATE TABLE IF NOT EXISTS threat_reports (
  id UUID DEFAULT uuid_generate_v4() PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  domain TEXT NOT NULL,
  url TEXT,
  report_type TEXT NOT NULL CHECK (report_type IN ('phishing', 'malware', 'scam', 'impersonation', 'other')),
  description TEXT,
  evidence JSONB DEFAULT '{}'::jsonb,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending', 'reviewing', 'confirmed', 'dismissed')),
  reviewed_by UUID REFERENCES users(id),
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_reports_status ON threat_reports(status);
CREATE INDEX IF NOT EXISTS idx_threat_reports_domain ON threat_reports(domain);

-- ============================================================
-- Threat Intelligence Table
-- Known threat indicators from various sources
-- ============================================================
CREATE TABLE IF NOT EXISTS threat_intelligence (
  id UUID DEFAULT uuid_generate_v4() PRIMARY KEY,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('domain', 'ip', 'url', 'hash', 'email')),
  indicator_value TEXT NOT NULL,
  threat_level TEXT NOT NULL CHECK (threat_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  threat_category TEXT DEFAULT 'phishing',
  source TEXT DEFAULT 'community',
  confidence REAL DEFAULT 0.8 CHECK (confidence >= 0 AND confidence <= 1),
  first_seen TIMESTAMPTZ DEFAULT NOW(),
  last_seen TIMESTAMPTZ DEFAULT NOW(),
  is_active BOOLEAN DEFAULT TRUE,
  metadata JSONB DEFAULT '{}'::jsonb,
  added_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_intel_unique ON threat_intelligence(indicator_type, indicator_value);
CREATE INDEX IF NOT EXISTS idx_threat_intel_active ON threat_intelligence(is_active, threat_level);

-- ============================================================
-- Analytics View
-- Pre-computed stats for the dashboard
-- ============================================================
CREATE OR REPLACE VIEW incident_stats AS
SELECT
  date_trunc('day', detected_at) AS day,
  COUNT(*) AS total_incidents,
  COUNT(*) FILTER (WHERE threat_level = 'CRITICAL') AS critical_count,
  COUNT(*) FILTER (WHERE threat_level = 'HIGH') AS high_count,
  COUNT(*) FILTER (WHERE threat_level = 'MEDIUM') AS medium_count,
  COUNT(*) FILTER (WHERE threat_level = 'LOW') AS low_count,
  ROUND(AVG(risk_score), 1) AS avg_risk_score,
  COUNT(DISTINCT domain) AS unique_domains
FROM incidents
GROUP BY date_trunc('day', detected_at)
ORDER BY day DESC;

-- ============================================================
-- Row Level Security (RLS)
-- ============================================================
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE threat_reports ENABLE ROW LEVEL SECURITY;

-- Public read for threat intelligence
ALTER TABLE threat_intelligence ENABLE ROW LEVEL SECURITY;

-- Allow anonymous inserts for incidents (from extension)
CREATE POLICY "Allow anonymous inserts" ON incidents
  FOR INSERT WITH CHECK (true);

-- Allow anonymous reads for incidents
CREATE POLICY "Allow anonymous reads" ON incidents
  FOR SELECT USING (true);

-- Allow anonymous inserts for reports
CREATE POLICY "Allow anonymous inserts" ON threat_reports
  FOR INSERT WITH CHECK (true);

-- Allow public read on threat intelligence
CREATE POLICY "Allow public reads" ON threat_intelligence
  FOR SELECT USING (is_active = true);

-- ============================================================
-- Enable Realtime for live dashboard updates
-- ============================================================
ALTER PUBLICATION supabase_realtime ADD TABLE incidents;

-- ============================================================
-- Sample data for demonstration
-- ============================================================
INSERT INTO threat_intelligence (indicator_type, indicator_value, threat_level, threat_category, source, confidence) VALUES
  ('domain', 'paypal-login-secure.xyz', 'CRITICAL', 'phishing', 'phishguard', 0.99),
  ('domain', 'secure-bankofamerica.tk', 'CRITICAL', 'phishing', 'phishguard', 0.98),
  ('domain', 'apple-id-confirm.ga', 'HIGH', 'phishing', 'phishguard', 0.95),
  ('domain', 'microsoft-account-verify.ml', 'CRITICAL', 'phishing', 'phishguard', 0.97),
  ('domain', 'netflix-update-billing.xyz', 'HIGH', 'phishing', 'phishguard', 0.93),
  ('domain', 'amazon-customer-verify.tk', 'CRITICAL', 'phishing', 'phishguard', 0.96),
  ('domain', 'coinbase-verify-account.xyz', 'HIGH', 'phishing', 'community', 0.91),
  ('domain', 'crypto-airdrop-claim.tk', 'HIGH', 'scam', 'community', 0.89),
  ('ip', '185.220.101.1', 'HIGH', 'malware', 'threat_feed', 0.85),
  ('ip', '192.42.116.16', 'MEDIUM', 'suspicious', 'threat_feed', 0.75);
