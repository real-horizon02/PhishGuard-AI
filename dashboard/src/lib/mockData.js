/**
 * PhishGuard AI - Mock Data for Dashboard
 * Realistic demonstration data for the security dashboard.
 */

const now = new Date();
const h = (hoursAgo) => new Date(now.getTime() - hoursAgo * 3600000).toISOString();
const d = (daysAgo) => new Date(now.getTime() - daysAgo * 86400000).toISOString();

export const mockIncidents = [
  {
    id: '1', domain: 'paypal-login-secure.xyz', url: 'http://paypal-login-secure.xyz/verify/account',
    risk_score: 94, threat_level: 'CRITICAL', threat_type: 'phishing',
    reasons: ['Domain is in known phishing blacklist', 'Possible impersonation of PayPal', 'Uses suspicious TLD .xyz'],
    detected_at: h(0.5)
  },
  {
    id: '2', domain: 'secure-bankofamerica.tk', url: 'http://secure-bankofamerica.tk/signin',
    risk_score: 91, threat_level: 'CRITICAL', threat_type: 'credential_harvesting',
    reasons: ['Brand impersonation detected', 'Login form with hidden inputs', 'Suspicious TLD .tk'],
    detected_at: h(1.2)
  },
  {
    id: '3', domain: 'netflix-update-billing.xyz', url: 'http://netflix-update-billing.xyz/payment',
    risk_score: 88, threat_level: 'CRITICAL', threat_type: 'phishing',
    reasons: ['Impersonation of Netflix', 'Billing/payment keywords in URL', 'No HTTPS encryption'],
    detected_at: h(2.5)
  },
  {
    id: '4', domain: 'unknown-downloads.site', url: 'http://unknown-downloads.site/invoice.exe',
    risk_score: 82, threat_level: 'CRITICAL', threat_type: 'malware',
    reasons: ['Dangerous file type: .exe', 'Download source is suspicious', 'Suspicious TLD'],
    detected_at: h(4)
  },
  {
    id: '5', domain: 'apple-id-confirm.ga', url: 'http://apple-id-confirm.ga/verify',
    risk_score: 78, threat_level: 'HIGH', threat_type: 'phishing',
    reasons: ['Apple brand impersonation', 'Suspicious domain structure', 'Verification keywords'],
    detected_at: h(5)
  },
  {
    id: '6', domain: 'crypto-airdrop-claim.tk', url: 'http://crypto-airdrop-claim.tk/claim',
    risk_score: 75, threat_level: 'HIGH', threat_type: 'phishing',
    reasons: ['Crypto scam keywords', 'Suspicious TLD', 'No HTTPS'],
    detected_at: h(7)
  },
  {
    id: '7', domain: 'suspicious-redirect.online', url: 'http://suspicious-redirect.online/go?url=xxx',
    risk_score: 65, threat_level: 'HIGH', threat_type: 'suspicious_redirect',
    reasons: ['Suspicious redirect detected', 'URL obfuscation', 'Unknown domain'],
    detected_at: h(8)
  },
  {
    id: '8', domain: 'login-microsoft.buzz', url: 'http://login-microsoft.buzz/office365',
    risk_score: 72, threat_level: 'HIGH', threat_type: 'credential_harvesting',
    reasons: ['Microsoft impersonation', 'Login keyword in domain', 'Suspicious TLD .buzz'],
    detected_at: h(12)
  },
  {
    id: '9', domain: 'free-giftcard.club', url: 'http://free-giftcard.club/amazon/prize',
    risk_score: 68, threat_level: 'HIGH', threat_type: 'phishing',
    reasons: ['Gift card scam pattern', 'Prize keyword', 'Amazon brand reference'],
    detected_at: h(18)
  },
  {
    id: '10', domain: 'document-share.site', url: 'http://document-share.site/view/doc123',
    risk_score: 52, threat_level: 'MEDIUM', threat_type: 'phishing',
    reasons: ['Document sharing phishing pattern', 'Suspicious domain', 'External scripts detected'],
    detected_at: h(24)
  },
  {
    id: '11', domain: 'webmail-login.top', url: 'http://webmail-login.top/auth',
    risk_score: 61, threat_level: 'HIGH', threat_type: 'credential_harvesting',
    reasons: ['Webmail phishing pattern', 'Suspicious TLD', 'Login form detected'],
    detected_at: h(30)
  },
  {
    id: '12', domain: 'tax-refund-gov.xyz', url: 'http://tax-refund-gov.xyz/claim',
    risk_score: 85, threat_level: 'CRITICAL', threat_type: 'phishing',
    reasons: ['Government impersonation', 'Tax refund scam', 'Suspicious TLD'],
    detected_at: h(36)
  },
];

export const mockDailyStats = [
  { day: d(6), total: 3, critical: 1, high: 1, medium: 1, avgScore: 62 },
  { day: d(5), total: 5, critical: 2, high: 2, medium: 1, avgScore: 71 },
  { day: d(4), total: 2, critical: 0, high: 1, medium: 1, avgScore: 48 },
  { day: d(3), total: 7, critical: 3, high: 2, medium: 2, avgScore: 74 },
  { day: d(2), total: 4, critical: 1, high: 2, medium: 1, avgScore: 65 },
  { day: d(1), total: 6, critical: 2, high: 3, medium: 1, avgScore: 69 },
  { day: d(0), total: 8, critical: 3, high: 3, medium: 2, avgScore: 76 },
];

export const mockThreatDistribution = [
  { name: 'Phishing', value: 42, color: '#ff1744' },
  { name: 'Credential Harvesting', value: 18, color: '#ff6d00' },
  { name: 'Malware', value: 12, color: '#d500f9' },
  { name: 'Suspicious Redirect', value: 8, color: '#ffd600' },
  { name: 'Dangerous Download', value: 6, color: '#00b0ff' },
  { name: 'Malicious Script', value: 4, color: '#76ff03' },
];

export const mockBrowsingRisk = {
  level: 'MEDIUM',
  score: 42,
  sitesVisited: 47,
  threatsDetected: 12,
  emailsScanned: 23,
  downloadsBlocked: 3,
  sessionDuration: '4h 32m',
};

export const mockRecentDomains = [
  { domain: 'google.com', risk: 2, visits: 12 },
  { domain: 'github.com', risk: 0, visits: 8 },
  { domain: 'stackoverflow.com', risk: 0, visits: 5 },
  { domain: 'paypal-login-secure.xyz', risk: 94, visits: 1 },
  { domain: 'amazon.com', risk: 3, visits: 4 },
  { domain: 'secure-bankofamerica.tk', risk: 91, visits: 1 },
  { domain: 'youtube.com', risk: 1, visits: 6 },
  { domain: 'netflix-update-billing.xyz', risk: 88, visits: 1 },
];
