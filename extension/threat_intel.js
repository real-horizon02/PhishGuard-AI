/**
 * PhishGuard AI - Threat Intelligence Module (Local)
 * Fast local blacklist/keyword matching before ML analysis.
 */

const ThreatIntel = (() => {
  // Known phishing/malicious domains
  const BLACKLIST_DOMAINS = new Set([
    'paypal-login-secure.xyz', 'paypa1-verify.com', 'secure-bankofamerica.tk',
    'microsoft-account-verify.ml', 'apple-id-confirm.ga', 'googl3-security.cf',
    'netflix-update-billing.xyz', 'amazon-customer-verify.tk', 'chase-secure-login.ml',
    'wells-fargo-alert.ga', 'facebook-security-check.cf', 'instagram-verify-account.xyz',
    'twitter-confirm-login.tk', 'linkedin-security-update.ml', 'dropbox-file-share.ga',
    'icloud-unlock-device.cf', 'steam-community-trade.xyz', 'whatsapp-verify.tk',
    'snapchat-account-confirm.ml', 'yahoo-mail-security.ga', 'outlook-verify-identity.cf',
    'binance-security-alert.cf', 'coinbase-verify-account.xyz', 'crypto-airdrop-claim.tk',
  ]);

  // Suspicious TLDs
  const SUSPICIOUS_TLDS = new Set([
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.buzz',
    '.club', '.work', '.click', '.link', '.online', '.site', '.space',
    '.fun', '.icu', '.monster'
  ]);

  // Phishing keywords
  const PHISHING_KEYWORDS = [
    'verify', 'confirm', 'secure', 'login', 'signin', 'sign-in',
    'account', 'update', 'suspend', 'alert', 'unlock', 'restore',
    'recover', 'validate', 'authenticate', 'credential', 'password',
    'billing', 'payment', 'invoice', 'refund', 'reward', 'prize',
    'winner', 'lottery', 'gift-card', 'urgent', 'expire', 'click-here'
  ];

  // Brand names often spoofed
  const BRAND_KEYWORDS = [
    'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
    'facebook', 'instagram', 'chase', 'wellsfargo', 'bankofamerica',
    'dropbox', 'icloud', 'linkedin', 'coinbase', 'binance'
  ];

  // Dangerous file extensions
  const DANGEROUS_EXTENSIONS = new Set([
    '.exe', '.bat', '.cmd', '.scr', '.pif', '.com', '.vbs', '.vbe',
    '.js', '.jse', '.wsf', '.wsh', '.msi', '.msp', '.dll', '.cpl',
    '.hta', '.inf', '.reg', '.ps1', '.psm1', '.psd1'
  ]);

  /**
   * Check a domain against local threat intelligence.
   */
  function checkDomain(domain) {
    domain = domain.toLowerCase().replace(/^www\./, '');
    
    const result = {
      blacklisted: false,
      suspiciousTld: false,
      phishingKeywords: [],
      brandKeywords: [],
      riskBoost: 0,
      reasons: []
    };

    // Check blacklist
    if (BLACKLIST_DOMAINS.has(domain)) {
      result.blacklisted = true;
      result.riskBoost += 50;
      result.reasons.push('Domain is in known phishing blacklist');
    }

    // Check TLD
    const tld = '.' + domain.split('.').pop();
    if (SUSPICIOUS_TLDS.has(tld)) {
      result.suspiciousTld = true;
      result.riskBoost += 15;
      result.reasons.push('Uses suspicious top-level domain');
    }

    // Check phishing keywords
    PHISHING_KEYWORDS.forEach(kw => {
      if (domain.includes(kw)) {
        result.phishingKeywords.push(kw);
      }
    });
    if (result.phishingKeywords.length >= 2) {
      result.riskBoost += 20;
      result.reasons.push(`Contains phishing keywords: ${result.phishingKeywords.join(', ')}`);
    }

    // Check brand spoofing
    BRAND_KEYWORDS.forEach(brand => {
      if (domain.includes(brand)) {
        result.brandKeywords.push(brand);
      }
    });
    if (result.brandKeywords.length > 0 && (result.suspiciousTld || result.phishingKeywords.length > 0)) {
      result.riskBoost += 25;
      result.reasons.push(`Possible impersonation of: ${result.brandKeywords.join(', ')}`);
    }

    return result;
  }

  /**
   * Check if a file download is potentially dangerous.
   */
  function checkDownload(filename, sourceUrl) {
    const result = {
      dangerous: false,
      reasons: [],
      riskBoost: 0
    };

    const ext = '.' + filename.split('.').pop().toLowerCase();

    if (DANGEROUS_EXTENSIONS.has(ext)) {
      result.dangerous = true;
      result.riskBoost += 40;
      result.reasons.push(`Dangerous file type: ${ext}`);
    }

    // Double extension check (e.g., invoice.pdf.exe)
    const parts = filename.split('.');
    if (parts.length > 2) {
      const lastExt = '.' + parts[parts.length - 1].toLowerCase();
      if (DANGEROUS_EXTENSIONS.has(lastExt)) {
        result.riskBoost += 30;
        result.reasons.push('Double file extension detected — likely disguised malware');
      }
    }

    if (sourceUrl) {
      const domainCheck = checkDomain(new URL(sourceUrl).hostname);
      if (domainCheck.blacklisted || domainCheck.riskBoost >= 30) {
        result.dangerous = true;
        result.riskBoost += 30;
        result.reasons.push('Download source is suspicious');
      }
    }

    return result;
  }

  /**
   * Quick URL risk assessment using local intel only.
   */
  function quickCheck(url) {
    try {
      const parsed = new URL(url);
      const domainResult = checkDomain(parsed.hostname);
      
      let riskScore = Math.min(domainResult.riskBoost, 100);
      
      // Additional URL checks
      if (url.length > 100) riskScore += 5;
      if ((url.match(/-/g) || []).length >= 3) riskScore += 10;
      if (parsed.hostname.match(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/)) riskScore += 20;

      return {
        riskScore: Math.min(riskScore, 100),
        threatLevel: riskScore >= 80 ? 'CRITICAL' : riskScore >= 60 ? 'HIGH' : riskScore >= 40 ? 'MEDIUM' : riskScore >= 20 ? 'LOW' : 'SAFE',
        reasons: domainResult.reasons,
        blacklisted: domainResult.blacklisted
      };
    } catch {
      return { riskScore: 0, threatLevel: 'SAFE', reasons: [], blacklisted: false };
    }
  }

  return { checkDomain, checkDownload, quickCheck, DANGEROUS_EXTENSIONS };
})();

// Make available for content script
if (typeof window !== 'undefined') {
  window.ThreatIntel = ThreatIntel;
}
