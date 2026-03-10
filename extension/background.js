/**
 * PhishGuard AI - Background Service Worker
 * Handles web navigation monitoring, download interception, and API communication.
 */

const API_URL = 'http://localhost:5000';
const SUPABASE_URL = 'YOUR_SUPABASE_URL';
const SUPABASE_KEY = 'YOUR_SUPABASE_ANON_KEY';

// ============================================================
// Browsing History & Risk Tracking
// ============================================================

const sessionData = {
  visitedDomains: [],
  threats: [],
  riskScores: [],
  startTime: Date.now()
};

/**
 * Get current browsing risk level.
 */
function getBrowsingRiskLevel() {
  if (sessionData.riskScores.length === 0) return { level: 'SAFE', score: 0 };
  
  const avgScore = sessionData.riskScores.reduce((a, b) => a + b, 0) / sessionData.riskScores.length;
  const maxScore = Math.max(...sessionData.riskScores);
  const threatCount = sessionData.threats.length;
  
  // Weighted combined score
  const combined = (avgScore * 0.3) + (maxScore * 0.4) + (threatCount * 10 * 0.3);
  const finalScore = Math.min(Math.round(combined), 100);
  
  let level = 'SAFE';
  if (finalScore >= 80) level = 'CRITICAL';
  else if (finalScore >= 60) level = 'HIGH';
  else if (finalScore >= 40) level = 'MEDIUM';
  else if (finalScore >= 20) level = 'LOW';
  
  return { level, score: finalScore, threatCount, sitesVisited: sessionData.visitedDomains.length };
}


// ============================================================
// URL Analysis
// ============================================================

/**
 * Analyze a URL using the AI engine API.
 */
async function analyzeUrl(url, pageData = null) {
  try {
    const response = await fetch(`${API_URL}/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, page_data: pageData })
    });
    
    if (!response.ok) throw new Error(`API returned ${response.status}`);
    return await response.json();
  } catch (error) {
    console.log('[PhishGuard] AI API unavailable, using local analysis');
    return localAnalysis(url);
  }
}

/**
 * Fallback local analysis when API is unavailable.
 */
function localAnalysis(url) {
  try {
    const parsed = new URL(url);
    const domain = parsed.hostname.toLowerCase();
    let riskScore = 0;
    const reasons = [];
    
    // Check suspicious TLD
    const suspiciousTlds = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.buzz', '.club', '.online', '.site'];
    const tld = '.' + domain.split('.').pop();
    if (suspiciousTlds.includes(tld)) {
      riskScore += 25;
      reasons.push('Suspicious top-level domain');
    }
    
    // Check for brand spoofing
    const brands = ['paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix', 'facebook', 'chase', 'bankofamerica'];
    const brandMatches = brands.filter(b => domain.includes(b));
    if (brandMatches.length > 0 && !domain.endsWith('.com') && !domain.endsWith('.org') && !domain.endsWith('.net')) {
      riskScore += 30;
      reasons.push(`Possible impersonation of ${brandMatches.join(', ')}`);
    }
    
    // Check phishing keywords in URL
    const keywords = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'password', 'credential'];
    const kwCount = keywords.filter(kw => url.toLowerCase().includes(kw)).length;
    if (kwCount >= 2) {
      riskScore += 20;
      reasons.push(`Contains ${kwCount} phishing-related keywords`);
    }
    
    // URL structure
    if (url.length > 100) { riskScore += 5; reasons.push('Abnormally long URL'); }
    if (!parsed.protocol.startsWith('https')) { riskScore += 10; reasons.push('No HTTPS encryption'); }
    if (domain.match(/^\d+\.\d+\.\d+\.\d+$/)) { riskScore += 25; reasons.push('Uses IP address instead of domain'); }
    if ((domain.match(/-/g) || []).length >= 3) { riskScore += 15; reasons.push('Excessive hyphens in domain'); }
    
    riskScore = Math.min(riskScore, 100);
    
    if (reasons.length === 0) reasons.push('No significant threats detected');
    
    return {
      url,
      risk_score: riskScore,
      threat_level: riskScore >= 80 ? 'CRITICAL' : riskScore >= 60 ? 'HIGH' : riskScore >= 40 ? 'MEDIUM' : riskScore >= 20 ? 'LOW' : 'SAFE',
      is_phishing: riskScore >= 50,
      reasons
    };
  } catch {
    return { url, risk_score: 0, threat_level: 'SAFE', is_phishing: false, reasons: ['Unable to analyze URL'] };
  }
}


// ============================================================
// Web Navigation Monitoring
// ============================================================

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return; // Only main frame
  
  const url = details.url;
  if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) return;
  
  try {
    const domain = new URL(url).hostname;
    sessionData.visitedDomains.push(domain);
    
    const result = await analyzeUrl(url);
    sessionData.riskScores.push(result.risk_score);
    
    if (result.risk_score >= 50) {
      sessionData.threats.push({
        url,
        domain,
        risk_score: result.risk_score,
        threat_level: result.threat_level,
        reasons: result.reasons,
        timestamp: new Date().toISOString()
      });
      
      // Store in extension storage
      await chrome.storage.local.set({
        threats: sessionData.threats,
        lastThreat: sessionData.threats[sessionData.threats.length - 1]
      });
      
      // Show notification for high threats
      if (result.risk_score >= 70) {
        chrome.notifications.create(`threat-${Date.now()}`, {
          type: 'basic',
          iconUrl: 'icons/icon128.png',
          title: '⚠️ PhishGuard AI - Threat Detected!',
          message: `${result.threat_level} risk (${result.risk_score}/100) on ${domain}\n${result.reasons[0]}`,
          priority: 2
        });
      }
      
      // Send to content script for in-page warning
      try {
        await chrome.tabs.sendMessage(details.tabId, {
          type: 'THREAT_DETECTED',
          data: result
        });
      } catch (e) {
        // Content script may not be loaded yet
      }
      
      // Store incident in Supabase (if configured)
      storeIncident(result);
    }
    
    // Update badge
    updateBadge(result.risk_score, details.tabId);
    
  } catch (error) {
    console.error('[PhishGuard] Navigation analysis error:', error);
  }
});


// ============================================================
// Download Monitoring
// ============================================================

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  const filename = downloadItem.filename || downloadItem.url.split('/').pop() || 'unknown';
  const sourceUrl = downloadItem.url;
  
  // Check dangerous extensions
  const dangerousExts = ['.exe', '.bat', '.cmd', '.scr', '.pif', '.vbs', '.msi', '.dll', '.hta', '.ps1'];
  const ext = '.' + filename.split('.').pop().toLowerCase();
  
  let riskScore = 0;
  const reasons = [];
  
  if (dangerousExts.includes(ext)) {
    riskScore += 40;
    reasons.push(`Potentially dangerous file type: ${ext}`);
  }
  
  // Check source domain
  const urlResult = await analyzeUrl(sourceUrl);
  if (urlResult.risk_score >= 40) {
    riskScore += urlResult.risk_score * 0.5;
    reasons.push(`Download source has risk score: ${urlResult.risk_score}`);
  }
  
  // Double extension
  const parts = filename.split('.');
  if (parts.length > 2 && dangerousExts.includes('.' + parts[parts.length - 1].toLowerCase())) {
    riskScore += 30;
    reasons.push('Double file extension — likely disguised malware');
  }
  
  riskScore = Math.min(Math.round(riskScore), 100);
  
  if (riskScore >= 50) {
    chrome.notifications.create(`download-${Date.now()}`, {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: '⚠️ PhishGuard AI - Dangerous Download!',
      message: `File: ${filename}\nRisk Score: ${riskScore}/100\n${reasons[0]}`,
      priority: 2
    });
    
    sessionData.threats.push({
      type: 'download',
      filename,
      url: sourceUrl,
      risk_score: riskScore,
      reasons,
      timestamp: new Date().toISOString()
    });
    
    await chrome.storage.local.set({ threats: sessionData.threats });
  }
});


// ============================================================
// Badge Updates
// ============================================================

function updateBadge(riskScore, tabId) {
  let color, text;
  
  if (riskScore >= 80) {
    color = '#FF1744';
    text = '!!';
  } else if (riskScore >= 60) {
    color = '#FF6D00';
    text = '!';
  } else if (riskScore >= 40) {
    color = '#FFD600';
    text = '?';
  } else {
    color = '#00E676';
    text = '✓';
  }
  
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}


// ============================================================
// Supabase Integration
// ============================================================

async function storeIncident(result) {
  if (SUPABASE_URL === 'YOUR_SUPABASE_URL') return; // Not configured
  
  try {
    await fetch(`${SUPABASE_URL}/rest/v1/incidents`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'apikey': SUPABASE_KEY,
        'Authorization': `Bearer ${SUPABASE_KEY}`
      },
      body: JSON.stringify({
        domain: new URL(result.url).hostname,
        url: result.url,
        risk_score: result.risk_score,
        threat_level: result.threat_level,
        threat_type: 'phishing',
        reasons: result.reasons,
        detected_at: new Date().toISOString()
      })
    });
  } catch (error) {
    console.error('[PhishGuard] Supabase storage error:', error);
  }
}


// ============================================================
// Message Handler (from content script & popup)
// ============================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE_URL') {
    analyzeUrl(message.url, message.pageData)
      .then(result => sendResponse(result))
      .catch(err => sendResponse({ error: err.message }));
    return true; // async response
  }
  
  if (message.type === 'ANALYZE_BATCH') {
    Promise.all(message.urls.map(url => analyzeUrl(url)))
      .then(results => sendResponse({ results }))
      .catch(err => sendResponse({ error: err.message }));
    return true;
  }
  
  if (message.type === 'GET_SESSION_DATA') {
    sendResponse({
      ...getBrowsingRiskLevel(),
      threats: sessionData.threats.slice(-20),
      visitedCount: sessionData.visitedDomains.length,
      sessionDuration: Math.round((Date.now() - sessionData.startTime) / 60000)
    });
    return false;
  }
  
  if (message.type === 'GET_PAGE_RISK') {
    analyzeUrl(message.url, message.pageData)
      .then(result => sendResponse(result))
      .catch(err => sendResponse({ error: err.message }));
    return true;
  }
  
  if (message.type === 'PAGE_FEATURES') {
    // Received page analysis from content script
    analyzeUrl(message.url, message.features)
      .then(result => {
        sessionData.riskScores.push(result.risk_score);
        if (result.risk_score >= 50) {
          sessionData.threats.push({
            url: message.url,
            domain: new URL(message.url).hostname,
            ...result,
            timestamp: new Date().toISOString()
          });
          chrome.storage.local.set({ threats: sessionData.threats });
        }
        sendResponse(result);
      })
      .catch(err => sendResponse({ error: err.message }));
    return true;
  }
});


// ============================================================
// Alarm for periodic cleanup
// ============================================================

chrome.alarms.create('sessionCleanup', { periodInMinutes: 60 });

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'sessionCleanup') {
    // Keep only last 100 entries
    if (sessionData.riskScores.length > 100) {
      sessionData.riskScores = sessionData.riskScores.slice(-100);
    }
    if (sessionData.visitedDomains.length > 100) {
      sessionData.visitedDomains = sessionData.visitedDomains.slice(-100);
    }
  }
});

console.log('[PhishGuard AI] Background service worker initialized');
