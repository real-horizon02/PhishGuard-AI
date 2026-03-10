/**
 * PhishGuard AI - Popup Script
 * Handles popup UI interactions and data display.
 */

document.addEventListener('DOMContentLoaded', async () => {
  // Get current tab info
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const currentUrl = tab?.url || '';
  
  // Set current domain
  try {
    const domain = new URL(currentUrl).hostname;
    document.getElementById('current-domain').textContent = domain || 'New Tab';
  } catch {
    document.getElementById('current-domain').textContent = 'New Tab';
  }

  // Load session data
  loadSessionData();
  
  // Analyze current page
  analyzeCurrentPage(currentUrl);

  // Button handlers
  document.getElementById('btn-scan').addEventListener('click', () => {
    analyzeCurrentPage(currentUrl, true);
  });

  document.getElementById('btn-dashboard').addEventListener('click', () => {
    chrome.tabs.create({ url: 'http://localhost:5173' });
  });
});


/**
 * Load session data from background script.
 */
function loadSessionData() {
  chrome.runtime.sendMessage({ type: 'GET_SESSION_DATA' }, (data) => {
    if (!data) return;

    document.getElementById('stat-threats').textContent = data.threatCount || 0;
    document.getElementById('stat-sites').textContent = data.visitedCount || 0;
    document.getElementById('stat-session').textContent = `${data.sessionDuration || 0}m`;
    
    const riskLevel = data.level || 'SAFE';
    const riskLevelEl = document.getElementById('stat-risk-level');
    riskLevelEl.textContent = riskLevel;
    riskLevelEl.setAttribute('data-level', riskLevel);

    // Update threats list
    if (data.threats && data.threats.length > 0) {
      renderThreats(data.threats);
    }

    document.getElementById('threat-count').textContent = data.threatCount || 0;
  });
}


/**
 * Analyze the current page.
 */
function analyzeCurrentPage(url, forceScan = false) {
  if (!url || url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) {
    updateGauge(0, 'SAFE');
    return;
  }

  const scoreEl = document.getElementById('risk-score');
  const levelEl = document.getElementById('threat-level');
  scoreEl.textContent = '...';
  levelEl.textContent = 'Analyzing...';

  chrome.runtime.sendMessage(
    { type: 'ANALYZE_URL', url },
    (result) => {
      if (!result) {
        updateGauge(0, 'N/A');
        return;
      }

      updateGauge(result.risk_score, result.threat_level);
      
      if (forceScan && result.risk_score >= 40) {
        // Flash the gauge for attention
        document.querySelector('.gauge-container').classList.add('gauge-alert');
        setTimeout(() => {
          document.querySelector('.gauge-container').classList.remove('gauge-alert');
        }, 2000);
      }
    }
  );
}


/**
 * Update the risk gauge visualization.
 */
function updateGauge(score, level) {
  const scoreEl = document.getElementById('risk-score');
  const levelEl = document.getElementById('threat-level');
  const arcEl = document.getElementById('gauge-arc');
  const needleEl = document.getElementById('gauge-needle');

  // Animate score counter
  animateCounter(scoreEl, score);
  
  levelEl.textContent = level;
  levelEl.setAttribute('data-level', level);

  // Calculate arc dashoffset (251 = full arc length)
  const offset = 251 - (251 * score / 100);
  arcEl.style.transition = 'stroke-dashoffset 1s cubic-bezier(0.4, 0, 0.2, 1)';
  arcEl.setAttribute('stroke-dashoffset', offset);

  // Rotate needle (-90 = 0%, 90 = 100%)
  const rotation = -90 + (180 * score / 100);
  needleEl.style.transition = 'transform 1s cubic-bezier(0.4, 0, 0.2, 1)';
  needleEl.setAttribute('transform', `rotate(${rotation}, 100, 110)`);

  // Update colors
  const container = document.querySelector('.gauge-container');
  container.setAttribute('data-level', level);
}


/**
 * Animate a number counter.
 */
function animateCounter(element, target) {
  let current = 0;
  const step = Math.max(1, Math.ceil(target / 30));
  const interval = setInterval(() => {
    current += step;
    if (current >= target) {
      current = target;
      clearInterval(interval);
    }
    element.textContent = current;
  }, 30);
}


/**
 * Render threats list.
 */
function renderThreats(threats) {
  const container = document.getElementById('threats-list');
  
  if (!threats || threats.length === 0) {
    container.innerHTML = `
      <div class="no-threats">
        <span class="no-threats-icon">✅</span>
        <span>No threats detected this session</span>
      </div>
    `;
    return;
  }

  const recentThreats = threats.slice(-5).reverse();
  
  container.innerHTML = recentThreats.map(threat => {
    const domain = threat.domain || 'Unknown';
    const icon = threat.risk_score >= 80 ? '🔴' : threat.risk_score >= 60 ? '🟠' : '🟡';
    const time = threat.timestamp ? new Date(threat.timestamp).toLocaleTimeString() : '';
    
    return `
      <div class="threat-item" data-level="${threat.threat_level}">
        <div class="threat-icon">${icon}</div>
        <div class="threat-info">
          <div class="threat-domain">${domain}</div>
          <div class="threat-reason">${threat.reasons?.[0] || 'Suspicious activity'}</div>
        </div>
        <div class="threat-meta">
          <div class="threat-score">${threat.risk_score}</div>
          <div class="threat-time">${time}</div>
        </div>
      </div>
    `;
  }).join('');
}
