/**
 * PhishGuard AI - Content Script
 * Injected into all web pages for link scanning, form detection, email phishing detection,
 * and sensitive action monitoring.
 */

(function() {
  'use strict';

  // Prevent double injection
  if (window.__phishguard_injected) return;
  window.__phishguard_injected = true;

  const SCAN_INTERVAL = 5000; // Re-scan every 5 seconds for dynamic content
  const HOVER_DELAY = 300;

  // ============================================================
  // Page Feature Extraction
  // ============================================================

  function extractPageFeatures() {
    const features = {
      has_login_form: 0,
      num_hidden_inputs: 0,
      num_iframes: 0,
      num_external_scripts: 0,
      has_redirect: 0,
      num_forms: 0,
      has_password_field: 0,
      has_file_upload: 0
    };

    // Forms
    const forms = document.querySelectorAll('form');
    features.num_forms = forms.length;

    // Password fields
    const passwordFields = document.querySelectorAll('input[type="password"]');
    features.has_password_field = passwordFields.length > 0 ? 1 : 0;

    // Login forms (forms with password fields)
    forms.forEach(form => {
      if (form.querySelector('input[type="password"]')) {
        features.has_login_form = 1;
      }
    });

    // Hidden inputs
    features.num_hidden_inputs = document.querySelectorAll('input[type="hidden"]').length;

    // Iframes
    features.num_iframes = document.querySelectorAll('iframe').length;

    // External scripts
    const scripts = document.querySelectorAll('script[src]');
    const currentDomain = window.location.hostname;
    scripts.forEach(script => {
      try {
        const scriptDomain = new URL(script.src).hostname;
        if (scriptDomain !== currentDomain) {
          features.num_external_scripts++;
        }
      } catch {}
    });

    // File uploads
    features.has_file_upload = document.querySelectorAll('input[type="file"]').length > 0 ? 1 : 0;

    // Meta redirect
    const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
    if (metaRefresh) features.has_redirect = 1;

    return features;
  }

  // ============================================================
  // Link Scanning & Risk Badges
  // ============================================================

  const scannedLinks = new WeakSet();

  function scanLinks() {
    const links = document.querySelectorAll('a[href]');
    const newLinks = [];

    links.forEach(link => {
      if (scannedLinks.has(link)) return;
      scannedLinks.add(link);

      const href = link.href;
      if (!href || href.startsWith('javascript:') || href.startsWith('#') || href.startsWith('mailto:')) return;

      newLinks.push({ element: link, url: href });

      // Add hover tooltip
      link.addEventListener('mouseenter', () => handleLinkHover(link, href));
    });

    // Batch analyze new links
    if (newLinks.length > 0) {
      const urls = newLinks.map(l => l.url).slice(0, 50); // Limit batch size
      
      chrome.runtime.sendMessage(
        { type: 'ANALYZE_BATCH', urls },
        (response) => {
          if (!response || !response.results) return;
          
          response.results.forEach((result, i) => {
            if (i < newLinks.length && result.risk_score >= 40) {
              addRiskBadge(newLinks[i].element, result);
            }
          });
        }
      );
    }
  }

  function addRiskBadge(linkElement, result) {
    // Don't add badge if already present
    if (linkElement.querySelector('.phishguard-badge')) return;

    const badge = document.createElement('span');
    badge.className = 'phishguard-badge';
    badge.setAttribute('data-risk', result.threat_level);
    
    let icon, label;
    if (result.risk_score >= 80) {
      icon = '🔴';
      label = 'CRITICAL';
    } else if (result.risk_score >= 60) {
      icon = '🟠';
      label = 'HIGH';
    } else if (result.risk_score >= 40) {
      icon = '🟡';
      label = 'MEDIUM';
    } else {
      return; // Don't badge low-risk links
    }

    badge.innerHTML = `${icon}`;
    badge.title = `PhishGuard: ${label} Risk (${result.risk_score}/100)\n${result.reasons?.[0] || ''}`;
    
    linkElement.style.position = linkElement.style.position || 'relative';
    linkElement.appendChild(badge);
  }

  // ============================================================
  // Link Hover Tooltip
  // ============================================================

  let hoverTimeout = null;
  let activeTooltip = null;

  function handleLinkHover(linkElement, url) {
    clearTimeout(hoverTimeout);
    
    hoverTimeout = setTimeout(() => {
      chrome.runtime.sendMessage(
        { type: 'ANALYZE_URL', url },
        (result) => {
          if (!result || result.risk_score < 30) return;
          showHoverTooltip(linkElement, result);
        }
      );
    }, HOVER_DELAY);

    linkElement.addEventListener('mouseleave', () => {
      clearTimeout(hoverTimeout);
      removeTooltip();
    }, { once: true });
  }

  function showHoverTooltip(element, result) {
    removeTooltip();

    const tooltip = document.createElement('div');
    tooltip.className = 'phishguard-tooltip';
    tooltip.innerHTML = `
      <div class="phishguard-tooltip-header">
        <span class="phishguard-tooltip-icon">${result.risk_score >= 70 ? '⚠️' : 'ℹ️'}</span>
        <span class="phishguard-tooltip-title">PhishGuard AI</span>
      </div>
      <div class="phishguard-tooltip-score" data-level="${result.threat_level}">
        Risk: ${result.risk_score}/100 — ${result.threat_level}
      </div>
      <div class="phishguard-tooltip-reasons">
        ${(result.reasons || []).slice(0, 3).map(r => `<div>• ${r}</div>`).join('')}
      </div>
    `;

    const rect = element.getBoundingClientRect();
    tooltip.style.position = 'fixed';
    tooltip.style.left = `${rect.left}px`;
    tooltip.style.top = `${rect.bottom + 8}px`;
    tooltip.style.zIndex = '2147483647';

    document.body.appendChild(tooltip);
    activeTooltip = tooltip;
  }

  function removeTooltip() {
    if (activeTooltip) {
      activeTooltip.remove();
      activeTooltip = null;
    }
  }


  // ============================================================
  // Sensitive Action Protection
  // ============================================================

  function monitorSensitiveActions() {
    // Monitor form submissions
    document.addEventListener('submit', async (event) => {
      const form = event.target;
      const hasPassword = form.querySelector('input[type="password"]');
      const hasCreditCard = form.querySelector('input[autocomplete*="cc-"], input[name*="card"], input[name*="credit"]');
      
      if (hasPassword || hasCreditCard) {
        const result = await new Promise(resolve => {
          chrome.runtime.sendMessage(
            { type: 'ANALYZE_URL', url: window.location.href, pageData: extractPageFeatures() },
            resolve
          );
        });

        if (result && result.risk_score >= 60) {
          event.preventDefault();
          showSecurityWarning(result, hasPassword ? 'password' : 'credit card', () => {
            form.submit();
          });
        }
      }
    }, true);

    // Monitor password fields on suspicious pages
    document.querySelectorAll('input[type="password"]').forEach(input => {
      input.addEventListener('focus', () => {
        chrome.runtime.sendMessage(
          { type: 'ANALYZE_URL', url: window.location.href },
          (result) => {
            if (result && result.risk_score >= 50) {
              showInputWarning(input, 'This page may attempt to steal your password');
            }
          }
        );
      }, { once: true });
    });
  }


  // ============================================================
  // Security Warning Overlay
  // ============================================================

  function showSecurityWarning(result, dataType, onProceed) {
    const overlay = document.createElement('div');
    overlay.className = 'phishguard-overlay';
    overlay.innerHTML = `
      <div class="phishguard-warning-box">
        <div class="phishguard-warning-icon">⚠️</div>
        <h2 class="phishguard-warning-title">SECURITY WARNING</h2>
        <p class="phishguard-warning-subtitle">
          This page may attempt to steal your ${dataType} information.
        </p>
        <div class="phishguard-warning-details">
          <div class="phishguard-warning-score">
            Risk Score: <strong>${result.risk_score}/100</strong> — ${result.threat_level}
          </div>
          <div class="phishguard-warning-reasons">
            ${(result.reasons || []).map(r => `<div>• ${r}</div>`).join('')}
          </div>
        </div>
        <div class="phishguard-warning-actions">
          <button class="phishguard-btn phishguard-btn-safe" id="phishguard-goback">← Go Back to Safety</button>
          <button class="phishguard-btn phishguard-btn-danger" id="phishguard-proceed">Proceed Anyway</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    overlay.querySelector('#phishguard-goback').addEventListener('click', () => {
      overlay.remove();
      window.history.back();
    });

    overlay.querySelector('#phishguard-proceed').addEventListener('click', () => {
      overlay.remove();
      if (onProceed) onProceed();
    });
  }

  function showInputWarning(inputElement, message) {
    const warning = document.createElement('div');
    warning.className = 'phishguard-input-warning';
    warning.innerHTML = `⚠️ ${message}`;
    
    inputElement.parentNode.insertBefore(warning, inputElement.nextSibling);
    
    setTimeout(() => warning.remove(), 10000);
  }


  // ============================================================
  // Email Phishing Detection
  // ============================================================

  function detectEmailPhishing() {
    const hostname = window.location.hostname;
    
    // Gmail
    if (hostname.includes('mail.google.com')) {
      scanEmailContent('.a3s', '.ii');
    }
    // Outlook Web
    else if (hostname.includes('outlook.live.com') || hostname.includes('outlook.office365.com') || hostname.includes('outlook.office.com')) {
      scanEmailContent('[role="document"]', '.ReadMsgBody');
    }
    // Yahoo Mail
    else if (hostname.includes('mail.yahoo.com')) {
      scanEmailContent('.msg-body', '.message-body');
    }
  }

  function scanEmailContent(...selectors) {
    const observer = new MutationObserver(() => {
      selectors.forEach(selector => {
        document.querySelectorAll(selector).forEach(container => {
          if (container.dataset.phishguardScanned) return;
          container.dataset.phishguardScanned = 'true';

          const links = container.querySelectorAll('a[href]');
          const urls = [];
          
          links.forEach(link => {
            const href = link.href;
            if (href && !href.startsWith('mailto:') && !href.startsWith('#')) {
              urls.push(href);
            }
          });

          if (urls.length > 0) {
            chrome.runtime.sendMessage(
              { type: 'ANALYZE_BATCH', urls: urls.slice(0, 30) },
              (response) => {
                if (!response || !response.results) return;
                
                let highRiskCount = 0;
                response.results.forEach((result, i) => {
                  if (result.risk_score >= 50) {
                    highRiskCount++;
                    if (i < links.length) {
                      addRiskBadge(links[i], result);
                    }
                  }
                });

                if (highRiskCount > 0) {
                  showEmailWarning(container, highRiskCount);
                }
              }
            );
          }
        });
      });
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true
    });
  }

  function showEmailWarning(container, threatCount) {
    if (container.querySelector('.phishguard-email-warning')) return;

    const warning = document.createElement('div');
    warning.className = 'phishguard-email-warning';
    warning.innerHTML = `
      ⚠️ <strong>PhishGuard AI:</strong> ${threatCount} suspicious link${threatCount > 1 ? 's' : ''} detected in this email. 
      <span style="opacity:0.8">Hover over highlighted links for details.</span>
    `;
    
    container.insertBefore(warning, container.firstChild);
  }


  // ============================================================
  // Threat Alert Banner
  // ============================================================

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'THREAT_DETECTED') {
      showThreatBanner(message.data);
    }
  });

  function showThreatBanner(result) {
    if (result.risk_score < 60) return;
    
    const existing = document.querySelector('.phishguard-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.className = 'phishguard-banner';
    banner.setAttribute('data-level', result.threat_level);
    banner.innerHTML = `
      <div class="phishguard-banner-content">
        <span class="phishguard-banner-icon">🛡️</span>
        <div class="phishguard-banner-text">
          <strong>PhishGuard AI — ${result.threat_level} THREAT DETECTED</strong>
          <span>Risk Score: ${result.risk_score}/100 | ${result.reasons?.[0] || 'Suspicious activity detected'}</span>
        </div>
        <button class="phishguard-banner-close" id="phishguard-close-banner">✕</button>
      </div>
    `;

    document.body.appendChild(banner);

    banner.querySelector('#phishguard-close-banner').addEventListener('click', () => {
      banner.classList.add('phishguard-banner-hide');
      setTimeout(() => banner.remove(), 300);
    });

    // Auto-hide after 15 seconds for medium threats
    if (result.risk_score < 80) {
      setTimeout(() => {
        if (banner.parentNode) {
          banner.classList.add('phishguard-banner-hide');
          setTimeout(() => banner.remove(), 300);
        }
      }, 15000);
    }
  }


  // ============================================================
  // Initialization
  // ============================================================

  function init() {
    // Send page features to background for analysis
    const features = extractPageFeatures();
    chrome.runtime.sendMessage({
      type: 'PAGE_FEATURES',
      url: window.location.href,
      features
    });

    // Initial link scan
    scanLinks();

    // Monitor sensitive actions
    monitorSensitiveActions();

    // Email phishing detection
    detectEmailPhishing();

    // Periodic re-scan for dynamic content
    setInterval(scanLinks, SCAN_INTERVAL);
  }

  // Wait for page to be ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
