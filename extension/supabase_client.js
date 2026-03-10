/**
 * PhishGuard AI - Supabase Client for Extension
 * Handles communication with Supabase backend.
 */

const SupabaseClient = (() => {
  // Configure these with your Supabase project values
  const SUPABASE_URL = 'YOUR_SUPABASE_URL';
  const SUPABASE_ANON_KEY = 'YOUR_SUPABASE_ANON_KEY';

  const headers = {
    'Content-Type': 'application/json',
    'apikey': SUPABASE_ANON_KEY,
    'Authorization': `Bearer ${SUPABASE_ANON_KEY}`
  };

  /**
   * Store a security incident.
   */
  async function storeIncident(incident) {
    if (SUPABASE_URL === 'YOUR_SUPABASE_URL') {
      console.log('[PhishGuard] Supabase not configured — incident stored locally only');
      return null;
    }

    try {
      const response = await fetch(`${SUPABASE_URL}/rest/v1/incidents`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          domain: incident.domain,
          url: incident.url,
          risk_score: incident.risk_score,
          threat_level: incident.threat_level,
          threat_type: incident.threat_type || 'phishing',
          reasons: incident.reasons,
          detected_at: new Date().toISOString()
        })
      });

      if (!response.ok) throw new Error(`Supabase error: ${response.status}`);
      return await response.json();
    } catch (error) {
      console.error('[PhishGuard] Failed to store incident:', error);
      return null;
    }
  }

  /**
   * Fetch recent incidents.
   */
  async function getIncidents(limit = 50) {
    if (SUPABASE_URL === 'YOUR_SUPABASE_URL') return [];

    try {
      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/incidents?order=detected_at.desc&limit=${limit}`,
        { headers }
      );

      if (!response.ok) throw new Error(`Supabase error: ${response.status}`);
      return await response.json();
    } catch (error) {
      console.error('[PhishGuard] Failed to fetch incidents:', error);
      return [];
    }
  }

  /**
   * Submit a threat report.
   */
  async function submitThreatReport(report) {
    if (SUPABASE_URL === 'YOUR_SUPABASE_URL') return null;

    try {
      const response = await fetch(`${SUPABASE_URL}/rest/v1/threat_reports`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          domain: report.domain,
          report_type: report.type,
          description: report.description,
          status: 'pending',
          created_at: new Date().toISOString()
        })
      });

      if (!response.ok) throw new Error(`Supabase error: ${response.status}`);
      return await response.json();
    } catch (error) {
      console.error('[PhishGuard] Failed to submit report:', error);
      return null;
    }
  }

  /**
   * Check domain against cloud threat intelligence.
   */
  async function checkThreatIntelligence(domain) {
    if (SUPABASE_URL === 'YOUR_SUPABASE_URL') return null;

    try {
      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/threat_intelligence?indicator_value=eq.${encodeURIComponent(domain)}`,
        { headers }
      );

      if (!response.ok) return null;
      const data = await response.json();
      return data.length > 0 ? data[0] : null;
    } catch {
      return null;
    }
  }

  return { storeIncident, getIncidents, submitThreatReport, checkThreatIntelligence };
})();

if (typeof module !== 'undefined') {
  module.exports = SupabaseClient;
}
