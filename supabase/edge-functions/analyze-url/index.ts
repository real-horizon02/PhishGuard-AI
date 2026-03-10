/**
 * PhishGuard AI - Supabase Edge Function: Analyze URL
 * Serverless URL risk analysis using rule-based heuristics.
 * Deploy: supabase functions deploy analyze-url
 */

declare const Deno: any;

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'buzz',
  'club', 'work', 'click', 'link', 'online', 'site', 'space',
  'fun', 'icu', 'monster'
]);

const BRAND_KEYWORDS = [
  'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
  'facebook', 'instagram', 'chase', 'wellsfargo', 'bankofamerica',
  'dropbox', 'icloud', 'linkedin', 'coinbase', 'binance'
];

const PHISHING_KEYWORDS = [
  'login', 'signin', 'verify', 'confirm', 'secure', 'account',
  'update', 'suspend', 'alert', 'unlock', 'restore', 'recover',
  'validate', 'authenticate', 'credential', 'password', 'billing',
  'payment', 'invoice', 'refund', 'reward', 'prize', 'winner'
];

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

// Use Deno.serve for modern Edge Functions
Deno.serve(async (req: Request) => {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }

  try {
    const { url, page_data } = await req.json();

    if (!url) {
      return new Response(
        JSON.stringify({ error: 'Missing "url" field' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    const result = analyzeUrl(url, page_data);

    return new Response(
      JSON.stringify(result),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  } catch (error: unknown) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
    return new Response(
      JSON.stringify({ error: errorMessage }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
});


function analyzeUrl(url: string, pageData?: any) {
  let riskScore = 0;
  const reasons: string[] = [];

  let parsed: URL;
  try {
    parsed = new URL(url.includes('://') ? url : `http://${url}`);
  } catch {
    return {
      url,
      risk_score: 0,
      threat_level: 'SAFE',
      is_phishing: false,
      reasons: ['Invalid URL format']
    };
  }

  const domain = parsed.hostname.toLowerCase();
  const fullUrl = url.toLowerCase();

  // TLD check
  const tld = domain.split('.').pop() || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    riskScore += 25;
    reasons.push('Uses a suspicious top-level domain');
  }

  // Brand spoofing
  const brandMatches = BRAND_KEYWORDS.filter((b: string) => domain.includes(b));
  if (brandMatches.length > 0 && SUSPICIOUS_TLDS.has(tld)) {
    riskScore += 35;
    reasons.push(`Possible impersonation of: ${brandMatches.join(', ')}`);
  }

  // Phishing keywords
  const kwCount = PHISHING_KEYWORDS.filter((kw: string) => fullUrl.includes(kw)).length;
  if (kwCount >= 3) {
    riskScore += 25;
    reasons.push(`Contains ${kwCount} phishing-related keywords`);
  } else if (kwCount >= 1) {
    riskScore += 10;
    reasons.push(`Contains phishing keyword(s) in URL`);
  }

  // URL structure
  if (url.length > 100) { riskScore += 5; reasons.push('Unusually long URL'); }
  if (!parsed.protocol.startsWith('https')) { riskScore += 10; reasons.push('No HTTPS encryption'); }
  if (domain.match(/^\d+\.\d+\.\d+\.\d+$/)) { riskScore += 25; reasons.push('Uses IP address instead of domain'); }

  const hyphenCount = (domain.match(/-/g) || []).length;
  if (hyphenCount >= 3) { riskScore += 15; reasons.push('Excessive hyphens in domain'); }

  const dotCount = (domain.match(/\./g) || []).length;
  if (dotCount >= 4) { riskScore += 10; reasons.push('Excessive subdomains'); }

  // Page data analysis
  if (pageData) {
    if (pageData.has_login_form && pageData.num_hidden_inputs > 2) {
      riskScore += 15;
      reasons.push('Login form with hidden inputs detected');
    }
    if (pageData.num_external_scripts > 5) {
      riskScore += 10;
      reasons.push('Excessive external scripts loaded');
    }
    if (pageData.has_redirect) {
      riskScore += 10;
      reasons.push('Page performs suspicious redirects');
    }
  }

  riskScore = Math.min(riskScore, 100);

  if (reasons.length === 0) {
    reasons.push('No significant threats detected');
  }

  return {
    url,
    risk_score: riskScore,
    threat_level: riskScore >= 80 ? 'CRITICAL' : riskScore >= 60 ? 'HIGH' : riskScore >= 40 ? 'MEDIUM' : riskScore >= 20 ? 'LOW' : 'SAFE',
    is_phishing: riskScore >= 50,
    reasons: reasons.slice(0, 5)
  };
}
