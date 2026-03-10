/**
 * PhishGuard AI - Supabase Client for Dashboard
 * Handles real-time data subscriptions and API calls.
 */

import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL || 'https://your-project.supabase.co';
const SUPABASE_ANON_KEY = import.meta.env.VITE_SUPABASE_ANON_KEY || 'your-anon-key';

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

/**
 * Fetch recent incidents from Supabase.
 */
export async function fetchIncidents(limit = 50) {
  const { data, error } = await supabase
    .from('incidents')
    .select('*')
    .order('detected_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('Error fetching incidents:', error);
    return [];
  }
  return data || [];
}

/**
 * Fetch incident statistics.
 */
export async function fetchIncidentStats() {
  const { data, error } = await supabase
    .from('incident_stats')
    .select('*')
    .limit(30);

  if (error) {
    console.error('Error fetching stats:', error);
    return [];
  }
  return data || [];
}

/**
 * Subscribe to real-time incident updates.
 */
export function subscribeToIncidents(callback) {
  const channel = supabase
    .channel('incidents-realtime')
    .on(
      'postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'incidents' },
      (payload) => {
        callback(payload.new);
      }
    )
    .subscribe();

  return () => {
    supabase.removeChannel(channel);
  };
}

/**
 * Fetch threat intelligence data.
 */
export async function fetchThreatIntel(limit = 100) {
  const { data, error } = await supabase
    .from('threat_intelligence')
    .select('*')
    .eq('is_active', true)
    .order('added_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('Error fetching threat intel:', error);
    return [];
  }
  return data || [];
}
