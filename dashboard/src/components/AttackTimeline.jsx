/**
 * AttackTimeline - Chronological timeline of detected threats
 */

export default function AttackTimeline({ incidents }) {
  const recentIncidents = incidents.slice(0, 8);

  const levelConfig = {
    CRITICAL: { color: '#ff1744', bg: '#ff174412', icon: '🔴', border: '#ff174433' },
    HIGH: { color: '#ff6d00', bg: '#ff6d0012', icon: '🟠', border: '#ff6d0033' },
    MEDIUM: { color: '#ffd600', bg: '#ffd60012', icon: '🟡', border: '#ffd60033' },
    LOW: { color: '#00e676', bg: '#00e67612', icon: '🟢', border: '#00e67633' },
    SAFE: { color: '#00f5ff', bg: '#00f5ff12', icon: '🔵', border: '#00f5ff33' },
  };

  const formatTime = (timestamp) => {
    const date = new Date(timestamp);
    const now = new Date();
    const diff = now - date;
    
    if (diff < 3600000) return `${Math.round(diff / 60000)}m ago`;
    if (diff < 86400000) return `${Math.round(diff / 3600000)}h ago`;
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  };

  return (
    <div className="card h-full">
      <h3 className="text-xs font-semibold uppercase tracking-[2px] text-[var(--color-text-muted)] mb-4">
        Attack Timeline
      </h3>

      <div className="space-y-1 max-h-[360px] overflow-y-auto pr-2" style={{ scrollbarWidth: 'thin' }}>
        {recentIncidents.map((incident, i) => {
          const config = levelConfig[incident.threat_level] || levelConfig.MEDIUM;
          
          return (
            <div key={incident.id || i} className="relative flex items-start gap-3 py-3 group">
              {/* Timeline line */}
              {i < recentIncidents.length - 1 && (
                <div className="absolute left-[13px] top-[36px] w-[2px] h-[calc(100%-12px)]"
                     style={{ background: `linear-gradient(to bottom, ${config.border}, transparent)` }} />
              )}

              {/* Dot */}
              <div className="relative z-10 flex-shrink-0 w-[28px] h-[28px] rounded-full flex items-center justify-center text-sm"
                   style={{ background: config.bg, border: `1px solid ${config.border}` }}>
                {config.icon}
              </div>

              {/* Content */}
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold truncate" style={{ color: config.color }}>
                    {incident.domain}
                  </span>
                  <span className="text-[10px] text-[var(--color-text-muted)] flex-shrink-0 font-mono">
                    {formatTime(incident.detected_at)}
                  </span>
                </div>
                <div className="text-xs text-[var(--color-text-secondary)] mt-0.5 truncate">
                  {incident.reasons?.[0] || 'Suspicious activity detected'}
                </div>
                <div className="flex items-center gap-2 mt-1.5">
                  <span className="text-[10px] px-2 py-0.5 rounded-full font-mono font-bold"
                        style={{ color: config.color, background: config.bg, border: `1px solid ${config.border}` }}>
                    {incident.risk_score}/100
                  </span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full uppercase tracking-wide"
                        style={{ color: config.color, background: config.bg }}>
                    {incident.threat_type?.replace('_', ' ') || 'phishing'}
                  </span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {incidents.length === 0 && (
        <div className="flex flex-col items-center justify-center py-12 text-[var(--color-text-muted)]">
          <span className="text-3xl mb-3">✅</span>
          <span className="text-sm">No threats detected</span>
        </div>
      )}
    </div>
  );
}
