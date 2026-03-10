/**
 * StatsCards - Top-line summary cards with key metrics
 */

export default function StatsCards({ browsingRisk, incidents }) {
  const stats = [
    {
      label: 'Total Threats',
      value: incidents.length,
      icon: '🎯',
      color: '#ff1744',
      bg: '#ff174412',
      border: '#ff174433',
      change: '+3 today'
    },
    {
      label: 'Critical Alerts',
      value: incidents.filter(i => i.threat_level === 'CRITICAL').length,
      icon: '🔴',
      color: '#ff1744',
      bg: '#ff174412',
      border: '#ff174433',
      change: 'Requires attention'
    },
    {
      label: 'Sites Visited',
      value: browsingRisk.sitesVisited,
      icon: '🌐',
      color: '#00f5ff',
      bg: '#00f5ff12',
      border: '#00f5ff33',
      change: `${browsingRisk.sessionDuration} session`
    },
    {
      label: 'Emails Scanned',
      value: browsingRisk.emailsScanned,
      icon: '📧',
      color: '#7c4dff',
      bg: '#7c4dff12',
      border: '#7c4dff33',
      change: '2 suspicious found'
    },
    {
      label: 'Downloads Blocked',
      value: browsingRisk.downloadsBlocked,
      icon: '🚫',
      color: '#ff6d00',
      bg: '#ff6d0012',
      border: '#ff6d0033',
      change: 'Auto-blocked'
    },
    {
      label: 'Risk Score',
      value: browsingRisk.score,
      icon: '📊',
      color: browsingRisk.score >= 60 ? '#ff1744' : browsingRisk.score >= 40 ? '#ffd600' : '#00e676',
      bg: browsingRisk.score >= 60 ? '#ff174412' : browsingRisk.score >= 40 ? '#ffd60012' : '#00e67612',
      border: browsingRisk.score >= 60 ? '#ff174433' : browsingRisk.score >= 40 ? '#ffd60033' : '#00e67633',
      change: browsingRisk.level
    }
  ];

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
      {stats.map((stat, i) => (
        <div key={i} className="card group cursor-default"
          style={{
            background: stat.bg,
            borderColor: stat.border,
            transition: 'all 0.3s ease',
          }}>
          <div className="flex items-start justify-between mb-3">
            <span className="text-2xl">{stat.icon}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full"
              style={{ background: stat.bg, color: stat.color, border: `1px solid ${stat.border}` }}>
              {stat.change}
            </span>
          </div>
          <div className="text-3xl font-extrabold font-mono mb-1" style={{ color: stat.color }}>
            {stat.value}
          </div>
          <div className="text-xs text-[var(--color-text-secondary)] uppercase tracking-wider font-medium">
            {stat.label}
          </div>
        </div>
      ))}
    </div>
  );
}
