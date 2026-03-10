/**
 * ThreatStats - Recharts analytics showing daily threats and distribution
 */

import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts';

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: '#0d1225', border: '1px solid #1a2040', borderRadius: 12, padding: '12px 16px',
      boxShadow: '0 8px 32px rgba(0,0,0,0.4)', fontFamily: 'Inter'
    }}>
      <div style={{ fontSize: 11, color: '#7a8ba8', marginBottom: 8 }}>{label}</div>
      {payload.map((p, i) => (
        <div key={i} style={{ fontSize: 13, color: p.color, fontWeight: 600 }}>
          {p.name}: {p.value}
        </div>
      ))}
    </div>
  );
};

export default function ThreatStats({ dailyStats, distribution }) {
  const chartData = dailyStats.map(stat => ({
    name: new Date(stat.day).toLocaleDateString('en-US', { weekday: 'short' }),
    Critical: stat.critical,
    High: stat.high,
    Medium: stat.medium,
    Total: stat.total,
    'Avg Score': stat.avgScore,
  }));

  return (
    <div className="card h-full">
      <div className="flex items-center justify-between mb-6">
        <h3 className="text-xs font-semibold uppercase tracking-[2px] text-[var(--color-text-muted)]">
          Threat Analytics
        </h3>
        <div className="flex gap-3">
          <span className="flex items-center gap-1.5 text-[10px] text-[var(--color-text-muted)]">
            <span className="w-2 h-2 rounded-full bg-[#ff1744]"></span> Critical
          </span>
          <span className="flex items-center gap-1.5 text-[10px] text-[var(--color-text-muted)]">
            <span className="w-2 h-2 rounded-full bg-[#ff6d00]"></span> High
          </span>
          <span className="flex items-center gap-1.5 text-[10px] text-[var(--color-text-muted)]">
            <span className="w-2 h-2 rounded-full bg-[#ffd600]"></span> Medium
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        {/* Area Chart */}
        <div className="xl:col-span-3" style={{ height: 220 }}>
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={chartData} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ff1744" stopOpacity={0.4} />
                  <stop offset="100%" stopColor="#ff1744" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="highGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ff6d00" stopOpacity={0.3} />
                  <stop offset="100%" stopColor="#ff6d00" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="medGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ffd600" stopOpacity={0.2} />
                  <stop offset="100%" stopColor="#ffd600" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1a204050" />
              <XAxis dataKey="name" tick={{ fill: '#4a5568', fontSize: 11 }} axisLine={{ stroke: '#1a2040' }} />
              <YAxis tick={{ fill: '#4a5568', fontSize: 11 }} axisLine={{ stroke: '#1a2040' }} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="Critical" stackId="1" stroke="#ff1744" fill="url(#critGrad)" strokeWidth={2} />
              <Area type="monotone" dataKey="High" stackId="1" stroke="#ff6d00" fill="url(#highGrad)" strokeWidth={2} />
              <Area type="monotone" dataKey="Medium" stackId="1" stroke="#ffd600" fill="url(#medGrad)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Pie Chart - Threat Distribution */}
        <div className="xl:col-span-2 flex flex-col items-center justify-center">
          <div style={{ height: 140, width: 140 }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={distribution} cx="50%" cy="50%"
                     innerRadius={38} outerRadius={65} paddingAngle={3}
                     dataKey="value" stroke="none">
                  {distribution.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-[10px]">
            {distribution.map((item, i) => (
              <div key={i} className="flex items-center gap-1.5 text-[var(--color-text-secondary)]">
                <span className="w-2 h-2 rounded-sm flex-shrink-0" style={{ background: item.color }}></span>
                <span className="truncate">{item.name}</span>
                <span className="font-mono font-bold ml-auto">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
