import { useState, useEffect } from 'react';
import StatsCards from './components/StatsCards';
import ThreatGauge from './components/ThreatGauge';
import AttackTimeline from './components/AttackTimeline';
import ThreatStats from './components/ThreatStats';
import IncidentTable from './components/IncidentTable';
import { mockIncidents, mockDailyStats, mockThreatDistribution, mockBrowsingRisk } from './lib/mockData';

export default function App() {
  const [incidents, setIncidents] = useState(mockIncidents);
  const [dailyStats, setDailyStats] = useState(mockDailyStats);
  const [browsingRisk, setBrowsingRisk] = useState(mockBrowsingRisk);
  const [currentTime, setCurrentTime] = useState(new Date());
  const [liveIndicator, setLiveIndicator] = useState(true);

  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Simulate live data updates
  useEffect(() => {
    const interval = setInterval(() => {
      setLiveIndicator(prev => !prev);
    }, 3000);
    return () => clearInterval(interval);
  }, []);

  const threatCount = incidents.length;
  const criticalCount = incidents.filter(i => i.threat_level === 'CRITICAL').length;
  const highCount = incidents.filter(i => i.threat_level === 'HIGH').length;

  return (
    <div className="min-h-screen grid-bg">
      {/* Top Nav Bar */}
      <header className="sticky top-0 z-50 border-b border-[var(--color-border)]"
        style={{ background: 'rgba(5, 5, 16, 0.9)', backdropFilter: 'blur(16px)' }}>
        <div className="max-w-[1600px] mx-auto px-6 py-3 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <span className="text-2xl" style={{ filter: 'drop-shadow(0 0 8px rgba(0, 245, 255, 0.6))' }}>🛡️</span>
            <div>
              <h1 className="text-lg font-extrabold tracking-wide"
                style={{ background: 'linear-gradient(135deg, #00f5ff, #7c4dff)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
                PhishGuard AI
              </h1>
              <p className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-[2px]">
                Security Operations Center
              </p>
            </div>
          </div>
          
          <div className="flex items-center gap-6">
            {/* Live Indicator */}
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-full border"
              style={{ background: '#00e67610', borderColor: '#00e67633' }}>
              <span className="w-2 h-2 rounded-full bg-[var(--color-green)] pulse-dot"></span>
              <span className="text-xs font-semibold text-[var(--color-green)]">LIVE</span>
            </div>

            {/* Clock */}
            <div className="text-right">
              <div className="text-sm font-mono font-bold text-[var(--color-cyan)]">
                {currentTime.toLocaleTimeString()}
              </div>
              <div className="text-[10px] text-[var(--color-text-muted)]">
                {currentTime.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' })}
              </div>
            </div>

            {/* Alert Badge */}
            <div className="relative">
              <span className="text-xl cursor-pointer">🔔</span>
              {criticalCount > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-[var(--color-red)] text-[10px] font-bold flex items-center justify-center text-white"
                  style={{ animation: 'pulse-dot 1.5s ease infinite' }}>
                  {criticalCount}
                </span>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Main Dashboard Content */}
      <main className="max-w-[1600px] mx-auto px-6 py-6 space-y-6">
        {/* Row 1: Stats Cards */}
        <div className="animate-in" style={{ animationDelay: '0.1s' }}>
          <StatsCards browsingRisk={browsingRisk} incidents={incidents} />
        </div>

        {/* Row 2: Gauge + Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="animate-in" style={{ animationDelay: '0.2s' }}>
            <ThreatGauge score={browsingRisk.score} level={browsingRisk.level} />
          </div>
          <div className="lg:col-span-2 animate-in" style={{ animationDelay: '0.3s' }}>
            <ThreatStats dailyStats={dailyStats} distribution={mockThreatDistribution} />
          </div>
        </div>

        {/* Row 3: Timeline + Table */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="animate-in" style={{ animationDelay: '0.4s' }}>
            <AttackTimeline incidents={incidents} />
          </div>
          <div className="lg:col-span-2 animate-in" style={{ animationDelay: '0.5s' }}>
            <IncidentTable incidents={incidents} />
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-[var(--color-border)] mt-8">
        <div className="max-w-[1600px] mx-auto px-6 py-4 flex items-center justify-between text-xs text-[var(--color-text-muted)]">
          <span>PhishGuard AI v1.0.0 — Intelligent Web Threat Detection System</span>
          <span>Powered by Machine Learning • {threatCount} threats detected</span>
        </div>
      </footer>
    </div>
  );
}
