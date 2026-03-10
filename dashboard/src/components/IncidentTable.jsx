/**
 * IncidentTable - Sortable table of all detected security incidents
 */

import { useState, useMemo } from 'react';

export default function IncidentTable({ incidents }) {
  const [sortField, setSortField] = useState('detected_at');
  const [sortDir, setSortDir] = useState('desc');
  const [filter, setFilter] = useState('all');

  const handleSort = (field) => {
    if (sortField === field) {
      setSortDir(prev => prev === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const filteredAndSorted = useMemo(() => {
    let result = [...incidents];
    
    if (filter !== 'all') {
      result = result.filter(i => i.threat_level === filter);
    }

    result.sort((a, b) => {
      let aVal = a[sortField];
      let bVal = b[sortField];
      
      if (sortField === 'detected_at') {
        aVal = new Date(aVal).getTime();
        bVal = new Date(bVal).getTime();
      }

      if (sortDir === 'asc') return aVal > bVal ? 1 : -1;
      return aVal < bVal ? 1 : -1;
    });

    return result;
  }, [incidents, sortField, sortDir, filter]);

  const levelColors = {
    CRITICAL: { color: '#ff1744', bg: '#ff174412' },
    HIGH: { color: '#ff6d00', bg: '#ff6d0012' },
    MEDIUM: { color: '#ffd600', bg: '#ffd60012' },
    LOW: { color: '#00e676', bg: '#00e67612' },
  };

  const formatTime = (ts) => {
    const d = new Date(ts);
    return d.toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit'
    });
  };

  const SortIcon = ({ field }) => (
    <span className="ml-1 text-[10px]" style={{ opacity: sortField === field ? 1 : 0.3 }}>
      {sortField === field ? (sortDir === 'asc' ? '▲' : '▼') : '⇅'}
    </span>
  );

  return (
    <div className="card h-full">
      {/* Header */}
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-xs font-semibold uppercase tracking-[2px] text-[var(--color-text-muted)]">
          Incident Log
        </h3>
        
        {/* Filters */}
        <div className="flex gap-1.5">
          {['all', 'CRITICAL', 'HIGH', 'MEDIUM'].map(f => (
            <button key={f} onClick={() => setFilter(f)}
              className="px-2.5 py-1 rounded-lg text-[10px] font-semibold uppercase tracking-wide transition-all"
              style={{
                background: filter === f ? (f === 'all' ? '#00f5ff15' : levelColors[f]?.bg) : 'transparent',
                color: filter === f ? (f === 'all' ? '#00f5ff' : levelColors[f]?.color) : '#4a5568',
                border: `1px solid ${filter === f ? (f === 'all' ? '#00f5ff33' : (levelColors[f]?.color + '33')) : 'transparent'}`,
              }}>
              {f === 'all' ? 'All' : f}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto max-h-[340px] overflow-y-auto" style={{ scrollbarWidth: 'thin' }}>
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-[var(--color-border)]">
              {[
                { key: 'threat_level', label: 'Level' },
                { key: 'domain', label: 'Domain' },
                { key: 'risk_score', label: 'Score' },
                { key: 'threat_type', label: 'Type' },
                { key: 'detected_at', label: 'Time' },
              ].map(col => (
                <th key={col.key}
                    className="py-2 px-3 text-[10px] font-semibold uppercase tracking-wider text-[var(--color-text-muted)] cursor-pointer select-none hover:text-[var(--color-text-secondary)] transition-colors"
                    onClick={() => handleSort(col.key)}>
                  {col.label}<SortIcon field={col.key} />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filteredAndSorted.map((incident, i) => {
              const lc = levelColors[incident.threat_level] || levelColors.MEDIUM;
              return (
                <tr key={incident.id || i}
                    className="border-b border-[var(--color-border)] hover:bg-[var(--color-bg-card-hover)] transition-colors cursor-default group">
                  <td className="py-2.5 px-3">
                    <span className="px-2 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wide"
                          style={{ color: lc.color, background: lc.bg }}>
                      {incident.threat_level}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="text-sm font-medium text-[var(--color-text-primary)] group-hover:text-[var(--color-cyan)] transition-colors truncate max-w-[200px]">
                      {incident.domain}
                    </div>
                    <div className="text-[10px] text-[var(--color-text-muted)] truncate max-w-[200px]">
                      {incident.reasons?.[0]}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="font-mono font-bold text-sm" style={{ color: lc.color }}>
                      {incident.risk_score}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="text-xs text-[var(--color-text-secondary)] capitalize">
                      {(incident.threat_type || 'phishing').replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="text-xs text-[var(--color-text-muted)] font-mono">
                      {formatTime(incident.detected_at)}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {filteredAndSorted.length === 0 && (
        <div className="text-center py-8 text-[var(--color-text-muted)] text-sm">
          No incidents match the current filter
        </div>
      )}
    </div>
  );
}
