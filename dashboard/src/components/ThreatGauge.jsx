/**
 * ThreatGauge - Animated radial gauge showing overall browsing risk score
 */

import { useState, useEffect } from 'react';

export default function ThreatGauge({ score, level }) {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    let current = 0;
    const step = Math.max(1, Math.ceil(score / 40));
    const timer = setInterval(() => {
      current += step;
      if (current >= score) {
        current = score;
        clearInterval(timer);
      }
      setAnimatedScore(current);
    }, 30);
    return () => clearInterval(timer);
  }, [score]);

  // Arc calculation
  const radius = 80;
  const circumference = Math.PI * radius;
  const offset = circumference - (circumference * animatedScore / 100);
  const needleAngle = -90 + (180 * animatedScore / 100);

  const levelColors = {
    SAFE: '#00e676',
    LOW: '#69f0ae',
    MEDIUM: '#ffd600',
    HIGH: '#ff6d00',
    CRITICAL: '#ff1744'
  };

  const color = levelColors[level] || '#00f5ff';

  return (
    <div className="card h-full flex flex-col items-center justify-center py-8">
      <h3 className="text-xs font-semibold uppercase tracking-[2px] text-[var(--color-text-muted)] mb-6">
        Browsing Risk Level
      </h3>

      {/* SVG Gauge */}
      <div className="relative w-[220px] h-[130px]">
        <svg viewBox="0 0 220 130" className="w-full h-full">
          <defs>
            <linearGradient id="dashGaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#00e676" />
              <stop offset="30%" stopColor="#ffd600" />
              <stop offset="60%" stopColor="#ff6d00" />
              <stop offset="100%" stopColor="#ff1744" />
            </linearGradient>
            <filter id="gaugeGlow">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {/* Background arc */}
          <path d={`M 20 120 A ${radius} ${radius} 0 0 1 200 120`}
                fill="none" stroke="#1a2040" strokeWidth="16" strokeLinecap="round" />

          {/* Value arc */}
          <path d={`M 20 120 A ${radius} ${radius} 0 0 1 200 120`}
                fill="none" stroke="url(#dashGaugeGrad)" strokeWidth="16" strokeLinecap="round"
                strokeDasharray={circumference} strokeDashoffset={offset}
                filter="url(#gaugeGlow)"
                style={{ transition: 'stroke-dashoffset 1s cubic-bezier(0.4, 0, 0.2, 1)' }} />

          {/* Tick marks */}
          {[0, 20, 40, 60, 80, 100].map(tick => {
            const angle = Math.PI - (Math.PI * tick / 100);
            const x1 = 110 + (radius + 16) * Math.cos(angle);
            const y1 = 120 - (radius + 16) * Math.sin(angle);
            const x2 = 110 + (radius + 8) * Math.cos(angle);
            const y2 = 120 - (radius + 8) * Math.sin(angle);
            return (
              <g key={tick}>
                <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="#2a3060" strokeWidth="2" />
                <text x={110 + (radius + 26) * Math.cos(angle)} y={120 - (radius + 26) * Math.sin(angle)}
                      fill="#4a5568" fontSize="9" textAnchor="middle" dominantBaseline="middle"
                      fontFamily="JetBrains Mono">
                  {tick}
                </text>
              </g>
            );
          })}

          {/* Needle */}
          <line x1="110" y1="120" x2="110" y2="45"
                stroke={color} strokeWidth="3" strokeLinecap="round"
                transform={`rotate(${needleAngle}, 110, 120)`}
                style={{ transition: 'transform 1s cubic-bezier(0.4, 0, 0.2, 1)' }} />

          {/* Center circle */}
          <circle cx="110" cy="120" r="8" fill={color} opacity="0.8" />
          <circle cx="110" cy="120" r="4" fill="var(--color-bg-primary)" />
        </svg>

        {/* Score text */}
        <div className="absolute bottom-0 left-1/2 -translate-x-1/2 text-center">
          <div className="text-4xl font-extrabold font-mono" style={{ color, textShadow: `0 0 20px ${color}66` }}>
            {animatedScore}
          </div>
        </div>
      </div>

      {/* Level label */}
      <div className="mt-4 px-4 py-1.5 rounded-full text-sm font-bold uppercase tracking-[2px]"
           style={{ color, background: `${color}15`, border: `1px solid ${color}33` }}>
        {level}
      </div>

      {/* Risk breakdown */}
      <div className="mt-6 grid grid-cols-3 gap-4 w-full text-center">
        <div>
          <div className="text-xs text-[var(--color-text-muted)]">LOW</div>
          <div className="w-full h-1.5 rounded-full bg-[#1a2040] mt-1">
            <div className="h-full rounded-full bg-[#00e676]" style={{ width: '70%' }}></div>
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--color-text-muted)]">MED</div>
          <div className="w-full h-1.5 rounded-full bg-[#1a2040] mt-1">
            <div className="h-full rounded-full bg-[#ffd600]" style={{ width: '42%' }}></div>
          </div>
        </div>
        <div>
          <div className="text-xs text-[var(--color-text-muted)]">HIGH</div>
          <div className="w-full h-1.5 rounded-full bg-[#1a2040] mt-1">
            <div className="h-full rounded-full bg-[#ff1744]" style={{ width: '25%' }}></div>
          </div>
        </div>
      </div>
    </div>
  );
}
