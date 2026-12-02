import React, { useMemo } from 'react';
import { tierOf, TIER_ORDER, TIER_LABELS, TIER_FILL } from '../tiers.js';

/* ── Risk histogram: 10 bins over [0,1], integer y-ticks, no duplicated ticks ── */

export function RiskHistogram({ packages }) {
  const bins = useMemo(() => {
    const b = Array.from({ length: 10 }, () => 0);
    for (const p of packages || []) {
      const s = typeof p.risk_score === 'number' && Number.isFinite(p.risk_score) ? Math.min(0.999, Math.max(0, p.risk_score)) : 0;
      b[Math.floor(s * 10)] += 1;
    }
    return b;
  }, [packages]);

  const max = Math.max(1, ...bins);
  const W = 560;
  const H = 240;
  const PAD = { l: 38, r: 12, t: 16, b: 30 };
  const plotW = W - PAD.l - PAD.r;
  const plotH = H - PAD.t - PAD.b;
  const bw = plotW / 10;

  const ticks = Array.from(new Set([0, Math.round(max / 3), Math.round((2 * max) / 3), max])).sort((a, b) => a - b);

  const colorFor = (i) => {
    const mid = i / 10 + 0.05;
    return TIER_FILL[tierOf(mid)];
  };

  return (
    <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Distribution of risk scores across packages">
      {ticks.map((t) => {
        const y = PAD.t + plotH - (t / max) * plotH;
        return (
          <g key={t}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y} y2={y} className="chart-gline" />
            <text x={PAD.l - 8} y={y + 4} textAnchor="end" className="chart-tick">{t}</text>
          </g>
        );
      })}
      {bins.map((v, i) => {
        const h = (v / max) * plotH;
        return (
          <g key={i}>
            <rect
              x={PAD.l + i * bw + 2}
              y={PAD.t + plotH - h}
              width={Math.max(0, bw - 4)}
              height={h}
              rx={2}
              fill={colorFor(i)}
              opacity={v === 0 ? 0 : 0.9}
            >
              <title>{`${(i / 10).toFixed(1)}–${((i + 1) / 10).toFixed(1)}: ${v} package${v === 1 ? '' : 's'}`}</title>
            </rect>
            {v > 0 && (
              <text x={PAD.l + i * bw + bw / 2} y={PAD.t + plotH - h - 5} textAnchor="middle" className="chart-value">{v}</text>
            )}
          </g>
        );
      })}
      {[0, 0.2, 0.4, 0.6, 0.8, 1].map((t) => (
        <text key={`x${t}`} x={PAD.l + t * plotW} y={H - 10} textAnchor="middle" className="chart-tick">
          {t.toFixed(1)}
        </text>
      ))}
      <line x1={PAD.l} x2={W - PAD.r} y1={PAD.t + plotH} y2={PAD.t + plotH} className="chart-axis" />
    </svg>
  );
}

/* ── Tier donut ─────────────────────────────────────────────────────────── */

export function TierDonut({ summary, total }) {
  const data = TIER_ORDER.map((tier) => ({
    tier,
    label: TIER_LABELS[tier],
    count: tier === 'no_known_risk' ? summary?.no_known_risk ?? summary?.safe ?? 0 : summary?.[tier] ?? 0,
  }));
  const sum = data.reduce((a, d) => a + d.count, 0) || 1;
  const R = 70;
  const C = 2 * Math.PI * R;
  let offset = 0;

  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 200 200" className="donut" role="img" aria-label="Share of packages by risk tier">
        <circle cx="100" cy="100" r={R} fill="none" stroke="#EEEAE1" strokeWidth="22" />
        {data.map((d) => {
          const frac = d.count / sum;
          const len = frac * C;
          const el = (
            <circle
              key={d.tier}
              cx="100"
              cy="100"
              r={R}
              fill="none"
              stroke={TIER_FILL[d.tier]}
              strokeWidth="22"
              strokeDasharray={`${len} ${C - len}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 100 100)"
            >
              <title>{`${d.label}: ${d.count}`}</title>
            </circle>
          );
          offset += len;
          return el;
        })}
        <text x="100" y="96" textAnchor="middle" className="donut-num">{total ?? sum}</text>
        <text x="100" y="116" textAnchor="middle" className="donut-cap">packages</text>
      </svg>
      <ul className="donut-legend">
        {data.map((d) => (
          <li key={d.tier}>
            <span className="legend-dot" style={{ background: TIER_FILL[d.tier] }} aria-hidden="true" />
            <span className="donut-label">{d.label}</span>
            <span className="donut-count">{d.count}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ── Risk landscape: max EPSS vs model score, one dot per package ──────── */

export function RiskLandscape({ packages, onPick }) {
  const W = 640;
  const H = 300;
  const PAD = { l: 46, r: 16, t: 16, b: 38 };
  const plotW = W - PAD.l - PAD.r;
  const plotH = H - PAD.t - PAD.b;

  const pts = (packages || []).map((p) => {
    const epss = Math.min(1, Math.max(0, p.max_epss ?? 0));
    const risk = Math.min(1, Math.max(0, typeof p.risk_score === 'number' ? p.risk_score : 0));
    return { p, x: PAD.l + epss * plotW, y: PAD.t + plotH - risk * plotH };
  });

  return (
    <svg className="chart-svg chart-landscape" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Each package plotted by max EPSS and risk score; darker dots are direct dependencies">
      {[0, 0.25, 0.5, 0.75, 1].map((t) => (
        <g key={`y${t}`}>
          <line x1={PAD.l} x2={W - PAD.r} y1={PAD.t + plotH - t * plotH} y2={PAD.t + plotH - t * plotH} className="chart-gline" />
          <text x={PAD.l - 8} y={PAD.t + plotH - t * plotH + 4} textAnchor="end" className="chart-tick">{t.toFixed(2)}</text>
        </g>
      ))}
      {[0, 0.25, 0.5, 0.75, 1].map((t) => (
        <text key={`x${t}`} x={PAD.l + t * plotW} y={H - 12} textAnchor="middle" className="chart-tick">{(t * 100).toFixed(0)}%</text>
      ))}
      <line x1={PAD.l} x2={W - PAD.r} y1={PAD.t + plotH} y2={PAD.t + plotH} className="chart-axis" />
      <text x={PAD.l + plotW / 2} y={H - 1} textAnchor="middle" className="chart-axis-title">Max EPSS</text>

      {pts.map(({ p, x, y }) => {
        const tier = tierOf(p.risk_score);
        return (
          <circle
            key={p.package}
            cx={x}
            cy={y}
            r={p.is_direct ? 5 : 3.6}
            fill={TIER_FILL[tier]}
            stroke={p.is_direct ? '#0D253D' : '#FFFFFF'}
            strokeWidth={p.is_direct ? 1.2 : 0.8}
            className="landscape-dot"
            onClick={() => onPick?.(p)}
          >
            <title>{`${p.package} · risk ${(p.risk_score ?? 0).toFixed(3)} · EPSS ${((p.max_epss ?? 0) * 100).toFixed(1)}%`}</title>
          </circle>
        );
      })}
    </svg>
  );
}
