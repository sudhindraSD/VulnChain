import React from 'react';

// Instrument strip under the masthead: mirrors the backend's own status
// signals (tier counts, unchecked set, request timestamp) — nothing invented.
export default function StatusStrip({ report, analyzedAt }) {
  const notChecked = report.summary?.not_checked ?? 0;
  const total = report.total_packages ?? 0;
  const reasons = report.summary?.not_checked_reasons || {};

  const time = analyzedAt
    ? analyzedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : '—';

  // Model health: how much of the tree the scorer actually scored vs skipped.
  const coverage = total > 0 ? Math.round(((total - notChecked) / total) * 100) : 100;
  const health = coverage >= 90 ? 'ok' : coverage >= 50 ? 'warn' : 'bad';

  return (
    <div className="status-strip" aria-label="System status">
      <span className="eyebrow">Live signals</span>
      <span className="status-item">
        <span className={`status-dot ${health === 'ok' ? '' : health}`} aria-hidden="true" />
        MODEL HEALTH {coverage}% SCORED
      </span>
      <span className="status-item">NODES {total}</span>
      <span className="status-item">NOT CHECKED {notChecked}</span>
      {Object.entries(reasons).length > 0 && (
        <span className="status-item">
          {Object.entries(reasons).map(([r, n]) => `${n} ${r}`).join(' · ')}
        </span>
      )}
      <span className="status-item">ANALYZED {time}</span>
    </div>
  );
}
