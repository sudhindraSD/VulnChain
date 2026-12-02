import React from 'react';

const STEPS = [
  { name: 'Parse', note: 'npm lockfile → package set' },
  { name: 'Match', note: 'OSV advisories + EPSS scores' },
  { name: 'Graph', note: 'heterogeneous package ↔ CVE graph' },
  { name: 'Score', note: 'VulnGAT-HR message passing' },
  { name: 'Explain', note: 'attack paths + patch plan' },
];

// Static preview for the landing screen. No numbers: nothing has been analyzed.
export function PipelinePreview() {
  return (
    <ol className="pipe pipe-preview" aria-label="How an analysis runs">
      {STEPS.map((s, i) => (
        <li className="pipe-step" key={s.name}>
          <span className="pipe-index">{String(i + 1).padStart(2, '0')}</span>
          <span className="pipe-body">
            <span className="pipe-name">{s.name}</span>
            <span className="pipe-note">{s.note}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}

function ms(v) {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '—';
  return v < 1000 ? `${Math.round(v)} ms` : `${(v / 1000).toFixed(1)} s`;
}

// Real run: label, wall-clock duration and the backend's own detail string.
export default function PipelineStrip({ stages }) {
  if (!Array.isArray(stages) || stages.length === 0) return null;
  return (
    <ol className="pipe pipe-live" aria-label="Pipeline stages for this run">
      {stages.map((s, i) => (
        <li className="pipe-step" key={`${s.label}-${i}`}>
          <span className="pipe-index">{String(i + 1).padStart(2, '0')}</span>
          <span className="pipe-body">
            <span className="pipe-row">
              <span className="pipe-name">{s.label}</span>
              <span className="pipe-ms">{ms(s.duration_ms)}</span>
            </span>
            {s.detail && <span className="pipe-note">{s.detail}</span>}
          </span>
        </li>
      ))}
    </ol>
  );
}
