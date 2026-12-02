import React from 'react';
import { TIER_ORDER, TIER_LABELS, TIER_FILL, TIER_INK } from '../tiers.js';

function countOf(summary, tier) {
  if (!summary) return 0;
  if (tier === 'no_known_risk') return summary.no_known_risk ?? summary.safe ?? 0;
  return summary[tier] ?? 0;
}

function pct(count, total) {
  if (!total) return 0;
  return Math.round((count / total) * 1000) / 10;
}

// Renders report.summary VERBATIM — counts come straight from analyze_project.py,
// never recomputed on the frontend. Clicking a card filters the triage table.
export default function SummaryBar({ summary, totalPackages, packages, active, onPick }) {
  const notChecked = summary?.not_checked ?? 0;
  const reasons = [];
  for (const p of packages || []) {
    if (p.not_checked && p.not_checked_reason && !reasons.includes(p.not_checked_reason)) {
      reasons.push(p.not_checked_reason);
    }
  }

  return (
    <section className="summary" aria-label="Risk tier summary">
      <div className="summary-cards">
        {TIER_ORDER.map((tier) => {
          const count = countOf(summary, tier);
          const share = pct(count, totalPackages);
          const isActive = active === tier;
          return (
            <button
              key={tier}
              type="button"
              className={`tier-card${isActive ? ' is-active' : ''}`}
              style={{ '--tier-color': TIER_FILL[tier], '--tier-ink': TIER_INK[tier] }}
              onClick={() => onPick(isActive ? null : tier)}
              aria-pressed={isActive}
            >
              <span className="tier-card-top">
                <span className="tier-count">{count}</span>
                <span className="tier-share">{share}%</span>
              </span>
              <span className="tier-bar" aria-hidden="true">
                <span className="tier-bar-fill" style={{ width: `${share}%` }} />
              </span>
              <span className="tier-label">{TIER_LABELS[tier]}</span>
            </button>
          );
        })}

        <button
          type="button"
          className={`tier-card tier-card-nc${active === 'not_checked' ? ' is-active' : ''}`}
          onClick={() => onPick(active === 'not_checked' ? null : 'not_checked')}
          aria-pressed={active === 'not_checked'}
        >
          <span className="tier-card-top">
            <span className="tier-count">{notChecked}</span>
            <span className="tier-share">{pct(notChecked, totalPackages)}%</span>
          </span>
          <span className="tier-bar" aria-hidden="true">
            <span className="tier-bar-fill" style={{ width: `${pct(notChecked, totalPackages)}%` }} />
          </span>
          <span className="tier-label">Not checked</span>
        </button>
      </div>

      <div className="summary-band">
        <span className="band-item">
          <span className="band-num">{summary?.kev_count ?? 0}</span> in CISA KEV
        </span>
        <span className="band-item">
          <span className="band-num">{summary?.high_epss_count ?? 0}</span> with EPSS ≥ 10%
        </span>
        {notChecked > 0 && (
          <span className="band-item band-warn">
            {notChecked} not checked{reasons.length > 0 && ` — ${reasons.join('; ')}`}
          </span>
        )}
        {summary?.cap_applied_count > 0 && (
          <span className="band-item">
            {summary.cap_applied_count} scores floored by the 0.08 calibration cap
          </span>
        )}
      </div>
    </section>
  );
}
