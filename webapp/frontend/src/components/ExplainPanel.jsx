import React from 'react';
import { tierOf, TIER_LABELS, TIER_FILL, TIER_INK, formatRisk, formatPct } from '../tiers.js';

function Row({ label, children, tone }) {
  return (
    <li className={`factor-row${tone ? ` factor-${tone}` : ''}`}>
      <span className="factor-label">{label}</span>
      <span className="factor-text">{children}</span>
    </li>
  );
}

// Every line below is a field the backend returned for this package. The model's
// internal weights are not exposed, so the drawer shows the inputs it was given.
export default function ExplainPanel({ pkg }) {
  if (!pkg) return null;
  const tier = tierOf(pkg.risk_score);

  return (
    <div className="explain">
      <p className="explain-head">
        VulnGAT-HR scored this package <strong>{formatRisk(pkg.risk_score)}</strong>. The evidence behind that score:
      </p>
      <ul className="factor-list">
        <Row label="Own advisory" tone={pkg.has_own_cve ? 'up' : 'flat'}>
          {pkg.cve ? `${pkg.cve} is reported against this exact version.` : 'No advisory names this version directly.'}
        </Row>
        <Row label="Vulnerable descendants" tone={pkg.has_vuln_descendant ? 'up' : 'flat'}>
          {pkg.has_vuln_descendant
            ? 'A package it depends on carries an advisory, so risk propagates here.'
            : 'Nothing beneath it carries an advisory in this lockfile.'}
        </Row>
        <Row label="Exploit likelihood" tone={(pkg.max_epss ?? 0) >= 0.1 ? 'up' : 'flat'}>
          Max EPSS {formatPct(pkg.max_epss)} — {((pkg.max_epss ?? 0) >= 0.1) ? 'above the 10% watch line.' : 'below the 10% watch line.'}
        </Row>
        <Row label="Known exploited" tone={pkg.in_kev ? 'up' : 'flat'}>
          {pkg.in_kev ? 'Listed in CISA KEV: exploited in the wild.' : 'Not in the CISA KEV catalog.'}
        </Row>
        <Row label="Blast radius" tone={(pkg.dependents_count ?? 0) > 0 ? 'flat' : 'flat'}>
          {pkg.dependents_count ?? 0} package{(pkg.dependents_count ?? 0) === 1 ? '' : 's'} depend on it in this lockfile.
        </Row>
        <Row label="Calibration" tone={pkg.cap_applied ? 'flat' : 'flat'}>
          {pkg.cap_applied
            ? 'BFS floor applied: the raw model score was below 0.08 and was raised to 0.08, not left clean.'
            : 'No BFS floor was applied; the raw score stands.'}
        </Row>
        {pkg.not_checked && (
          <Row label="Feeds not checked" tone="up">
            {pkg.not_checked_reason || 'This package was not fully checked.'}
          </Row>
        )}
      </ul>
      <p className="explain-tier" style={{ color: TIER_INK[tier] }}>
        Tier {TIER_LABELS[tier]} · cutoffs 0.40 / 0.20 / 0.08
        <span className="explain-swatch" style={{ background: TIER_FILL[tier] }} aria-hidden="true" />
      </p>
    </div>
  );
}
