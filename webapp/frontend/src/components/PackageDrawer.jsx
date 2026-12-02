import React, { useEffect, useRef } from 'react';
import ExplainPanel from './ExplainPanel.jsx';
import { tierOf, TIER_LABELS, TIER_FILL, TIER_INK, formatRisk, formatPct, advisoryUrl } from '../tiers.js';

function Fact({ label, children }) {
  return (
    <div className="fact">
      <span className="fact-label">{label}</span>
      <span className="fact-value">{children}</span>
    </div>
  );
}

export default function PackageDrawer({ pkg, report, onClose }) {
  const closeRef = useRef(null);

  useEffect(() => {
    if (!pkg) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    closeRef.current?.focus();
    return () => document.removeEventListener('keydown', onKey);
  }, [pkg, onClose]);

  if (!pkg) return null;

  const tier = tierOf(pkg.risk_score);
  const advisory = advisoryUrl(pkg.cve);
  const auditRow = report?.project_audit?.audit_rows?.find?.((r) => r.package === pkg.package) || null;
  const paths = (report?.attack_paths || []).filter((p) =>
    Array.isArray(p.chain) && p.chain.includes(pkg.package)
  );

  return (
    <div className="drawer-root" role="presentation">
      <div className="drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={`Package details: ${pkg.name}`}>
        <header className="drawer-head">
          <div>
            <p className="drawer-name">
              {pkg.name} <span className="pkg-version">@{pkg.version}</span>
            </p>
            <p className="drawer-tier" style={{ color: TIER_INK[tier] }}>
              <span className="drawer-tier-dot" style={{ background: TIER_FILL[tier] }} aria-hidden="true" />
              {TIER_LABELS[tier]} · risk {formatRisk(pkg.risk_score)}
            </p>
          </div>
          <button ref={closeRef} type="button" className="drawer-close" onClick={onClose} aria-label="Close package details">
            ×
          </button>
        </header>

        <div className="drawer-body">
          <div className="fact-grid">
            <Fact label="Max EPSS">{formatPct(pkg.max_epss)}</Fact>
            <Fact label="CISA KEV">{pkg.in_kev ? 'Yes' : 'No'}</Fact>
            <Fact label="Scope">{pkg.is_direct ? 'Direct dependency' : 'Transitive dependency'}</Fact>
            <Fact label="Dependents">{pkg.dependents_count ?? 0}</Fact>
            {pkg.cap_applied && <Fact label="Calibration">Score floored at 0.08</Fact>}
            {pkg.not_checked && <Fact label="Feeds not checked">{pkg.not_checked_reason || 'Not checked'}</Fact>}
          </div>

          {pkg.cve && (
            <p className="drawer-advisory">
              Advisory: <span className="mono">{pkg.cve}</span>
            </p>
          )}
          {pkg.cve && advisory && (
            <p className="drawer-advisory-link">
              <a className="text-link" href={advisory} target="_blank" rel="noreferrer">Open advisory ↗</a>
            </p>
          )}

          {auditRow && (
            <section className="drawer-section">
              <h3 className="drawer-h3">Verification audit</h3>
              <ul className="audit-mini">
                {Object.entries(auditRow)
                  .filter(([k]) => k !== 'package')
                  .map(([k, v]) => (
                    <li key={k}>
                      <span className="audit-key">{k.replace(/_/g, ' ')}</span>
                      <span className="audit-val">{typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v)}</span>
                    </li>
                  ))}
              </ul>
            </section>
          )}

          <section className="drawer-section">
            <h3 className="drawer-h3">Why this score</h3>
            <ExplainPanel pkg={pkg} />
          </section>

          {paths.length > 0 && (
            <section className="drawer-section">
              <h3 className="drawer-h3">
                Appears in {paths.length} attack path{paths.length > 1 ? 's' : ''}
              </h3>
              <ul className="drawer-paths">
                {paths.map((p, i) => (
                  <li key={`${p.root}-${i}`} className="drawer-path">
                    <span className="mono drawer-path-root">{p.root}</span>
                    <span className="drawer-path-hops">
                      {p.hops === 0 ? 'is the flagged package' : `→ ${p.hops} hop${p.hops > 1 ? 's' : ''} → ${p.cve}`}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      </aside>
    </div>
  );
}
