import React from 'react';

// Remediation ROI from the backend's simulation — shown verbatim. The bar is
// scaled to the largest reduction in this report, not to an absolute promise.
export default function Remediations({ items }) {
  if (!items || items.length === 0) {
    return (
      <section className="panel" aria-label="Remediation plan">
        <div className="empty-state">
          <p className="empty-title">No patches simulated</p>
          <p className="empty-note">
            The lockfile has no advisory-backed package to upgrade, so there is nothing to rank.
          </p>
        </div>
      </section>
    );
  }

  const maxPct = Math.max(...items.map((r) => r.simulated_risk_reduction_pct || 0), 1);

  return (
    <section className="panel" aria-label="Remediation plan">
      <div className="panel-head">
        <h2 className="panel-title">
          Patch plan
          <span className="panel-count">ranked by risk removed</span>
        </h2>
      </div>

      <ol className="remed-list">
        {items.map((r, i) => {
          const pct = r.simulated_risk_reduction_pct || 0;
          return (
            <li key={`${r.package}-${i}`} className="remed-row">
              <span className="remed-rank">{String(i + 1).padStart(2, '0')}</span>
              <div className="remed-main">
                <p className="remed-action">{r.recommended_action}</p>
                <p className="remed-meta">
                  <span className="mono">{r.package}</span>
                  {r.cve && <span className="remed-cve mono">{r.cve}</span>}
                  <span>
                    removes risk for {r.affected_dependents_count} dependent{r.affected_dependents_count === 1 ? '' : 's'}
                  </span>
                </p>
              </div>
              <div className="remed-gain">
                <span className="remed-pct">{pct.toFixed(1)}%</span>
                <span className="remed-bar" aria-hidden="true">
                  <span className="remed-bar-fill" style={{ width: `${(pct / maxPct) * 100}%` }} />
                </span>
                <span className="remed-gain-cap">risk removed</span>
              </div>
            </li>
          );
        })}
      </ol>

      <p className="panel-hint">
        Reduction is the model&rsquo;s re-scored risk after the upgrade, simulated on this lockfile. Upgrading a
        package can pull transitive changes — read the advisories before shipping.
      </p>
    </section>
  );
}
