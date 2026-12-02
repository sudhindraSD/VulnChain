import React, { useState } from 'react';

// Attack chains from the backend: root (direct dep) → … → vulnerable sink.
// Clicking a card highlights that chain in the dependency graph.
export default function AttackPaths({ paths, focusedPath, onFocus }) {
  const [filter, setFilter] = useState('all'); // all | direct | transitive

  if (!paths || paths.length === 0) {
    return (
      <section className="panel" aria-label="Attack paths">
        <div className="empty-state">
          <p className="empty-title">No attack paths reported</p>
          <p className="empty-note">
            Either no flagged package is reachable from a direct dependency in this lockfile, or the model
            found no exploitable route. Check the Triage tab for per-package scores.
          </p>
        </div>
      </section>
    );
  }

  const list = paths.filter((p) => {
    if (filter === 'direct') return !!p.is_self_vuln;
    if (filter === 'transitive') return !p.is_self_vuln;
    return true;
  });

  const isFocused = (p) =>
    !!focusedPath && focusedPath.root === p.root && focusedPath.cve === p.cve && focusedPath.hops === p.hops;

  return (
    <section className="panel attack-paths" aria-label="Attack paths">
      <div className="panel-head">
        <h2 className="panel-title">Attack paths</h2>
        <div className="seg" role="group" aria-label="Path origin">
          {[
            { id: 'all', label: `All (${paths.length})` },
            { id: 'direct', label: `Direct (${paths.filter((p) => p.is_self_vuln).length})` },
            { id: 'transitive', label: `Transitive (${paths.filter((p) => !p.is_self_vuln).length})` },
          ].map((s) => (
            <button
              key={s.id}
              type="button"
              className={`seg-btn${filter === s.id ? ' is-active' : ''}`}
              aria-pressed={filter === s.id}
              onClick={() => setFilter(s.id)}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <ul className="path-list">
        {list.map((p, i) => (
          <li key={`${p.root}-${p.cve}-${i}`}>
            <button
              type="button"
              className={`path-card${isFocused(p) ? ' is-focused' : ''}`}
              aria-pressed={isFocused(p)}
              onClick={() => onFocus(p)}
            >
              <span className="path-top">
                <span className={`path-kind ${p.is_self_vuln ? 'path-kind-direct' : 'path-kind-trans'}`}>
                  {p.is_self_vuln ? 'Direct' : 'Transitive'}
                </span>
                <span className="path-hops">
                  {p.hops === 0 ? 'flagged package itself' : `${p.hops} hop${p.hops > 1 ? 's' : ''}`}
                </span>
              </span>

              <span className="path-chain">
                {(p.chain || []).map((id, j) => (
                  <React.Fragment key={id}>
                    {j > 0 && <span className="path-arrow" aria-hidden="true">→</span>}
                    <span
                      className={`mono path-node${j === 0 ? ' path-node-root' : ''}${j === (p.chain || []).length - 1 ? ' path-node-sink' : ''}`}
                    >
                      {id}
                    </span>
                  </React.Fragment>
                ))}
                {p.cve && (
                  <>
                    <span className="path-arrow" aria-hidden="true">→</span>
                    <span className="mono path-node path-node-cve">{p.cve}</span>
                  </>
                )}
              </span>

              {p.impact_summary && <span className="path-impact">{p.impact_summary}</span>}
            </button>
          </li>
        ))}
      </ul>
      <p className="panel-hint">
        Select a path to highlight it in the graph. Package names open the drawer.
      </p>
    </section>
  );
}
