import React, { useMemo, useState } from 'react';
import { RiskHistogram, TierDonut, RiskLandscape } from './Charts.jsx';

const AUDIT_COLS = [
  { id: 'package', label: 'Package' },
  { id: 'cve', label: 'Advisory' },
  { id: 'unmasked_model_score', label: 'Full model', num: true },
  { id: 'masked_model_score', label: 'Own features masked', num: true },
  { id: 'label_prop_score', label: 'Label propagation', num: true },
  { id: 'feature_shuffle_score', label: 'Feature shuffle', num: true },
  { id: 'masked_bfs_floor', label: 'BFS floor', num: true },
  { id: 'model_vs_bfs_gain', label: 'Model vs BFS', num: false },
];

const fmt = (v) => (typeof v === 'number' ? v.toFixed(4) : v ?? '—');

export default function Diagnostics({ report, onOpenPackage }) {
  const [sort, setSort] = useState({ id: 'unmasked_model_score', dir: 'desc' });
  const packages = report.packages || [];
  const audit = report.project_audit || {};
  const rows = Array.isArray(audit.audit_rows) ? audit.audit_rows : [];
  const pkgById = useMemo(() => new Map(packages.map((p) => [p.package, p])), [packages]);

  const sorted = useMemo(() => {
    const dir = sort.dir === 'asc' ? 1 : -1;
    return rows.slice().sort((a, b) => {
      const av = a[sort.id];
      const bv = b[sort.id];
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });
  }, [rows, sort]);

  const toggle = (id) => setSort((c) => ({ id, dir: c.id === id ? (c.dir === 'asc' ? 'desc' : 'asc') : 'desc' }));

  const vulnerable = packages.filter((p) => (p.risk_score ?? 0) >= 0.08);
  const directCount = packages.filter((p) => p.is_direct).length;
  const transitiveCount = packages.length - directCount;

  return (
    <div className="diag">
      <div className="diag-stats">
        <div className="stat">
          <span className="stat-num">{report.total_packages ?? packages.length}</span>
          <span className="stat-cap">graph nodes</span>
        </div>
        <div className="stat">
          <span className="stat-num">{directCount}</span>
          <span className="stat-cap">direct dependencies</span>
        </div>
        <div className="stat">
          <span className="stat-num">{transitiveCount}</span>
          <span className="stat-cap">transitive dependencies</span>
        </div>
        <div className="stat">
          <span className="stat-num">{vulnerable.length}</span>
          <span className="stat-cap">at or above 0.08</span>
        </div>
      </div>

      <div className="chart-grid">
        <section className="panel chart-card" aria-labelledby="hist-title">
          <div className="panel-head">
            <h2 className="panel-title" id="hist-title">Score distribution</h2>
          </div>
          <p className="chart-caption">How the {packages.length} packages spread across the 0–1 risk scale.</p>
          <RiskHistogram packages={packages} />
        </section>

        <section className="panel chart-card" aria-labelledby="donut-title">
          <div className="panel-head">
            <h2 className="panel-title" id="donut-title">Tier share</h2>
          </div>
          <p className="chart-caption">Counts from the report summary, unchanged.</p>
          <TierDonut summary={report.summary} total={packages.length} />
        </section>

        <section className="panel chart-card chart-wide" aria-labelledby="land-title">
          <div className="panel-head">
            <h2 className="panel-title" id="land-title">Exploit likelihood vs model score</h2>
          </div>
          <p className="chart-caption">Direct dependencies are outlined. Click a dot to open the package.</p>
          <RiskLandscape packages={packages} onPick={(p) => onOpenPackage?.(p)} />
        </section>
      </div>

      <section className="panel" aria-labelledby="audit-title">
        <div className="panel-head">
          <h2 className="panel-title" id="audit-title">
            Ablation audit
            <span className="panel-count">{rows.length} packages</span>
          </h2>
        </div>
        {audit.summary_claim && <p className="claim">{audit.summary_claim}</p>}
        <p className="chart-caption">
          Each row masks a signal and re-scores. If a package stays high with its own advisory hidden, the score
          comes from graph structure rather than the CVE text alone.
        </p>

        {rows.length > 0 ? (
          <div className="table-scroll">
            <table className="grid grid-audit">
              <thead>
                <tr>
                  {AUDIT_COLS.map((c) => (
                    <th key={c.id} scope="col" aria-sort={sort.id === c.id ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                      <button type="button" className="th-btn" onClick={() => toggle(c.id)}>
                        {c.label}
                        <span className="th-arrow" aria-hidden="true">{sort.id === c.id ? (sort.dir === 'asc' ? '↑' : '↓') : ''}</span>
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sorted.map((r) => (
                  <tr
                    key={`${r.package}-${r.cve}`}
                    className="grid-row"
                    onClick={() => {
                      const p = pkgById.get(r.package);
                      if (p) onOpenPackage?.(p);
                    }}
                  >
                    <td><span className="mono">{r.package}</span></td>
                    <td><span className="mono muted">{r.cve || '—'}</span></td>
                    <td className="num">{fmt(r.unmasked_model_score)}</td>
                    <td className="num">{fmt(r.masked_model_score)}</td>
                    <td className="num">{fmt(r.label_prop_score)}</td>
                    <td className="num">{fmt(r.feature_shuffle_score)}</td>
                    <td className="num">{fmt(r.masked_bfs_floor)}</td>
                    <td className="num gain">{r.model_vs_bfs_gain || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="explain-empty">The backend reported no audit rows for this lockfile.</p>
        )}
      </section>
    </div>
  );
}
