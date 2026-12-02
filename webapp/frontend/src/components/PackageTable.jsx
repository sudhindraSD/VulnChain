import React, { useMemo, useState } from 'react';
import { tierOf, TIER_ORDER, TIER_LABELS, TIER_FILL, TIER_INK, compareVersions, formatRisk, formatPct } from '../tiers.js';

const COLUMNS = [
  { id: 'name', label: 'Package & version', sortable: true },
  { id: 'scope', label: 'Scope', sortable: false },
  { id: 'risk_score', label: 'Risk score', sortable: true },
  { id: 'max_epss', label: 'Max EPSS', sortable: true },
  { id: 'signals', label: 'Signals', sortable: false },
  { id: 'tier', label: 'Tier', sortable: true },
];

const RISK_BAR_MAX = 1;

function RiskBar({ score, tier }) {
  const w = Math.max(0, Math.min(100, (score / RISK_BAR_MAX) * 100));
  return (
    <span className="risk-cell">
      <span className="risk-num">{formatRisk(score)}</span>
      <span className="risk-bar" aria-hidden="true">
        <span className="risk-bar-fill" style={{ width: `${w}%`, background: TIER_FILL[tier] }} />
      </span>
    </span>
  );
}

function Signals({ p }) {
  const out = [];
  if (p.in_kev) out.push({ key: 'kev', label: 'KEV', tone: 'critical' });
  if (p.has_own_cve) out.push({ key: 'direct', label: 'Direct CVE', tone: 'critical' });
  if (!p.has_own_cve && (p.risk_score ?? 0) >= 0.08) out.push({ key: 'inherited', label: 'Inherited', tone: 'high' });
  if (p.cap_applied) out.push({ key: 'cap', label: 'Floored ≤ 0.08', tone: 'muted' });
  if (p.not_checked) out.push({ key: 'nc', label: p.not_checked_reason || 'Not checked', tone: 'muted' });
  if (out.length === 0) out.push({ key: 'clean', label: 'Clean', tone: 'ok' });
  return (
    <span className="signal-list">
      {out.slice(0, 3).map((s) => (
        <span key={s.key} className={`signal signal-${s.tone}`}>{s.label}</span>
      ))}
    </span>
  );
}

export default function PackageTable({ packages, tierFilter, onClearTier, onOpenPackage }) {
  const [query, setQuery] = useState('');
  const [scope, setScope] = useState('all'); // all | direct | transitive
  const [riskOnly, setRiskOnly] = useState(false);
  const [sort, setSort] = useState({ id: 'risk_score', dir: 'desc' });

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let rows = packages.filter((p) => {
      const tier = tierOf(p.risk_score);
      if (tierFilter === 'not_checked' ? !p.not_checked : tierFilter && tier !== tierFilter) return false;
      if (scope === 'direct' && !p.is_direct) return false;
      if (scope === 'transitive' && p.is_direct) return false;
      if (riskOnly && !(p.in_kev || (p.max_epss ?? 0) >= 0.1)) return false;
      if (q) {
        const hay = `${p.name} ${p.version} ${p.cve || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const dir = sort.dir === 'asc' ? 1 : -1;
    rows = rows.slice().sort((a, b) => {
      switch (sort.id) {
        case 'name': {
          const an = a.name || '', bn = b.name || '';
          return an < bn ? -dir : an > bn ? dir : compareVersions(a.version, b.version) * dir;
        }
        case 'max_epss':
          return ((a.max_epss ?? -1) - (b.max_epss ?? -1)) * dir || (a.name < b.name ? -1 : 1);
        case 'tier':
          return (TIER_ORDER.indexOf(tierOf(a.risk_score)) - TIER_ORDER.indexOf(tierOf(b.risk_score))) * dir;
        case 'risk_score':
        default:
          return ((a.risk_score ?? -1) - (b.risk_score ?? -1)) * dir || (a.name < b.name ? -1 : 1);
      }
    });
    return rows;
  }, [packages, query, scope, riskOnly, tierFilter, sort]);

  const toggleSort = (id) => {
    setSort((cur) => (cur.id === id ? { id, dir: cur.dir === 'asc' ? 'desc' : 'asc' } : { id, dir: id === 'name' ? 'asc' : 'desc' }));
  };

  const chips = [];
  if (tierFilter) {
    chips.push({
      key: 'tier',
      label: tierFilter === 'not_checked' ? 'Not checked' : TIER_LABELS[tierFilter],
      onClear: onClearTier,
    });
  }

  return (
    <section className="panel" aria-label="Triage table">
      <div className="table-tools">
        <div className="search">
          <svg className="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
          <input
            type="search"
            className="search-input"
            placeholder="Search package, version or CVE…"
            aria-label="Search packages"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div className="seg" role="group" aria-label="Dependency scope">
          {['all', 'direct', 'transitive'].map((s) => (
            <button
              key={s}
              type="button"
              className={`seg-btn${scope === s ? ' is-active' : ''}`}
              aria-pressed={scope === s}
              onClick={() => setScope(s)}
            >
              {s === 'all' ? 'All' : s[0].toUpperCase() + s.slice(1)}
            </button>
          ))}
        </div>

        <label className="check">
          <input type="checkbox" checked={riskOnly} onChange={(e) => setRiskOnly(e.target.checked)} />
          <span>KEV or EPSS ≥ 10% only</span>
        </label>
      </div>

      <div className="chip-row" aria-live="polite">
        {chips.map((c) => (
          <span className="chip" key={c.key}>
            {c.label}
            <button type="button" className="chip-x" onClick={c.onClear} aria-label={`Clear ${c.label} filter`}>×</button>
          </span>
        ))}
        {riskOnly && (
          <span className="chip">
            KEV / EPSS ≥ 10%
            <button type="button" className="chip-x" onClick={() => setRiskOnly(false)} aria-label="Clear risk filter">×</button>
          </span>
        )}
        <span className="chip-count">{filtered.length} of {packages.length} packages</span>
      </div>

      <div className="table-scroll">
        <table className="grid">
          <thead>
            <tr>
              {COLUMNS.map((c) => (
                <th
                  key={c.id}
                  scope="col"
                  className={`col-${c.id}`}
                  aria-sort={sort.id === c.id ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                >
                  {c.sortable ? (
                    <button type="button" className="th-btn" onClick={() => toggleSort(c.id)}>
                      {c.label}
                      <span className="th-arrow" aria-hidden="true">{sort.id === c.id ? (sort.dir === 'asc' ? '↑' : '↓') : ''}</span>
                    </button>
                  ) : (
                    c.label
                  )}
                </th>
              ))}
              <th scope="col" className="col-inspect"><span className="visually-hidden">Inspect</span></th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((p) => {
              const tier = tierOf(p.risk_score);
              return (
                <tr key={p.package} className="grid-row" onClick={() => onOpenPackage(p)}>
                  <td>
                    <span className="pkg-name">{p.name}</span>
                    <span className="pkg-version">{p.version}</span>
                  </td>
                  <td className="col-scope">
                    <span className={`scope scope-${p.is_direct ? 'direct' : 'trans'}`}>{p.is_direct ? 'Direct' : 'Transitive'}</span>
                  </td>
                  <td className="col-risk_score"><RiskBar score={p.risk_score} tier={tier} /></td>
                  <td className="num col-max_epss">{formatPct(p.max_epss)}</td>
                  <td className="col-signals"><Signals p={p} /></td>
                  <td className="col-tier">
                    <span className="tier-tag" style={{ color: TIER_INK[tier], borderColor: TIER_FILL[tier] }}>
                      {TIER_LABELS[tier]}
                    </span>
                  </td>
                  <td className="col-inspect">
                    <button
                      type="button"
                      className="btn btn-tiny"
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenPackage(p);
                      }}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={COLUMNS.length + 1} className="grid-empty">
                  No packages match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
