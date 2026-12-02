import React, { useMemo, useState } from 'react';
import SummaryBar from './SummaryBar.jsx';
import PackageTable from './PackageTable.jsx';
import PipelineStrip from './PipelineStrip.jsx';
import AttackPaths from './AttackPaths.jsx';
import DependencySubgraph from './DependencySubgraph.jsx';
import Remediations from './Remediations.jsx';
import Diagnostics from './Diagnostics.jsx';

const TABS = [
  { id: 'triage', label: 'Triage' },
  { id: 'paths', label: 'Attack Paths & Graph' },
  { id: 'patch', label: 'Remediation Plan' },
  { id: 'diag', label: 'Model Diagnostics' },
];

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function csvCell(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(packages) {
  const head = ['package', 'version', 'scope', 'risk_score', 'max_epss', 'in_kev', 'has_own_cve', 'cve', 'dependents_count', 'cap_applied', 'not_checked', 'not_checked_reason'];
  const rows = packages.map((p) =>
    [
      p.name,
      p.version,
      p.is_direct ? 'direct' : 'transitive',
      typeof p.risk_score === 'number' ? p.risk_score.toFixed(4) : '',
      p.max_epss ?? '',
      p.in_kev ? 'true' : 'false',
      p.has_own_cve ? 'true' : 'false',
      p.cve || '',
      p.dependents_count ?? 0,
      p.cap_applied ? 'true' : 'false',
      p.not_checked ? 'true' : 'false',
      p.not_checked_reason || '',
    ].map(csvCell).join(',')
  );
  return [head.join(','), ...rows].join('\n');
}

function fmtTime(ts) {
  const d = ts ? new Date(ts) : null;
  if (!d || Number.isNaN(d.getTime())) return '';
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function ResultsView({ report, filename, onReset, onOpenPackage }) {
  const [tab, setTab] = useState('triage');
  const [tierFilter, setTierFilter] = useState(null);
  const [focusedPath, setFocusedPath] = useState(null);

  const packages = report.packages || [];
  const auditByPackage = useMemo(() => {
    const rows = report.project_audit?.audit_rows;
    return new Map((Array.isArray(rows) ? rows : []).map((r) => [r.package, r]));
  }, [report.project_audit]);

  const pickTier = (tier) => {
    setTierFilter(tier);
    setTab('triage');
  };

  return (
    <div className="results">
      <div className="results-head">
        <div className="results-id">
          <h1 className="results-file">{filename || 'package-lock.json'}</h1>
          <p className="results-meta">
            {packages.length} packages
            {report.total_packages ? ` · ${report.total_packages} graph nodes` : ''}
            {fmtTime(report.timestamp) ? ` · analyzed ${fmtTime(report.timestamp)}` : ''}
            {report.request_id ? ` · run ${report.request_id}` : ''}
          </p>
        </div>
        <div className="results-actions">
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => download('vulnchain-report.json', JSON.stringify(report, null, 2), 'application/json')}
          >
            Export JSON
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => download('vulnchain-packages.csv', toCsv(packages), 'text/csv')}
          >
            Export CSV
          </button>
          <button type="button" className="btn btn-secondary" onClick={onReset}>
            Analyze another lockfile
          </button>
        </div>
      </div>

      <SummaryBar
        summary={report.summary}
        totalPackages={report.total_packages || packages.length}
        packages={packages}
        active={tierFilter}
        onPick={pickTier}
      />

      <PipelineStrip stages={report.pipeline_stages} />

      <nav className="tabs" role="tablist" aria-label="Report sections">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={`tab${tab === t.id ? ' is-active' : ''}`}
            onClick={() => setTab(t.id)}
          >
            {t.label}
            {t.id === 'triage' && tierFilter ? <span className="tab-dot" aria-hidden="true" /> : null}
          </button>
        ))}
      </nav>

      {tab === 'triage' && (
        <PackageTable
          packages={packages}
          tierFilter={tierFilter}
          onClearTier={() => setTierFilter(null)}
          onOpenPackage={onOpenPackage}
        />
      )}

      {tab === 'paths' && (
        <div className="paths-layout">
          <AttackPaths
            paths={report.attack_paths}
            focusedPath={focusedPath}
            onFocus={(p) => setFocusedPath((cur) => (cur && cur.root === p.root && cur.cve === p.cve ? null : p))}
          />
          <DependencySubgraph
            graph={report.graph}
            packages={packages}
            focusedPath={focusedPath}
            onOpenPackage={onOpenPackage}
          />
        </div>
      )}

      {tab === 'patch' && <Remediations items={report.remediations} />}

      {tab === 'diag' && (
        <Diagnostics report={report} auditByPackage={auditByPackage} onOpenPackage={onOpenPackage} />
      )}
    </div>
  );
}
