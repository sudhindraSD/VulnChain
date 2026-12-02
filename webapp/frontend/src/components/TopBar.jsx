import React from 'react';

function StatusPill({ health }) {
  if (health.ok === null) {
    return (
      <span className="status-pill is-probing">
        <span className="status-dot" aria-hidden="true" />
        Checking engine
      </span>
    );
  }
  if (!health.ok) {
    return (
      <span className="status-pill is-down" title="GET /api/health did not answer">
        <span className="status-dot" aria-hidden="true" />
        Engine unreachable
      </span>
    );
  }
  return (
    <span className="status-pill is-up" title={`GET /api/health · ${health.model || 'VulnGAT-HR'}`}>
      <span className="status-dot" aria-hidden="true" />
      {health.model || 'VulnGAT-HR'}
      <span className="status-sep" aria-hidden="true">·</span>
      {health.offline_mode ? 'Offline feeds' : 'Live OSV + EPSS'}
    </span>
  );
}

export default function TopBar({ health, onHome }) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <button className="brand" type="button" onClick={onHome} aria-label="VulnChain home">
          <svg className="brand-mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
            <path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-4z" />
            <path d="M8.5 11.5l2.5 2.5 4.5-5" />
          </svg>
          <span className="brand-name">VulnChain</span>
          <span className="brand-tag">Console</span>
        </button>
        <StatusPill health={health} />
      </div>
    </header>
  );
}
