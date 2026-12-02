import React, { useRef, useState } from 'react';
import { PipelinePreview } from './PipelineStrip.jsx';

export default function UploadZone({ onFile }) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = (files) => {
    const file = files && files[0];
    if (!file) return;
    onFile(file);
  };

  const onDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    handleFiles(e.dataTransfer.files);
  };

  return (
    <div
      className={`dropzone${dragging ? ' is-dragging' : ''}`}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
    >
      <svg className="dropzone-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
        <path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8z" />
        <path d="M14 3v5h5" />
        <path d="M12 18v-5M9.5 15.5L12 13l2.5 2.5" />
      </svg>
      <p className="dropzone-title">Drop a package-lock.json here</p>
      <p className="dropzone-note">npm lockfile v1, v2 or v3 · up to 15 MB · nothing leaves this machine</p>
      <button className="btn btn-primary" type="button" onClick={() => inputRef.current?.click()}>
        Choose lockfile
      </button>
      <input
        ref={inputRef}
        className="visually-hidden"
        type="file"
        accept=".json,application/json"
        aria-label="Package lockfile"
        onChange={(e) => {
          handleFiles(e.target.files);
          e.target.value = '';
        }}
      />
    </div>
  );
}

export function Landing({ onFile, onDemo, demoAvailable }) {
  return (
    <div className="landing">
      <div className="hero">
        <p className="eyebrow">Dependency risk · explainable</p>
        <h1 className="hero-title">
          Every dependency gets a score.
          <span className="hero-title-soft"> Every score shows its path.</span>
        </h1>
        <p className="hero-lede">
          VulnChain reads an npm lockfile, matches OSV advisories and EPSS exploit likelihood, then runs
          VulnGAT-HR over the package graph. You get a triage queue, the attacker&rsquo;s route to each flagged
          package, and a patch plan ranked by what it removes.
        </p>

        <div className="hero-actions">
          <UploadZone onFile={onFile} />
          <div className="hero-aside">
            <p className="aside-title">No lockfile handy?</p>
            <p className="aside-note">Run the bundled sample project first. It is a real npm lockfile, analyzed the same way.</p>
            <button className="btn btn-secondary" type="button" onClick={onDemo} disabled={!demoAvailable}>
              Try the sample lockfile
            </button>
            {!demoAvailable && <p className="aside-note">Sample lockfile not found on the server.</p>}
          </div>
        </div>
      </div>

      <section className="landing-pipe" aria-labelledby="pipe-title">
        <div className="section-head">
          <h2 id="pipe-title" className="section-title">Five stages, one report</h2>
          <p className="section-sub">Each stage writes its timing into the report, so a slow run is visible, not guessed.</p>
        </div>
        <PipelinePreview />
      </section>
    </div>
  );
}
