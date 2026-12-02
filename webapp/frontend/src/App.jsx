import React, { useCallback, useEffect, useRef, useState } from 'react';
import TopBar from './components/TopBar.jsx';
import LoadingView from './components/LoadingView.jsx';
import ErrorPanel from './components/ErrorPanel.jsx';
import ResultsView from './components/ResultsView.jsx';
import PackageDrawer from './components/PackageDrawer.jsx';
import { analyzeLockfile, analyzeDemo, checkHealth, preflightError, AnalyzeError } from './api.js';
import { Landing } from './components/UploadZone.jsx';

const TIMEOUT_MS = 150000;

export default function App() {
  const [health, setHealth] = useState({ ok: null });
  const [phase, setPhase] = useState('idle'); // idle | loading | results | error
  const [report, setReport] = useState(null);
  const [filename, setFilename] = useState('');
  const [error, setError] = useState(null);
  const [drawerPkg, setDrawerPkg] = useState(null);

  const abortRef = useRef(null);
  const lastFileRef = useRef(null);

  useEffect(() => {
    let alive = true;
    checkHealth()
      .then((h) => alive && setHealth({ ok: true, ...h }))
      .catch(() => alive && setHealth({ ok: false }));
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => () => abortRef.current?.abort(), []);

  const run = useCallback(async (loader, name) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);

    setFilename(name);
    setDrawerPkg(null);
    setError(null);
    setPhase('loading');

    try {
      const data = await loader(ctrl.signal);
      setReport(data);
      if (data?.filename) setFilename(data.filename);
      setPhase('results');
    } catch (err) {
      setError(
        err instanceof AnalyzeError
          ? err
          : new AnalyzeError('Something went wrong', String(err?.message || err))
      );
      setPhase('error');
    } finally {
      clearTimeout(timer);
    }
  }, []);

  const handleFile = useCallback(
    async (file) => {
      const problem = await preflightError(file);
      if (problem) {
        setFilename(file.name);
        setError(new AnalyzeError('Unsupported file', problem));
        setPhase('error');
        return;
      }
      lastFileRef.current = file;
      run((signal) => analyzeLockfile(file, signal), file.name);
    },
    [run]
  );

  const handleDemo = useCallback(() => {
    lastFileRef.current = null;
    run((signal) => analyzeDemo(signal), 'sample-lock.json');
  }, [run]);

  const handleReset = useCallback(() => {
    abortRef.current?.abort();
    lastFileRef.current = null;
    setReport(null);
    setError(null);
    setDrawerPkg(null);
    setPhase('idle');
  }, []);

  const retry = useCallback(() => {
    if (lastFileRef.current) handleFile(lastFileRef.current);
    else handleDemo();
  }, [handleFile, handleDemo]);

  const demoAvailable = health.ok === true ? health.demo_available !== false : true;

  return (
    <div className="app">
      <a className="skip-link" href="#main">Skip to content</a>
      <TopBar health={health} onHome={handleReset} />

      <main id="main" className="app-main">
        {phase === 'idle' && (
          <Landing onFile={handleFile} onDemo={handleDemo} demoAvailable={demoAvailable} health={health} />
        )}
        {phase === 'loading' && <LoadingView fileName={filename} />}
        {phase === 'error' && (
          <ErrorPanel error={error} canRetry={!!lastFileRef.current} onRetry={retry} onReset={handleReset} />
        )}
        {phase === 'results' && report && (
          <ResultsView
            report={report}
            filename={filename}
            onReset={handleReset}
            onOpenPackage={setDrawerPkg}
          />
        )}
      </main>

      <PackageDrawer
        pkg={drawerPkg}
        report={report}
        onClose={() => setDrawerPkg(null)}
      />

      <footer className="app-foot">
        <span>VulnChain · VulnGAT-HR</span>
        <span className="app-foot-note">
          Risk scores are model output on the uploaded lockfile. No package code is executed.
        </span>
      </footer>
    </div>
  );
}
