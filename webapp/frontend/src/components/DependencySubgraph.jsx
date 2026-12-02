import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { tierOf, TIER_FILL, advisoryUrl } from '../tiers.js';

const MAX_NODES = 250;
const MIN_K = 0.35;
const MAX_K = 4;

function hash01(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h / 4294967296;
}

// Deterministic Fruchterman–Reingold. Same lockfile → same picture, every visit.
function layout(nodes, edges) {
  const W = 1000;
  const H = 700;
  const CX = W / 2;
  const CY = H / 2;
  const n = nodes.length;
  const pos = new Array(n);
  nodes.forEach((nd, i) => {
    const a = (i / Math.max(1, n)) * Math.PI * 2 + hash01(nd.id) * 1.2;
    const r = Math.min(W, H) * 0.32 * (0.7 + hash01(`${nd.id}|r`) * 0.6);
    pos[i] = { x: CX + Math.cos(a) * r, y: CY + Math.sin(a) * r };
  });

  const idx = new Map(nodes.map((nd, i) => [nd.id, i]));
  const deg = new Array(n).fill(0);
  for (const e of edges) {
    const s = idx.get(e.source);
    const t = idx.get(e.target);
    if (s != null && t != null) {
      deg[s] += 1;
      deg[t] += 1;
    }
  }

  const k = Math.sqrt((W * H) / Math.max(1, n)) * 1.05;
  const iters = n > 150 ? 220 : 280;
  let temp = W * 0.1;
  const disp = pos.map(() => ({ x: 0, y: 0 }));

  for (let it = 0; it < iters; it++) {
    for (let i = 0; i < n; i++) {
      disp[i].x = 0;
      disp[i].y = 0;
    }

    for (let i = 0; i < n; i++) {
      const pi = pos[i];
      for (let j = i + 1; j < n; j++) {
        const pj = pos[j];
        let dx = pi.x - pj.x;
        let dy = pi.y - pj.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) {
          dx = 0.1 + hash01(`${nodes[i].id}|${it}`) * 0.2;
          dy = 0.1 + hash01(`${nodes[j].id}|${it}`) * 0.2;
          d2 = dx * dx + dy * dy;
        }
        const d = Math.sqrt(d2);
        const hub = 1 + Math.min(0.9, 0.06 * (deg[i] + deg[j]));
        const f = ((k * k) / d) * hub;
        const ux = dx / d;
        const uy = dy / d;
        disp[i].x += ux * f;
        disp[i].y += uy * f;
        disp[j].x -= ux * f;
        disp[j].y -= uy * f;
      }
    }

    for (const e of edges) {
      const s = idx.get(e.source);
      const t = idx.get(e.target);
      if (s == null || t == null) continue;
      const a = pos[s];
      const b = pos[t];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.max(0.05, Math.hypot(dx, dy));
      const f = (d * d) / k;
      const ux = dx / d;
      const uy = dy / d;
      disp[s].x -= ux * f;
      disp[s].y -= uy * f;
      disp[t].x += ux * f;
      disp[t].y += uy * f;
    }

    for (let i = 0; i < n; i++) {
      disp[i].x += (CX - pos[i].x) * 0.015;
      disp[i].y += (CY - pos[i].y) * 0.015;
    }

    for (let i = 0; i < n; i++) {
      const dl = Math.max(0.001, Math.hypot(disp[i].x, disp[i].y));
      const step = Math.min(dl, temp);
      pos[i].x += (disp[i].x / dl) * step;
      pos[i].y += (disp[i].y / dl) * step;
    }
    temp *= 0.985;
  }

  // Robust bounds: the 3rd/97th percentile, so a couple of far-flung outliers
  // cannot shrink the whole layout into a corner.
  const xs = pos.map((p) => p.x).sort((a, b) => a - b);
  const ys = pos.map((p) => p.y).sort((a, b) => a - b);
  const q = (arr, f) => arr[Math.min(arr.length - 1, Math.max(0, Math.round(f * (arr.length - 1))))];
  const pad = 40;
  const loX = q(xs, 0.03);
  const hiX = q(xs, 0.97);
  const loY = q(ys, 0.03);
  const hiY = q(ys, 0.97);
  const spanX = Math.max(1, hiX - loX);
  const spanY = Math.max(1, hiY - loY);

  // Rescale about the robust centre so the drawn cluster fills the canvas.
  const aspect = W / H;
  let scale = Math.min((W - pad * 2) / spanX, (H - pad * 2) / spanY);
  if (spanX / spanY > aspect) scale = (W - pad * 2) / spanX;
  const cx = (loX + hiX) / 2;
  const cy = (loY + hiY) / 2;
  for (const p of pos) {
    p.x = CX + (p.x - cx) * scale;
    p.y = CY + (p.y - cy) * scale;
  }

  return { pos, bbox: { x: 0, y: 0, w: W, h: H } };
}

function nodeColor(nd, pkg) {
  if (nd.type === 'CVE') return TIER_FILL.critical;
  if (!pkg) return '#64748B';
  const tier = tierOf(pkg.risk_score);
  if (tier === 'no_known_risk') return '#64748B';
  return TIER_FILL[tier];
}

export default function DependencySubgraph({ graph, packages, focusedPath, onOpenPackage }) {
  const [mode, setMode] = useState('risk'); // risk | full
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const [hovered, setHovered] = useState(null);
  const svgRef = useRef(null);
  const dragRef = useRef(null);

  const pkgById = useMemo(() => new Map((packages || []).map((p) => [p.package, p])), [packages]);

  const built = useMemo(() => {
    const g = graph || { nodes: [], edges: [] };
    const allNodes = Array.isArray(g.nodes) ? g.nodes : [];
    const allEdges = Array.isArray(g.edges) ? g.edges : [];

    if (mode === 'risk') {
      const keep = new Set();
      for (const nd of allNodes) {
        if (nd.type === 'CVE') {
          keep.add(nd.id);
          continue;
        }
        const p = pkgById.get(nd.id);
        if (p && ((p.risk_score ?? 0) >= 0.08 || p.not_checked)) keep.add(nd.id);
      }
      return {
        nodes: allNodes.filter((nd) => keep.has(nd.id)),
        edges: allEdges.filter((e) => keep.has(e.source) && keep.has(e.target)),
        truncated: false,
      };
    }

    const nodes = allNodes.slice(0, MAX_NODES);
    const ids = new Set(nodes.map((n) => n.id));
    return {
      nodes,
      edges: allEdges.filter((e) => ids.has(e.source) && ids.has(e.target)),
      truncated: allNodes.length > MAX_NODES,
    };
  }, [graph, pkgById, mode]);

  const { pos, bbox } = useMemo(() => layout(built.nodes, built.edges), [built]);
  const index = useMemo(() => new Map(built.nodes.map((nd, i) => [nd.id, i])), [built.nodes]);

  const neighbors = useMemo(() => {
    const m = new Map();
    for (const e of built.edges) {
      if (!m.has(e.source)) m.set(e.source, new Set());
      if (!m.has(e.target)) m.set(e.target, new Set());
      m.get(e.source).add(e.target);
      m.get(e.target).add(e.source);
    }
    return m;
  }, [built.edges]);

  const chain = useMemo(() => {
    const s = new Set();
    if (focusedPath) {
      for (const id of focusedPath.chain || []) s.add(id);
      if (focusedPath.cve) s.add(focusedPath.cve);
    }
    return s;
  }, [focusedPath]);

  const isolate = useMemo(() => {
    if (hovered) {
      const s = new Set(neighbors.get(hovered) || []);
      s.add(hovered);
      return s;
    }
    if (chain.size > 0) return chain;
    return null;
  }, [hovered, neighbors, chain]);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return undefined;
    const onWheel = (e) => {
      e.preventDefault();
      const ctm = svg.getScreenCTM();
      if (!ctm) return;
      const pt = svg.createSVGPoint();
      pt.x = e.clientX;
      pt.y = e.clientY;
      const p = pt.matrixTransform(ctm.inverse());
      setView((v) => {
        const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
        const k = Math.min(MAX_K, Math.max(MIN_K, v.k * factor));
        return { k, x: v.x + p.x * (v.k - k), y: v.y + p.y * (v.k - k) };
      });
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, []);

  const zoomBy = useCallback((factor) => {
    setView((v) => {
      const k = Math.min(MAX_K, Math.max(MIN_K, v.k * factor));
      const cx = bbox.x + bbox.w / 2;
      const cy = bbox.y + bbox.h / 2;
      return { k, x: v.x + cx * (v.k - k), y: v.y + cy * (v.k - k) };
    });
  }, [bbox]);

  const fit = useCallback(() => setView({ k: 1, x: 0, y: 0 }), []);

  const onPointerDown = (e) => {
    if (e.button !== 0) return;
    const ctm = svgRef.current?.getScreenCTM();
    const perPx = ctm && ctm.a ? 1 / ctm.a : 1;
    dragRef.current = { x: e.clientX, y: e.clientY, tx: view.x, ty: view.y, moved: 0, perPx };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e) => {
    const d = dragRef.current;
    if (!d) return;
    const dx = e.clientX - d.x;
    const dy = e.clientY - d.y;
    d.moved = Math.max(d.moved, Math.abs(dx) + Math.abs(dy));
    if (d.moved > 4) {
      setView((v) => ({ ...v, x: d.tx + dx * d.perPx, y: d.ty + dy * d.perPx }));
    }
  };

  const onPointerUp = () => {
    dragRef.current = null;
  };

  const onClickNode = (nd) => {
    if (dragRef.current && dragRef.current.moved > 4) return;
    if (nd.type === 'CVE') {
      const url = advisoryUrl(nd.cve || nd.id);
      if (url) window.open(url, '_blank', 'noreferrer');
      return;
    }
    const p = pkgById.get(nd.id);
    if (p) onOpenPackage(p);
  };

  if (built.nodes.length === 0) {
    return (
      <section className="panel graph-panel" aria-label="Dependency graph">
        <div className="empty-state">
          <p className="empty-title">Nothing to draw in the risk subgraph</p>
          <p className="empty-note">No package in this lockfile scored at or above the moderate threshold (0.08).</p>
        </div>
      </section>
    );
  }

  const labelVisible = (nd) => {
    if (hovered === nd.id || chain.has(nd.id)) return true;
    if (view.k >= 1.4) return true;
    const p = pkgById.get(nd.id);
    return nd.type === 'CVE' || nd.is_direct || (p && (p.risk_score ?? 0) >= 0.2);
  };

  return (
    <section className="panel graph-panel" aria-label="Dependency graph">
      <div className="panel-head">
        <h2 className="panel-title">
          Dependency graph
          <span className="panel-count">{built.nodes.length} nodes · {built.edges.length} edges</span>
        </h2>
        <div className="graph-tools">
          <div className="seg" role="group" aria-label="Graph scope">
            <button type="button" className={`seg-btn${mode === 'risk' ? ' is-active' : ''}`} aria-pressed={mode === 'risk'} onClick={() => { setMode('risk'); fit(); }}>
              Risk subgraph
            </button>
            <button type="button" className={`seg-btn${mode === 'full' ? ' is-active' : ''}`} aria-pressed={mode === 'full'} onClick={() => { setMode('full'); fit(); }}>
              Full graph
            </button>
          </div>
          <div className="zoom-tools">
            <button type="button" className="icon-btn" onClick={() => zoomBy(1.25)} aria-label="Zoom in">+</button>
            <button type="button" className="icon-btn" onClick={() => zoomBy(1 / 1.25)} aria-label="Zoom out">−</button>
            <button type="button" className="icon-btn icon-btn-wide" onClick={fit}>Fit</button>
          </div>
        </div>
      </div>

      <div className={`graph-canvas${dragRef.current ? ' is-dragging' : ''}`}>
        <svg
          ref={svgRef}
          className="graph-svg"
          viewBox={`${bbox.x} ${bbox.y} ${bbox.w} ${bbox.h}`}
          preserveAspectRatio="xMidYMid meet"
          role="img"
          aria-label={`Dependency graph: ${built.nodes.length} nodes, ${built.edges.length} edges. Use the triage table for the same data as rows.`}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerLeave={onPointerUp}
        >
          <defs>
            <marker id="vc-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0L8 4L0 8z" fill="#94A3B8" />
            </marker>
            <marker id="vc-arrow-hot" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0L8 4L0 8z" fill="#0EA5E9" />
            </marker>
          </defs>

          <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
            <g className="graph-edges">
              {built.edges.map((e, i) => {
                const s = index.get(e.source);
                const t = index.get(e.target);
                if (s == null || t == null) return null;
                const a = pos[s];
                const b = pos[t];
                const hot = chain.has(e.source) && chain.has(e.target);
                const faded = isolate && !(isolate.has(e.source) && isolate.has(e.target));
                return (
                  <line
                    key={`${e.source}>${e.target}>${i}`}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    className={`edge${hot ? ' is-hot' : ''}`}
                    opacity={faded ? 0.08 : hot ? 0.9 : 0.45}
                    markerEnd={hot ? 'url(#vc-arrow-hot)' : 'url(#vc-arrow)'}
                  />
                );
              })}
            </g>

            <g className="graph-nodes">
              {built.nodes.map((nd, i) => {
                const p = pkgById.get(nd.id);
                const x = pos[i].x;
                const y = pos[i].y;
                const isCve = nd.type === 'CVE';
                const r = isCve ? 4 : nd.is_direct ? 6 : 4.5;
                const dim = isolate ? !isolate.has(nd.id) : false;
                const inChain = chain.has(nd.id);
                const isHover = hovered === nd.id;
                return (
                  <g
                    key={nd.id}
                    transform={`translate(${x} ${y})`}
                    className={`node${dim ? ' is-dim' : ''}${isHover ? ' is-hover' : ''}${inChain ? ' is-chain' : ''}`}
                    onMouseEnter={() => setHovered(nd.id)}
                    onMouseLeave={() => setHovered(null)}
                    onPointerDown={(e) => e.stopPropagation()}
                    onClick={() => onClickNode(nd)}
                    role="button"
                    tabIndex={-1}
                    aria-label={`${nd.id}${isCve ? ' advisory' : ''}`}
                  >
                    <circle
                      r={r + (isHover ? 3.5 : 0)}
                      fill="transparent"
                    />
                    <circle r={r} fill={nodeColor(nd, p)} stroke={isHover || inChain ? '#0EA5E9' : '#FFFFFF'} strokeWidth={isHover || inChain ? 2.2 : 1.4} />
                    {labelVisible(nd) && (
                      <text className="node-label" y={-(r + 5)} textAnchor="middle">
                        {isCve ? nd.cve || nd.id : nd.id}
                      </text>
                    )}
                  </g>
                );
              })}
            </g>
          </g>
        </svg>

        {built.truncated && (
          <p className="graph-note">Showing the first {MAX_NODES} nodes. The full graph has more.</p>
        )}
      </div>

      <div className="graph-legend">
        <span className="legend-item"><span className="legend-dot" style={{ background: TIER_FILL.critical }} /> Critical / CVE</span>
        <span className="legend-item"><span className="legend-dot" style={{ background: TIER_FILL.high }} /> High</span>
        <span className="legend-item"><span className="legend-dot" style={{ background: TIER_FILL.moderate }} /> Moderate</span>
        <span className="legend-item"><span className="legend-dot" style={{ background: '#64748B' }} /> Clean</span>
        <span className="legend-item legend-hint">Drag to pan · scroll to zoom · click a node</span>
      </div>
    </section>
  );
}
