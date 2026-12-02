# VulnChain Web Workbench

Interactive progressive-disclosure web workbench for the VulnChain supply-chain vulnerability analyzer.
A FastAPI service (`webapp/server.py`) runs `phase5/bench_run/analyze_project.py` (`VulnGAT-HR`) and serves the built React/Vite frontend (`webapp/frontend/dist`) from `http://127.0.0.1:8000`.

## Quickstart (Windows)

```powershell
# 1. One-time Python & frontend setup (from repo root)
.\venv\Scripts\python.exe -m pip install -r requirements.txt
cd webapp\frontend
npm install
npm run build
cd ..\..

# 2. Start backend + built UI
webapp\start.bat
# or directly:
.\venv\Scripts\python.exe webapp\server.py
```

Set `VULNCHAIN_OFFLINE=1` before starting `server.py` to skip live OSV network calls and use only the bundled KB (`phase5/bench_run/vulnchain_graph.json`) and local cache (`phase5/bench_run/osv_cache.json`).

Open **http://127.0.0.1:8000**, drop a `package-lock.json` (v1, v2, or v3) or click **Try the sample lockfile**, and inspect the report across the four tabs.

## API Endpoints

- `GET /api/health` — returns backend readiness (`status`, `model: "VulnGAT-HR"`, `offline_mode`, `demo_available`).
- `POST /api/analyze/demo` — analyzes `demo/sample-lock.json` end-to-end without uploading a file; returns JSON `404` if the sample lockfile is absent.
- `POST /api/analyze` — multipart file upload (field `file`, max `15 MB`). Validates valid UTF-8 JSON and npm `lockfileVersion` + `packages`/`dependencies`, explicitly rejecting `yarn.lock` and `pnpm-lock.yaml`.
  - Status codes: `400` bad/unsupported upload · `404` JSON on missing `/api/*` targets (never swallowed into SPA HTML) · `422` missing form field · `502` analyzer failure · `504` timeout (`120 s`).

## Backend Features (`phase5/bench_run/analyze_project.py`)

- **Batch OSV Enrichment:** Queries `https://api.osv.dev/v1/querybatch` in chunks of `100` packages (`5 s` timeout, `3`-consecutive-failure circuit breaker, `500`-package live query cap), backed by `phase5/bench_run/osv_cache.json`.
- **EPSS & CISA KEV Signals:** Enriches matched advisories from `phase5/epss_data_51repo.json` with `max_epss` and `in_kev` per package, plus `kev_count` and `high_epss_count` (`>= 0.10`) in `summary`.
- **Leak-Free Per-Input Edge-Masking Audit (`project_audit`):** Zeroes `Package` dim 6 (`has_known_cve_history`) alongside masking `hasVulnerability` edges, comparing unmasked `VulnGAT-HR`, masked `VulnGAT-HR`, feature-shuffled CVE control, neighbor label propagation, and per-package static BFS floors (`0.08` direct / `0.04` transitive).
- **5-Stage Pipeline Telemetry (`pipeline_stages`):** Emits durations and counts for `parse`, `advisories`, `graph`, `inference`, and `synthesis`.
- **Full Payload:** Returns `request_id`, `timestamp`, `total_packages`, `summary`, `packages[]`, `graph` (`nodes`, `edges`), `attack_paths`, `remediations`, `project_audit`, and `pipeline_stages`.

## Frontend Workbench (`webapp/frontend/`)

| Path | Purpose |
|---|---|
| `src/App.jsx` | Phase machine (`idle` → `loading` → `results` / `error`), health polling, demo & reset state, `PackageDrawer` |
| `src/api.js` | API client for `/api/health`, `/api/analyze/demo`, `/api/analyze`, plus client-side lockfile preflight validation |
| `src/tiers.js` | Exact score cutoffs (`>= 0.40` critical, `>= 0.20` high, `>= 0.08` moderate, `< 0.08` no known risk) & formatting |
| `src/components/ResultsView.jsx` | 4-tab progressive-disclosure layout (**Triage**, **Attack Paths & Graph**, **Remediation Plan**, **Model Diagnostics**) + **Export JSON** / **Export CSV** |
| `src/components/SummaryBar.jsx` & `PipelineStrip.jsx` | Interactive tier filter tiles + 5-stage runtime telemetry bar |
| `src/components/PackageTable.jsx` | Sortable, filterable triage table with EPSS, KEV, advisory, and `dependents_count` columns |
| `src/components/AttackPaths.jsx` & `DependencySubgraph.jsx` | Root-to-sink propagation path cards paired with a white-canvas interactive SVG dependency graph supporting hover-chain isolation and pan/zoom |
| `src/components/Remediations.jsx` | Ranked upgrade remediation cards with `affected_dependents_count` and estimated risk reduction |
| `src/components/Diagnostics.jsx` & `Charts.jsx` | Score histogram, tier donut, EPSS-vs-score risk landscape, and per-package edge-masking ablation table |
| `src/components/PackageDrawer.jsx` & `ExplainPanel.jsx` | Slide-over package inspector showing EPSS/KEV/scope facts, `cap_applied` / `not_checked` signals, ablation row, and attack paths |
| `src/components/UploadZone.jsx`, `TopBar.jsx`, `LoadingView.jsx`, `ErrorPanel.jsx` | Landing hero with drag-and-drop lockfile upload, 1-click demo button, health pill, and structured error/retry states |
