# VulnChain — Exhaustive Technical Repository Audit (`neon.md`)

**Repository:** [github.com/sudhindraSD/VulnChain](https://github.com/sudhindraSD/VulnChain)  
**Audited Branch:** `main` (4 remote branches, 2 remote tags, 10 commits total on `origin/main`; HEAD audited at `390d971`, Oct 26, 2026)  
**Audit Scope:** Read-only, source-verified technical ground truth for IEEE conference manuscript preparation. Every file path, symbol, formula, hyperparameter, and numerical result below traces directly to verified files on `main`. Previously omitted filenames, git branches/tags, and source/doc files from the initial pass have been completed in-place against the local repository and remote git metadata (binary weights `.pt`/`.npy`/`.zip`, minified `webapp/frontend/dist/` bundles, raw JSON graph dumps, and PDF bodies remain intentionally unread).

---

## 1. Repository Structure & Tech Stack

### 1.1 Repository Metadata & Recent Commit History

- **Repository Description / Topics:** None configured on GitHub.
- **All 10 Commits on `origin/main`** (from `390d971` back to initial freeze commit `e823333ff936c63e316f55ea217cef9387d29537`, tagged `v1.0-frozen`):
  1. `390d971` (2026-10-26) — `frontend: show Not checked banner and badges; track production dist build`
  2. `78cfa2f` (2026-10-26) — `analyze_project: track not_checked packages with reason and update summary`
  3. `018ee95` (2026-10-26) — `Add root requirements.txt`
  4. `d98dc8d` (2026-10-26) — `server: VULNCHAIN_OFFLINE=1 passes --offline`
  5. `583f534` (2026-10-21) — `Add demo/sample-lock.json and populate phase5/bench_run/osv_cache.json`
  6. `b0ada77` (2026-10-21) — `analyze_project: add on-disk OSV cache (osv_cache.json) and --offline flag`
  7. `1173b07` (2026-10-21) — `analyze_project: set OSV timeout to 3s and circuit-break after 3 consecutive failures`
  8. `89f75d7` (2026-10-21) — `Rename Safe tier label to No known risk across analyzer and webapp`
  9. `98ca5be` (2026-10-21) — `analyze_project: resolve model and graph paths relative to __file__`
  10. `e823333` (2026-10-19) — `VulnChain v1.0: frozen pipeline, VulnGAT-HR model, results`
- **Branches (4 remote branches on `origin`, plus local branch state):**
  - `main` (`origin/main`: `390d971`, `2026-10-26`) — Default audited baseline branch. *(Local `main` in this shallow checkout sits 1 commit ahead at `8989cd4`, `2026-11-14`, adding `phase5/HYBRID_GATE.md`.)*
  - `temporal-label` (`ebab676`, `2026-10-21`; 4 commits `5502601..ebab676` branched off `e823333`) — Adds 9 files under `temporal/` (`AUDIT.md`, `GATE.md`, `README.md`, `RESULT.md`, `baseline_results.json`, `build_pre_t_graph.py`, `pre_t_graph.json`, `run_audit.py`, `run_baselines.py`). Negative-result experiment (`cutoff 2024-07-01`, `N=1,829`, `47` positives, best baseline PR-AUC `0.0514`, GNN not trained: `"gate unpassable"` per `temporal/RESULT.md`); **no unmerged fixes for `main`**.
  - `proof-module` (`7a4a28d`, `2026-11-15`; 52 files changed, `+124,467` lines vs `390d971`) — Newer experimental/verification runs off `main`: adds C&S hybrid & leak-fix masked-edge audits (`TrainModel/masked_edge_hybrid_cs.py`, `masked_edge_audit_complement.py`, `masked_edge_audit_leakfix.py`, `masked_edge_hybrid_audit.py`), Task D confirmatory run (`phase5/CONFIRM_GATE.md`, `confirm_gate_run.py`, `confirm_metrics.json`, `CONFIRM_RESULT.md`), `phase5/HYBRID_*`, `phase5/LEARNING_CURVE.md`, `phase5/LP_LEAKCHECK.md`, `phase5/COMPLEMENT_CHECK.md`, standalone `vulnchain/proof/` CLI & `proof/` verification outputs (`PROOF_PROTOCOL.md`, `PROOF_RESULT.md`, `PROOF_POSTHOC*.md`, `proof/out/*`), `pyproject.toml`, `repomix-output.xml`, `part3-5.xml`, and populates `phase5/bench_run/osv_cache.json`.
  - `hybrid-cs` (`a17eef0`, `2026-11-19`; 68 files changed, `+149,228` lines vs `390d971`) — Extends `proof-module` with `paper_notes/` (`claims_ledger.md`, `make_tables.py`, `paper_tables.md`), `proof/explorer_export/` + `proof/make_explorer_export.py`, `PROOF_ADDENDUM2.md`, and `phase5/CONFIRM_POSTHOC.md`. *(Checked out locally with uncommitted working-tree edits to `requirements.txt`, `webapp/frontend/src/*`, `webapp/frontend/dist/*`, `webapp/resp_body.json`, and untracked `paper/`.)*
  - *(Local-only unpushed branch: `learning-curve` at `f589943`, `2026-11-14`, 2 commits ahead of `390d971` adding `phase5/HYBRID_GATE.md` and `phase5/HYBRID_GATE_ADDENDUM.md`.)*
- **Tags (2 on `origin`):**
  1. `v1.0-frozen` (`e823333ff936c63e316f55ea217cef9387d29537`, `2026-10-19`) — Points to initial `main` freeze commit `e823333`.
  2. `temporal-negative-result` (`941acf478425347b31aee96e246b55299edc0475`, `2026-10-19`, `temporal: gate + baselines`) — Points to commit `941acf4` on `temporal-label`.
- **Off-`main` Status Summary:** Yes — newer experimental runs, standalone proof/verification tooling, and manuscript artifacts exist off `main` on `proof-module` (`7a4a28d`), `hybrid-cs` (`a17eef0`, plus local uncommitted `webapp/`/`paper/` changes), and the archived negative-result `temporal-label` branch (`ebab676`).

### 1.2 Directory Tree

*(Baseline `origin/main` @ `390d971` tree; excludes binary model weights `.pt`/`.npy`, `__pycache__`, `.git`, `node_modules`, and `phase5/v2dc_checkpoints.zip` (~71.08 MB, excluded from git per [README.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FREADME.md)). Binary weight contents, minified `webapp/frontend/dist/` bundle bodies, PDF bodies, and raw JSON graph dumps were intentionally excluded from reading.)*

```text
VulnChain/
├── .gitignore
├── .zcodeignore
├── CURRENT_CONTEXT.md
├── README.md
├── VULNCHAIN_LESSONS_LEARNED.md
├── WORKER_ORDERS_PHASE4.md
├── WORKER_REPORT_PHASE4.md
├── requirements.txt
├── vulnchain_project_status.md
├── TrainModel/
│   ├── core/
│   │   ├── __init__.py
│   │   └── model/
│   │       ├── __init__.py
│   │       ├── layers.py
│   │       ├── loss.py
│   │       └── vulngat.py
│   ├── training/
│   │   ├── __init__.py
│   │   ├── ablation.py
│   │   ├── dataset.py
│   │   ├── evaluate.py
│   │   ├── test_model_rigorous.py
│   │   ├── test_real_world_case.py
│   │   └── train.py
│   ├── web/
│   │   ├── app.js
│   │   ├── index.html
│   │   └── styles.css
│   ├── analyze_project.py
│   ├── epss_data.json
│   ├── epss_labels_experimental.json
│   ├── implementation_plan.md
│   ├── masked_edge_audit.py
│   ├── masked_edge_audit_results.json
│   ├── package.json
│   ├── repo_split_mapping.json
│   ├── repo_split_mapping_corrected_9repo.json
│   ├── requirements.txt
│   ├── results.json
│   ├── sample_test_lock.json
│   ├── server.js
│   ├── target_package_lock.json
│   ├── user_package_lock.json
│   ├── vpss_labels.json
│   ├── vulnchain_graph.json
│   └── VULNGAT_EVALUATION_REPORT.md
├── colab/
│   └── VULNCHAIN_PHASE4_COLAB.ipynb
├── data_pipeline/
│   ├── authorExtractor.py
│   ├── checkId.py
│   ├── deep_you_search.py
│   ├── embedCveNodes.py
│   ├── find_repos.py
│   ├── generate_repo_split.py
│   ├── jsonGraphExtractor.py
│   ├── merge_graph.py
│   ├── osvExtractor.py
│   ├── osvRecordFetcher.py
│   ├── repo_precheck.py
│   ├── supplement_packages.py
│   ├── vpss_labeler.py
│   ├── candidates.txt
│   ├── candidates_batch2.txt
│   ├── candidates_batch2_final.txt
│   └── (*.json intermediate/output dumps excluded from source listing)
├── demo/
│   └── sample-lock.json
├── docs/
│   ├── VULNCHAIN_DESIGN_v1.0.md
│   ├── VulnChain_Problems_and_Fixes.txt
│   ├── vulnchain_everything_explained.md.resolved
│   └── vulnchain_final_assessment.md.resolved
├── pdfs/                             # Reference literature PDFs (11 files; filenames only)
│   ├── HGNN ResearchPaper[2019].pdf
│   ├── HGNN ResearchPaper[2023].pdf
│   ├── Malicious Packages in PyPI Ecosystem [2025].pdf
│   ├── npm and PyPi Ecosystem [2024].pdf
│   ├── research 1.pdf
│   ├── research 4.pdf
│   ├── research 7.pdf
│   ├── research 8 (1).pdf
│   ├── software supply attack[npm].pdf
│   ├── transformer on CVE text[2024].pdf
│   └── VulnChain_Complete_Documentation.pdf
├── phase4/
│   ├── results_colab/phase4/
│   │   ├── audit_log_51repo.txt
│   │   ├── bench_log_51repo.txt
│   │   ├── masked_edge_audit_51repo.json
│   │   ├── mlp_baseline.py
│   │   ├── mlp_baseline_results_51repo.json
│   │   ├── mlp_baseline_results_51repo.pt
│   │   ├── mlp_log_51repo.txt
│   │   ├── nodetestbench_51repo.json
│   │   ├── phaseA_smoke_log.txt
│   │   ├── repo_split_mapping_51repo.json
│   │   ├── test_predictions_51repo.json
│   │   ├── train_log_51repo.txt
│   │   ├── vpss_labels_51repo.json
│   │   ├── vulnchain_graph.json
│   │   └── vulngat_51repo_metrics.json
│   ├── build_colab_package.py
│   ├── diagnose_embedding_collapse.py
│   ├── embedding_collapse_diagnosis.json
│   ├── gate_b1_nonzero_precheck.py
│   ├── mlp_baseline.py
│   ├── repo_split_mapping_51repo.json
│   ├── vpss_labels_51repo.json
│   └── vulnchain_graph.json
├── phase5/
│   ├── bench_run/
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   └── model/
│   │   │       ├── __init__.py
│   │   │       ├── layers.py
│   │   │       ├── loss.py
│   │   │       └── vulngat.py
│   │   ├── analyze_project.py
│   │   ├── bench_results_hr.json
│   │   ├── hr_*_lock.json            # 7 benchmark lockfile outputs
│   │   ├── osv_cache.json
│   │   └── vulnchain_graph.json
│   ├── bench_run_astrained/
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   └── model/
│   │   │       ├── __init__.py
│   │   │       ├── layers.py
│   │   │       ├── loss.py
│   │   │       └── vulngat.py
│   │   ├── analyze_project.py
│   │   ├── old_*_lock.json           # 7 baseline lockfile outputs
│   │   └── vulnchain_graph.json
│   ├── demo/
│   │   ├── DEMO_REPORT.md
│   │   ├── demo_comparison.json
│   │   ├── demo_runner.py
│   │   ├── npm_*.json (3 files)
│   │   └── vc_*.json (3 files)
│   ├── DIAGNOSIS_39to85.md
│   ├── V22_SANITY.md
│   ├── V2_AUTOPSY.md
│   ├── VULNGAT_V2_PREREGISTRATION.md
│   ├── WORKER_REPORT_PHASE5.md
│   ├── autopsy_behavior.py
│   ├── autopsy_behavior2.py
│   ├── autopsy_item2_weightdiff.py
│   ├── build_v2_colab_zip.py
│   ├── check_temporal_split.py
│   ├── debug_p3_trajectory.py
│   ├── debug_phase1_convergence.py
│   ├── epss_coverage_and_fetch.py
│   ├── epss_labeler_rebuild.py
│   ├── epss_rebuild_with_coverage.py
│   ├── generate_v2_notebook.py
│   ├── generate_v2_notebook_rerun.py
│   ├── part_c_epss_arms.py
│   ├── phase0_validity_gate.py
│   ├── phase1_head_refit.py
│   ├── phase2a_mlp_reconverge.py
│   ├── phase4_compare.py
│   ├── phase4_compare_reconciled.py
│   ├── preflight_v2_rerun.py
│   ├── probe_rerun.py
│   ├── rerun_inferences.py
│   ├── run_v22_sanity.py
│   ├── verify_and_recompute_all.py
│   ├── vulngat_v2_training.ipynb
│   ├── vulngat_v2_training_rerun.ipynb
│   └── (*.json / *.txt saved metrics & logs — see Section 5)
├── presentations/
│   ├── PPT_Prompt.txt
│   └── VulnChain_Presentation.pptx
├── vulngat_v2_checkpoints/           # 35 .pt binary weight files total (binary contents excluded)
│   ├── full_v2_p10_s42.pt, full_v2_p10_s123.pt, full_v2_p10_s456.pt, full_v2_p10_s789.pt, full_v2_p10_s1024.pt
│   ├── full_v2_p30_s42.pt, full_v2_p30_s123.pt, full_v2_p30_s456.pt, full_v2_p30_s789.pt, full_v2_p30_s1024.pt
│   ├── full_v2_p50_s42.pt, full_v2_p50_s123.pt, full_v2_p50_s456.pt, full_v2_p50_s789.pt, full_v2_p50_s1024.pt
│   ├── no_masking_s42.pt, no_masking_s123.pt, no_masking_s456.pt, no_masking_s789.pt, no_masking_s1024.pt
│   ├── no_ranking_p10_s42.pt, no_ranking_p10_s123.pt, no_ranking_p10_s456.pt, no_ranking_p10_s789.pt, no_ranking_p10_s1024.pt
│   ├── no_ranking_p30_s42.pt, no_ranking_p30_s123.pt, no_ranking_p30_s456.pt, no_ranking_p30_s789.pt, no_ranking_p30_s1024.pt
│   └── no_ranking_p50_s42.pt, no_ranking_p50_s123.pt, no_ranking_p50_s456.pt, no_ranking_p50_s789.pt, no_ranking_p50_s1024.pt
└── webapp/
    ├── frontend/
    │   ├── dist/                     # Tracked production bundle (3 files on origin/main: index.html, assets/index-Bbe7iCWw.css, assets/index-CtlhyzUn.js)
    │   ├── src/
    │   │   ├── components/
    │   │   │   ├── ErrorPanel.jsx
    │   │   │   ├── LoadingView.jsx
    │   │   │   ├── PackageTable.jsx
    │   │   │   ├── ResultsView.jsx
    │   │   │   ├── SummaryBar.jsx
    │   │   │   └── UploadZone.jsx
    │   │   ├── App.jsx
    │   │   ├── api.js
    │   │   ├── main.jsx
    │   │   ├── styles.css
    │   │   └── tiers.js
    │   ├── index.html
    │   ├── package-lock.json
    │   ├── package.json
    │   └── vite.config.js
    ├── README.md
    ├── requirements.txt
    ├── server.py
    ├── start.bat
    └── start.sh
```

### 1.3 Tech Stack & Exact Dependency Versions

The repository contains **five** dependency manifests with notable version drift and missing data-pipeline packages (no `pyproject.toml` exists).

| Manifest | Packages & Exact Versions | Notes / Anomalies |
| :--- | :--- | :--- |
| [requirements.txt](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Frequirements.txt) (root) | `torch==2.13.0`, `torch-geometric==2.8.0.post1`, `numpy==2.2.6`, `fastapi==0.141.1`, `uvicorn==0.34.3`, `python-multipart==0.0.32` | Inference + web server runtime only; omits `requests`, `scipy`, `scikit-learn`, `sentence-transformers`, `cvss`. |
| [webapp/requirements.txt](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Frequirements.txt) | `fastapi>=0.110`, `uvicorn>=0.29`, `python-multipart>=0.0.9` | Loose minimum bounds; diverges from strict pins in root `requirements.txt`. |
| [TrainModel/requirements.txt](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Frequirements.txt) | `torch==2.13.0+cu126`, `torch-geometric==2.8.0.post1`, `torchvision==0.28.0+cu126`, `torchaudio==2.11.0+cu126`, `numpy==2.5.2`, `networkx==3.6.1`, `scikit-learn==1.9.0`, `scipy==1.18.1`, `requests==2.34.2`, `aiohttp==3.14.3`, `tqdm==4.70.0`, `psutil==7.2.2`, `pillow==12.3.0`, `Jinja2==3.1.6`, `sympy==1.14.0`, `xxhash==4.0.1` (plus transitive deps) | `numpy==2.5.2` conflicts with root `numpy==2.2.6`. |
| [webapp/frontend/package.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fpackage.json) | `react ^18.3.1`, `react-dom ^18.3.1`; devDeps: `vite ^5.4.11`, `@vitejs/plugin-react ^4.3.4` | Pure React + Vite SPA; zero charting/graph-viz/PDF-export libraries. |
| [TrainModel/package.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fpackage.json) | `vulnchain-dashboard` v1.0.0 (`node server.js`), 0 npm dependencies | Legacy Node.js HTTP server using built-in Node modules only. |
| **Undeclared Imports** | `sentence_transformers` (`SentenceTransformer` in [embedCveNodes.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FembedCveNodes.py)), `cvss` (`CVSS2`, `CVSS3`, `CVSS4` in [osvRecordFetcher.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FosvRecordFetcher.py)) | **Missing from all `requirements.txt` files.** |

**Important Stack Clarification:** Neither **CodeBERT** nor **PyQt6** exists anywhere in this repository. Text embeddings use frozen SentenceBERT (`all-mpnet-base-v2`), and the frontend is a React 18 + Vite web app served by FastAPI (plus a legacy Node.js static dashboard).

---

## 2. End-to-End System Architecture & Data Flow

VulnChain consists of two distinct pipelines: (A) an **offline dataset construction & model training pipeline** (`data_pipeline/` → `TrainModel/` → `phase4/` / `phase5/`), and (B) a **live lockfile inference pipeline** (`webapp/` → `phase5/bench_run/analyze_project.py`).

### 2.1 Offline Data & Training Pipeline

| Stage | Input | Output | Source File & Entry-Point Function |
| :--- | :--- | :--- | :--- |
| 1. Lockfile & npm Metadata Extraction | Cloned npm/Yarn repo trees (`package-lock.json` v1/v2/v3, classic `yarn.lock`, or `package.json`) | `package_graph.json` (`Package` nodes, 10-dim features, `dependsOn` edges) | [data\_pipeline/jsonGraphExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FjsonGraphExtractor.py)::`main()`, `parse_npm_lockfile()`, `parse_yarn_lockfile()`, `compute_features()` |
| 2. Vulnerability Edge Discovery | `package_graph.json` | `osv_vulns.json`, `hasVulnerability_edges.json`, `cve_seed_ids.json` | [data\_pipeline/osvExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FosvExtractor.py)::`main()`, `query_osv_batch()` |
| 3. Advisory Record & CVSS Extraction | `cve_seed_ids.json` | `cve_nodes.json`, `vague_ids.json`, `.osv_records_cache.json` | [data\_pipeline/osvRecordFetcher.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FosvRecordFetcher.py)::`main()`, `fetch_record()`, `extract_cvss()` |
| 4. CVE Text Embedding | `cve_nodes.json` | `cve_nodes_embedded.json` (768-dim `all-mpnet-base-v2` vectors) | [data\_pipeline/embedCveNodes.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FembedCveNodes.py)::`main()` |
| 5. Author & Maintainer Extraction | `package_graph.json` + npm/GitHub APIs | `author_nodes.json`, `maintainedBy_edges.json`, `introducedBy_edges.json` | [data\_pipeline/authorExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FauthorExtractor.py)::`main()`, `fetch_github_repo()`, `fetch_github_user()` |
| 6. Graph Assembly & Global Imputation | All node/edge JSONs | `vulnchain_graph.json` | [data\_pipeline/merge\_graph.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fmerge_graph.py)::`main()`, `backfill_cve_history()`, `median_impute_*()`, `assemble_graph()` |
| 7. Target Label Generation | `vulnchain_graph.json` (+ FIRST EPSS & CISA KEV for Phase 5) | `vpss_labels*.json` or `epss_labels_51repo.json` | [data\_pipeline/vpss\_labeler.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fvpss_labeler.py)::`label_all()`; [phase5/epss\_labeler\_rebuild.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fepss_labeler_rebuild.py) |
| 8. Provenance Repo Split | `package_graph.json` | `repo_split_mapping_51repo.json` | [data\_pipeline/generate\_repo\_split.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fgenerate_repo_split.py)::`classify()`, `main()` |
| 9. GNN Training & Head Refit | `vulnchain_graph.json`, labels, split | `vulngat_trained.pt` / `vulngat_51repo.pt` → `phase5/models/vulngat_hr_full.pt` | [TrainModel/training/train.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Ftraining%2Ftrain.py)::`train()`; [phase5/phase1\_head\_refit.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase1_head_refit.py) |

### 2.2 Live Inference Pipeline (Lockfile Upload → Risk Report)

1. **Upload & Validation:** User drops a `package-lock.json` in React (`UploadZone.jsx` → `api.js::preflightError()`) and `POST`s multipart `FormData` to `POST /api/analyze` on `127.0.0.1:8000` ([webapp/server.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Fserver.py)). Server enforces `MAX_UPLOAD_BYTES = 15 MB`, rejects `yarn.lock` and `pnpm-lock.yaml`, validates UTF-8 JSON with `lockfileVersion` and `packages`/`dependencies`, and spawns a subprocess running `phase5/bench_run/analyze_project.py <tmp_lock> --json <out_json>` (appending `--offline` if `VULNCHAIN_OFFLINE=1`; `SCRIPT_TIMEOUT_S = 120`, client `AbortController = 150s`).
2. **Lockfile Parsing:** [phase5/bench\_run/analyze\_project.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fbench_run%2Fanalyze_project.py)::`parse_package_lock()` parses `lockfileVersion` 1, 2, or 3 into `Package` nodes and `dependsOn` edges.
3. **KB Lookup & Bounded Live OSV Querying:** `build_analysis_tensors()` loads the bundled 51-repo `vulnchain_graph.json` (`kb_cves`, `kb_authors`, `kb_has_vuln`, `kb_pkg_features`) and `osv_cache.json`. For unknown packages not in KB/cache (when not `--offline`), it queries `https://api.osv.dev/v1/query` one package at a time (up to **50 packages**, `timeout=3s`, circuit-breaking after **3 consecutive failures**). Unchecked packages are recorded in `not_checked_pkgs` with reason `"offline"`, `"cap"`, `"breaker"`, or `"error"`.
4. **Tensorization & Normalization:** Computes BFS tree depth, attaches matched `CVE` and `Author` nodes, applies min-max normalization aligned to training distributions, and constructs PyG `x_dict` and `edge_index_dict`.
5. **VulnGAT-HR Forward Pass:** Loads `VulnGAT` checkpoint (`models/vulngat_trained.pt` inside `phase5/bench_run/`) and computes raw `[0, 1]` sigmoid risk scores.
6. **Post-Hoc Calibration Cap & Tiering:** Any package with `not has_own_cve and not has_vuln_descendant` is hard-capped at `min(risk_score, 0.08)`. Remaining checked packages are tiered: `Critical >= 0.40`, `High >= 0.20`, `Moderate >= 0.08`, `No known risk < 0.08`.
7. **Post-Processing & JSON Return:** Computes upstream `attack_paths` (BFS from vulnerable sinks to direct roots, max path length `< 5`), live per-project `project_audit` (edge masking on top vulnerable packages), and simulated `remediations`. Server wraps the JSON with `request_id` and UTC `timestamp` and returns it to `ResultsView.jsx` / `PackageTable.jsx`.

---

## 3. Data Ingestion, Graph Construction & Dataset Specs

### 3.1 External Data Sources, Endpoints, Caching & Rate Limits

| Data Source | Exact Endpoint(s) | Source File | Batching / Concurrency | Rate Limit & Timeout | Caching & Resilience |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **npm Registry** | `https://registry.npmjs.org/{safe_name}` | [jsonGraphExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FjsonGraphExtractor.py), [authorExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FauthorExtractor.py) | `ThreadPoolExecutor(max_workers=10)` in extractor; sequential in authorExtractor | `timeout=10s` (extractor); `time.sleep(0.05)` (authorExtractor) | Hardcoded Windows path `C:\Users\Admin\Desktop\Major VulnChain\npm_registry_cache.json` (saved every 50); `.npm_registry_cache.json` (saved every 100) |
| **npm Downloads** | `https://api.npmjs.org/downloads/point/last-week/{name}` | [jsonGraphExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FjsonGraphExtractor.py) | `ThreadPoolExecutor(max_workers=10)` | `timeout=10s` | Stored in same `npm_registry_cache.json` |
| **npm Maintainer Search** | `https://registry.npmjs.org/-/v1/search?text=maintainer:{username}&size=1` | [authorExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FauthorExtractor.py) | Sequential | `time.sleep(0.05)` | `.npm_maintainer_count_cache.json` (saved every 100) |
| **GitHub REST API** | `https://api.github.com/repos/{owner}/{repo}`, `.../commits?per_page=1`, `https://api.github.com/users/{username}` | [authorExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FauthorExtractor.py) | Sequential | `time.sleep(0.1)` with `GITHUB_TOKEN` else `1.0s` (60 req/hr unauth) | `.github_repo_cache.json`, `.github_user_cache.json` (saved every 25) |
| **OSV Batch API** | `POST https://api.osv.dev/v1/querybatch` (`ecosystem="npm"`) | [osvExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FosvExtractor.py) | `BATCH_SIZE = 100` | `time.sleep(1)`, `timeout=30s`; 1 retry after `5s` | `osv_vulns.json` saved after every batch |
| **OSV Vuln Record API** | `GET https://api.osv.dev/v1/vulns/{id}` | [osvRecordFetcher.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FosvRecordFetcher.py) | Sequential; skips `MAL-*` (`INCLUDE_MAL=False`) | `time.sleep(0.1)`, `timeout=15s`; 1 retry after `3s` | `.osv_records_cache.json` (saved every 50) |
| **OSV Live Single Query** | `POST https://api.osv.dev/v1/query` | [phase5/bench\_run/analyze\_project.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fbench_run%2Fanalyze_project.py) | Sequential; capped at 50 unknown packages | `timeout=3s` (`5s` in legacy `TrainModel/analyze_project.py`); 3-failure circuit breaker | On-disk `osv_cache.json`; `--offline` mode disables network |
| **FIRST EPSS API** | `GET https://api.first.org/data/v1/epss?cve={csv}` | [phase5/epss\_coverage\_and\_fetch.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fepss_coverage_and_fetch.py) | `batch_size = 60` CVEs/request | `time.sleep(0.2)`, `timeout=20s`, `User-Agent: VulnChain/2.0` | Reuses `TrainModel/epss_data.json`; writes `phase5/epss_data_51repo.json` |
| **CISA KEV Feed** | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | [phase5/epss\_coverage\_and\_fetch.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fepss_coverage_and_fetch.py) | Single bulk fetch | `timeout=15s` | Merged into `phase5/epss_data_51repo.json` |

*Not integrated:* NVD REST API and deps.dev are **not** called anywhere in the codebase (NVD URLs are only linked outbound in the React UI for `CVE-*` IDs).

### 3.2 Heterogeneous Graph Schema

#### Node Types & Exact Feature Vectors

1. **`Package` (10-dim float vector, `PACKAGE_FEATURE_ORDER` in [merge\_graph.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fmerge_graph.py) & [jsonGraphExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FjsonGraphExtractor.py)):**
   - `[0]` `is_direct_dependency` (`0`/`1`)
   - `[1]` `is_dev_dependency` (`0`/`1`)
   - `[2]` `out_degree` (int; min-max normalized in `dataset.py`)
   - `[3]` `depth_in_tree` (int, `node_modules/` nesting depth; min-max normalized)
   - `[4]` `version_recency_days` (float, `-1` sentinel median-imputed in `merge_graph.py`; min-max normalized)
   - `[5]` `versions_behind_latest` (int, `-1` sentinel median-imputed; min-max normalized)
   - `[6]` `has_known_cve_history` (`0`/`1`, placeholder `0` in extractor, **backfilled to `1` in `merge_graph.py::backfill_cve_history()` if node has any `hasVulnerability` edge**)
   - `[7]` `weekly_downloads_log` (`log10(weekly_downloads + 1)`; min-max normalized)
   - `[8]` `is_deprecated` (`0`/`1`)
   - `[9]` `license_risk_flag` (`0`/`1`; `1` if missing or not in `{MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, MPL-2.0, CC0-1.0, Unlicense}`)
2. **`CVE` (769-dim float vector assembled in [dataset.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Ftraining%2Fdataset.py)):**
   - `[0]` `cvss_score / 10.0` (parsed via `cvss` library from OSV CVSS v2/v3/v4 vectors; `None` median-imputed in `merge_graph.py`)
   - `[1:769]` 768-dim frozen `all-mpnet-base-v2` embedding of `(summary + " " + details).strip()` (fallback: `id`)
3. **`Author` (7-dim float vector, `AUTHOR_FEATURE_ORDER` in [authorExtractor.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FauthorExtractor.py) & [merge\_graph.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fmerge_graph.py)):**
   - `[0]` `account_age_days` (`None` median-imputed; min-max normalized)
   - `[1]` `total_packages_maintained` (min-max normalized)
   - `[2]` `packages_with_known_cves` (count of maintained packages with CVEs; min-max normalized)
   - `[3]` `days_since_last_commit` (`None` median-imputed; min-max normalized)
   - `[4]` `is_organization` (`0`/`1`)
   - `[5]` `has_2fa` (**hardcoded `0` for every author** due to lack of public API)
   - `[6]` `reputation_score` (`0.3*age_score + 0.3*activity_score + 0.3*cve_penalty + 0.1*is_org`, min-max normalized)

#### Edge Types & Transitive Dependency Representation

- **4 Forward Directed Edge Types** (`HANLayer.EDGE_TYPES` in [layers.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fcore%2Fmodel%2Flayers.py)):
  1. `("Package", "dependsOn", "Package")` — `source = dependent`, `target = dependency` (direct parent→child edges from lockfile tree; transitive dependencies are represented via multi-hop chains of `dependsOn` edges, resolved with cycle guards `MAX_WALK_DEPTH = 50` in v1 lockfiles).
  2. `("Package", "hasVulnerability", "CVE")`
  3. `("Package", "maintainedBy", "Author")`
  4. `("CVE", "introducedBy", "Author")`
- **4 Reverse Edge Types:** Automatically added during PyG `HeteroData` construction (`{tgt}__rev_{edge}__{src}`) so `Package` nodes receive messages from `CVE` and `Author` nodes (omitting these reverse edges in `v2` was Defect A2 in [V2\_AUTOPSY.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2FV2_AUTOPSY.md)).
- **Edge Attributes:** None (unweighted directed adjacency lists).

### 3.3 Dataset Specifications, Splits & Class Balance

- **51-Repo Primary Benchmark (`phase4/vulnchain_graph.json`, verified in [DEMO\_REPORT.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fdemo%2FDEMO_REPORT.md), [vulngat\_51repo\_metrics.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase4%2Fresults_colab%2Fphase4%2Fvulngat_51repo_metrics.json), [generate\_repo\_split.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fgenerate_repo_split.py)):**
  - **Graph Scale:** `12,405` Package nodes, `883` CVE nodes, `2,632` `hasVulnerability` edges.
  - **VPSS Class Balance:** `3,723` non-zero VPSS packages (`30.01%`) vs. `8,682` zero-VPSS (`never_vuln`) packages (`69.99%`).
  - **Provenance-Clean Repo Split (`generate_repo_split.py`):**
    - `train`: `10,523` packages (`84.83%`; `3,024` non-zero VPSS = `28.74%`) — all train-only and mixed-provenance shared packages.
    - `val`: `541` packages (`4.36%`; `161` non-zero VPSS = `29.76%`) — exclusive to **1 repo** (`practica`).
    - `test`: `1,341` packages (`10.81%`; `538` non-zero VPSS = `40.12%`) — exclusive to **1 repo** (`saleor-storefront`).
  - **EPSS Temporal Split (`phase5/phase3_epss_arms.json`):** Cutoff `2026-08-01` over `3,691` non-zero EPSS-closure packages (`train_fit = 1,809`, `val = 452`, `test = 1,430`; `V2_AUTOPSY.md` reports a slightly shifted reconstruction of `1,807 / 451 / 1,433` = `3,691`), with **`52.60%` (`385` CVEs) shared CVE overlap** across the cutoff.
- **Default Random Split (`TrainModel/training/dataset.py`):** `80% / 10% / 10%` stratified split (`seed=42`) when `repo_split_path` is not provided.
- **Data Curation & One-Off Utility Scripts (`data_pipeline/`):**
  - `data_pipeline/find_repos.py`: **One-off Batch-2 discovery & pre-check pipeline.** Searches 3 tiers via GitHub Search API (`14` Tier-1 vulnerable-app queries; `7` Tier-3 stale-repo queries requiring `pushed:<2024-01-01`/`2023-01-01`, `stars:>30..100`, and `pushed_at < "2024-06-01"`), You.com Search API (`https://ydc-index.io/v1/search`), npm registry lookups (`37` `notorious_packages`), and GitHub Advisory DB (`?ecosystem=npm&severity=critical&per_page=50`), excluding 10 pilot repos (`EXCLUDED_REPOS`). Writes `candidates_batch2.txt` and `batch2_results.json` (`--search-only`, `--precheck-only`).
  - `data_pipeline/repo_precheck.py`: **Active/reusable pre-clone lockfile & identity scanner (v2, stdlib-only).** Accepts a candidate file (`candidates.txt`) or `DEFAULT_CANDIDATES` (`--json` supported) and inspects GitHub metadata, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, and `.gitignore`, classifying repos into `OK` (valid `lockfileVersion`, no conflicting lockfiles/workspaces), `RISKY` (`yarn.lock` [checks `__metadata:` in first 4 KB for Berry vs. Classic], `pnpm-lock.yaml`, `workspaces`, or unparseable `lockfileVersion`), `NO_LOCKFILE`, `NOT_FOUND` (404), `UNRESOLVED` (missing `package.json`), or `ERROR`.
  - `data_pipeline/deep_you_search.py`: **One-off Batch-2 verification script** (hardcoded Windows paths `C:\Users\Admin\Desktop\Major VulnChain\.env` and `you_deep_verified_ok.json`). Deduplicates `116` curated `CANDIDATES` (`EXCLUDED` filtered) from 404 You.com hits and classifies each via GitHub Contents API (`package.json`, `package-lock.json` `lockfileVersion`, `yarn.lock`, `pnpm-lock.yaml`) as `OK`, `RISKY` (`has_yarn` or `has_pnpm`), `NO_LOCKFILE`, or `NOT_FOUND`.
  - `data_pipeline/supplement_packages.py`: **One-off 9-repo patch script** (hardcoded Windows paths `C:\Users\Admin\Desktop\Major VulnChain\{package_graph.json,npm_registry_cache.json,supplement_packages.json}`). Fetches npm metadata (`ThreadPoolExecutor(max_workers=10)`, `timeout=15s`/`10s`) for missing `dependsOn` target IDs caused by the pre-fix scoped-package regex bug (`is_direct=0`, `is_dev=0`, `depth=min(parent_depths)+1` or `2`). Unused at 51-repo scale (`merge_graph.py` treats `supplement_packages.json` as optional).
  - `data_pipeline/checkId.py`: **9-line one-off utility** counting `CVE-`, `GHSA-`, and other ID prefixes in `cve_seed_ids.json`.
- **Split Provenance Comparison (`TrainModel/repo_split_mapping*.json` vs. `phase4/repo_split_mapping_51repo.json`):**
  - `TrainModel/repo_split_mapping.json` (leaked 9-repo split): Contains only `train_pkg_ids` (`3,759`), `val_pkg_ids` (`550`), `test_pkg_ids` (`1,269`; `5,578` total, no `_metadata`). Assigned every node occurring in `juice-shop` to `test` and `webpack` to `val`, contaminating `test` with `69.8%` (`886/1,269`) train-repo overlap (`CURRENT_CONTEXT.md` §9.1).
  - `TrainModel/repo_split_mapping_corrected_9repo.json` (clean 9-repo smoke split): Partitions the **exact same `5,578` package IDs** (`union == union`), adding `_metadata` encoding the Provenance Rule (`train_repos`: `['Ghost', 'NodeGoat', 'cli', 'dvna', 'express', 'nest', 'nodejs-goof']`; `val_repos`: `['webpack']`; `test_repos`: `['juice-shop']`; mixed-provenance → `train`). Reassigns `965` former `test` and `258` former `val` nodes to `train` (plus `374` `train->val`, `121` `train->test`, `40` `test->val`, `10` `val->test`), producing `train = 4,487`, `val = 696`, `test = 395` (`24` non-zero VPSS test nodes; smoke-only per `phase4/build_colab_package.py`).
  - `phase4/repo_split_mapping_51repo.json` (byte-identical to `phase4/results_colab/phase4/repo_split_mapping_51repo.json`): Applies the same Provenance Rule via `data_pipeline/generate_repo_split.py` to `51` repos (`12,405` packages): `val_repos = ['practica']` (`541`), `test_repos = ['saleor-storefront']` (`1,341`), `train_repos` = remaining 49 repos + `2,046` mixed-provenance nodes (`10,523`).

---

## 4. Machine Learning / GNN Model & Scoring Logic

### 4.1 Text Embedding Pipeline ([data\_pipeline/embedCveNodes.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2FembedCveNodes.py))

- **Checkpoint:** `SentenceTransformer("all-mpnet-base-v2")` (frozen, inference-only; **not** CodeBERT).
- **Input Text Field:** `text_for_embedding = (summary + " " + details).strip()` from OSV advisory JSON, falling back to `node["id"]` if empty.
- **Token Limits & Pooling:** Not overridden in code; inherits `all-mpnet-base-v2` defaults (max sequence length 384 tokens, mean pooling).
- **Output Dimension:** `768` floats, concatenated with scalar `cvss_score / 10.0` in `dataset.py` to form `769`-dim CVE node features.

### 4.2 GNN Architecture & Training Hyperparameters

| Component | Exact Implementation & Values | Source File |
| :--- | :--- | :--- |
| **Model Class** | `VulnGAT(nn.Module)` (`encode`, `forward`, `predict`) | [TrainModel/core/model/vulngat.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fcore%2Fmodel%2Fvulngat.py) |
| **Input Projections** | `Package: Linear(10, 128)`, `CVE: Linear(769, 128)`, `Author: Linear(7, 128)` | `vulngat.py` |
| **Message Passing Layers** | `3` stacked `HANLayer` blocks, each running `HeteroGATConv(MessagePassing)` over 4 forward + 4 reverse 1-hop edge types; incoming edge-type messages are **unweighted-averaged** per target node type (i.e., relational HeteroGAT, **not** metapath semantic-attention HAN) | [TrainModel/core/model/layers.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fcore%2Fmodel%2Flayers.py) |
| **Attention & Hidden Dim** | `hidden_dim = 128`, `num_heads = 4` (`head_dim = 32`), `LeakyReLU(0.2)` attention logits, neighbor `softmax`, residual connection + `LayerNorm(128)` per node type, `dropout = 0.3` | `layers.py`, `vulngat.py` |
| **Prediction Head** | `nn.Sequential(nn.Linear(128, 1), nn.Sigmoid())` | `vulngat.py` |
| **Loss Function** | `VulnChainLoss = MSE(pred[mask], y[mask]) + 0.1 * InfoNCE` (`edge_drop_rate = 0.2`, `temperature = 0.5`, symmetric NT-Xent on L2-normalized `Package` embeddings capped at `max_nodes = min(N, 2048)`) | [TrainModel/core/model/loss.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fcore%2Fmodel%2Floss.py) |
| **Base Training Loop** | `Adam(lr=1e-3, weight_decay=1e-5)`, `clip_grad_norm_(max_norm=1.0)`, `ReduceLROnPlateau(mode="min", factor=0.5, patience=5, min_lr=1e-5)` on `val_mse`, `max_epochs = 100`, early stopping `patience = 10`, `seed = 42` | [TrainModel/training/train.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Ftraining%2Ftrain.py) |
| **VulnGAT-HR Head Refit** | Freezes `vulngat_51repo.pt` encoder (`requires_grad=False`, `eval()`), retrains `Linear(128, 1) + Sigmoid` with MSE-only (no InfoNCE), `lr=1e-3`, `batch_size=32`, `max_epochs=500`, `patience=50`, `seed=42`, checkpoint selected on `val_spearman_nz` (selected epoch `179` of `230`) | [phase5/phase1\_head\_refit.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase1_head_refit.json) |
| **VulnGAT v2 / v2.1-dc** *(Terminal)* | `2`-layer `HeteroConv(GATConv, add_self_loops=False, aggr="sum")` (`hidden_dim=128`, `heads=4`), MLP head `Linear(128,64)->GELU->Dropout(0.1)->Linear(64,1)->Sigmoid`, loss $\mathcal{L}_{\text{MSE}} + 0.20\mathcal{L}_{\text{rank}}$ (`SoftMargin`, $|\Delta y|>0.05$) $+ 0.30\mathcal{L}_{\text{aux}}$, `AdamW(lr=5e-4, wd=1e-4)`, `max_epochs=100`, `patience=15` on `val_spearman_nz`, seeds `{42,123,456,789,1024}` (`35` runs; `"NO v3"` terminality) | `phase5/VULNGAT_V2_PREREGISTRATION.md`, `phase5/verify_and_recompute_all.py` |

- **Model Mirror Parity:** All 5 Python files in `phase5/bench_run/core/` and `phase5/bench_run_astrained/core/` (`__init__.py`, `model/__init__.py`, `model/layers.py`, `model/loss.py`, `model/vulngat.py`) are **100% byte-identical** to `TrainModel/core/`.
- **Colab Notebook Parity & Packaging (`phase4/build_colab_package.py` → `colab/VULNCHAIN_PHASE4_COLAB.ipynb`):** The 16-cell Colab notebook directly executes `TrainModel/training/train.py` via subprocess with env-var overrides (`GRAPH_FILE`, `LABELS_FILE`, `REPO_SPLIT_FILE`, `MODEL_SAVE_PATH`), matching `train.py` hyperparameters and `dataset.py` split loading **verbatim**. Phase A asserts `TrainModel/epss_labels.json` absence and `4,487/696/395` (`24` test vulnerable); Phase C1 asserts `0 dropped (train=10523, val=541, test=1341)`; C2 runs `masked_edge_audit.py`; C3 stages `NodeTestBench` @ `0.40`; C4 runs `phase4/mlp_baseline.py`. Prior to Colab packaging, `phase4/gate_b1_nonzero_precheck.py` ran structural BFS over `dependsOn` (excluding `MAL-`) and passed the `>= 150` test non-zero gate (`538` test / `161` val / `3,723` graph-wide).

### 4.3 Label Generation Formulas

1. **VPSS Label ([data\_pipeline/vpss\_labeler.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fdata_pipeline%2Fvpss_labeler.py)):**
   - BFS outward from package $P$ along `dependsOn` (`P` at depth $d=0$). For each reachable vulnerable package $V$ at shortest-path depth $d$ and attached CVE $C$:
     $$\text{raw\_full}(P) = \sum_{d} \left(\sum_{(V,C)\text{ at }d} \text{CVSS}(C)\right) \cdot 0.7^d \cdot \text{exposure}(P)$$
     $$\text{VPSS}(P) = \frac{\text{raw\_full}(P)}{\text{raw\_full}(P) + 10.0} \quad (\text{or } 0.0 \text{ if } \text{raw\_full}=0)$$
   - Exposure multiplier `exposure_of(feats)` from `Package` dims `[0]` and `[1]`: Direct+Prod `= 1.00`, Direct+Dev `= 0.50`, Transitive+Prod `= 0.30`, Transitive+Dev `= 0.15`.
2. **EPSS-Closure Label ([phase5/epss\_labeler\_rebuild.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fepss_labeler_rebuild.py)):**
   - BFS up to `max_depth = 5` recording each unique reachable CVE at minimum depth; per-CVE score = `1.0` if in CISA KEV, else `epss_score`, else `cvss_score / 100.0`, else `0.0`:
     $$\text{epss\_risk}(P) = \frac{\text{raw\_sum}(P)}{\text{raw\_sum}(P) + 1.0}, \quad \text{raw\_sum}(P) = \sum_{(V,C)} \text{score}(C) \cdot 0.7^d \cdot \text{exposure}(P)$$

### 4.4 Explicit Audit of Label Leakage, Circularity & Deterministic Coupling

1. **CRITICAL — Direct Feature-to-Label Leakage (Package Dim 6):** `merge_graph.py::backfill_cve_history()` sets `Package` feature `[6]` (`has_known_cve_history`) to `1` iff the package has a `hasVulnerability` edge. That exact edge directly generates non-zero VPSS/EPSS labels at $d=0$.
2. **HIGH — Indirect Author-Side Target Leakage (Author Dims 2 & 6):** `authorExtractor.py` computes `packages_with_known_cves` (dim `[2]`) and `reputation_score` (dim `[6]`, containing `cve_penalty`) from the same known-CVE ground truth over the entire graph before splitting.
3. **CRITICAL — Formula Circularity on VPSS:** VPSS is a 100% deterministic closed-form function of `(dependsOn, hasVulnerability, CVSS, is_direct, is_dev)`. Because `is_direct` (`[0]`), `is_dev` (`[1]`), and `depth_in_tree` (`[3]`) are direct input features and `hasVulnerability` + `CVSS` are passed to the GNN via reverse edges, high VPSS test correlation measures **function approximation of a deterministic BFS formula**, not discovery of unknown vulnerabilities. (Confirmed by `phase4/mlp_baseline.py` and `phase5/phase2a_baselines.json`: a graph-free MLP achieves `0.7745` RankAcc from raw features alone.)
4. **MODERATE — Transductive Preprocessing & Contrastive Leakage:** `merge_graph.py` computes median imputations across all `12,405` packages before splitting; `dataset.py::normalize_features()` computes min-max bounds across the full graph (train + val + test); `loss.py::compute_infonce_loss()` runs edge-drop contrastive views over the full graph's `edge_index_dict` (including val/test nodes).
5. **HIGH — Post-Hoc Inference Cap Suppresses Zero-Day Discovery:** Both `analyze_project.py` scripts hard-cap `risk_score = min(risk_score, 0.08)` whenever `not has_own_cve and not has_vuln_descendant`. Consequently, the deployed analyzer **structurally cannot** flag a package without an already-known CVE or known vulnerable descendant as Moderate, High, or Critical.
6. **MODERATE — EPSS Snapshot & Temporal Overlap Leakage:** `phase5/phase3_epss_arms.json` explicitly notes that current-snapshot EPSS scores are applied to all CVEs (testing advisory-recency rather than historical EPSS drift) and `52.6%` (`385` CVEs) overlap between train and test across the `2026-08-01` cutoff.

---

## 5. Baselines, Evaluation & Recorded Results

### 5.1 Implemented Baselines & Ablations

| Baseline / Ablation | Implementation | Source File |
| :--- | :--- | :--- |
| **Feature-Only MLP (`FeatureMLP`)** | `10 -> 64 -> 64 -> 1` (`ReLU`, `Sigmoid`), MSE loss, zero graph edges (`Adam lr=1e-3, wd=1e-5, seed=42`) | [phase4/mlp\_baseline.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase4%2Fmlp_baseline.py), [phase5/phase2a\_mlp\_reconverge.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase2a_mlp_reconverge.py) |
| **Ridge on Raw Features (`ridge_raw`)** | Closed-form Ridge (`alpha=1.0`) on 10-dim raw package features | [phase5/phase2a\_baselines.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase2a_baselines.json), [phase5/phase3\_epss\_arms.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase3_epss_arms.json) |
| **BFS-Masked (`run_bfs_baseline`)** | Deterministic VPSS recomputed after masking `hasVulnerability` edges | [TrainModel/masked\_edge\_audit.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fmasked_edge_audit.py) |
| **Label Propagation (`run_label_prop_baseline`)** | Mean VPSS of immediate `Package` neighbors (fallback: global mean VPSS) | [TrainModel/masked\_edge\_audit.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fmasked_edge_audit.py) |
| **Feature-Shuffle Ablation** | Permutes 768-dim SentenceBERT CVE embeddings (`dims 1:769`) keeping CVSS (`dim 0`) | [TrainModel/masked\_edge\_audit.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fmasked_edge_audit.py) |
| **Architectural Ablations (A1, A2, A4)** | `A1`: No Author nodes/edges; `A2`: `infonce_weight=0.0`; `A4`: Raw CVSS only (`cve_dim=1`). (**A3 is absent.**) | [TrainModel/training/ablation.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Ftraining%2Fablation.py) |
| **EPSS Closure Heuristics (`arm_a`, `arm_b`)** | `arm_a`: closure-max (Hill $K=1$); `arm_b`: closure-decayed-sum (oracle ceiling) | [phase5/part\_c\_epss\_arms.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fpart_c_epss_arms.py), [phase5/phase3\_epss\_arms.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase3_epss_arms.json) |
| **`npm audit` Comparison** | Flat advisory alert counts vs. VulnChain risk tiers on 3 lockfiles | [phase5/demo/demo\_runner.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fdemo%2Fdemo_runner.py), [phase5/demo/DEMO\_REPORT.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fdemo%2FDEMO_REPORT.md) |

### 5.2 Evaluation Metrics Computed

- **Regression & Ranking ([evaluate.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Ftraining%2Fevaluate.py), [phase1\_head\_refit.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase1_head_refit.json)):** `MAE`, `MSE`, `Pearson r (non-zero)`, `Spearman rho (all & non-zero)`, `Ranking Accuracy` (pairwise concordance over up to 20,000 sampled pairs with $|\Delta y| > 10^{-4}$), `Precision@K` (against hardcoded 12-package `CISA_KEV_GROUND_TRUTH`), `Recall@Top-10%`.
- **Masked-Edge Recovery ([masked\_edge\_audit.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fmasked_edge_audit.py)):** Wilcoxon–Mann–Whitney `ROC-AUC` (`overall`, `shared`, `orphaned` strata) with 1,000-iteration bootstrap 95% CIs, `Hits@10`, `MRR` (cosine similarity to CVE nodes) with bootstrap 95% CI, and `mean_score_drop_shuffle`.
- **Not Computed:** `PR-AUC`, `FPR` at fixed operating points, and end-to-end inference latency benchmarks are **not** systematically recorded in the JSON metric artifacts.

### 5.3 Verified Recorded Results (51-Repo Benchmark)

#### Table A — VPSS Test Split (`N = 1,341`, `N_nonzero = 538`, Repo: `saleor-storefront`)

| Model / Baseline | Source | Test MAE | Test MSE | Spearman (All) | Spearman (NZ) | RankAcc (All) | RankAcc (NZ) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `VulnGAT` (as-trained, Phase 4) | [vulngat\_51repo\_metrics.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase4%2Fresults_colab%2Fphase4%2Fvulngat_51repo_metrics.json) | 0.1677 | 0.0581 | -0.2357 | 0.2227 | 0.3911 | — |
| `FeatureMLP` (Phase 4 archived) | [phase2a\_baselines.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase2a_baselines.json) | 0.1436 | 0.0383 | 0.4426 | 0.4944 | 0.7218 | — |
| `ridge_raw` (`alpha=1.0`) | [phase2a\_baselines.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase2a_baselines.json) | 0.4204 | 0.1997 | 0.5520 | 0.5165 | 0.7713 | 0.6787 |
| `FeatureMLP` (Phase 5 reconverged) | [phase2a\_baselines.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase2a_baselines.json) | 0.1315 | 0.0315 | 0.5550 | 0.5198 | 0.7745 | 0.6780 |
| **`VulnGAT-HR` (frozen enc + refit head)** | [phase1\_head\_refit.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase1_head_refit.json) | **0.1100** | **0.0265** | **0.7210** | **0.5487** | **0.8555** | **0.6998** |
| Ridge Probe on Frozen Embeddings | [phase1\_head\_refit.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase1_head_refit.json) | — | — | 0.7775 | — | 0.8854 | 0.7203 |

*(Reproducibility gate [phase0\_validity.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase0_validity.json) PASSED: local CPU reproduction matches Colab predictions within `max_abs_diff = 8.94e-8`.)*

#### Table B — Masked-Edge Audit on `VulnGAT-HR` ([phase5/masked\_edge\_audit\_hr.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fmasked_edge_audit_hr.json))

*Eligible packages = `645`; `never_vuln` negatives = `8,682`; `seed = 42`; 1,000-iter bootstrap 95% CIs.*

| Mask Ratio | Stratum (`n_pos`) | `VulnGAT-HR` AUC (95% CI) | `BFS-masked` AUC | `Label Prop` AUC (95% CI) | `Feat-Shuffle` AUC | `Hits@10` / `MRR` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `10%` | `overall` (`72`) | `0.7002` (`[0.6350, 0.7627]`) | `0.5694` | **`0.7087`** (`[0.6699, 0.7472]`) | `0.6991` | `0.0131` / `0.0119` |
| `10%` | `orphaned` (`10`) | `0.5470` (`[0.4304, 0.6833]`) | `0.5000` | **`0.6648`** (`[0.5528, 0.7688]`) | `0.5467` | — |
| `30%` | `overall` (`184`) | `0.6501` (`[0.6126, 0.6848]`) | `0.5299` | **`0.7233`** (`[0.6958, 0.7512]`) | `0.6522` | `0.0081` / `0.0089` |
| `30%` | `orphaned` (`28`) | `0.4925` (`[0.4106, 0.5771]`) | `0.5000` | **`0.6952`** (`[0.6282, 0.7624]`) | `0.4894` | — |
| `50%` | `overall` (`314`) | `0.6423` (`[0.6135, 0.6730]`) | `0.5350` | **`0.7150`** (`[0.6920, 0.7382]`) | `0.6426` | `0.0090` / `0.0079` |
| `50%` | `orphaned` (`65`) | `0.6237` (`[0.5649, 0.6815]`) | `0.5385` | **`0.6925`** (`[0.6472, 0.7359]`) | `0.6244` | — |

- **Critical Empirical Finding:** `Label Propagation` beats `VulnGAT-HR` on overall and orphaned AUC at **every** mask ratio, and `Feat-Shuffle` matches `VulnGAT-HR` within `±0.002` (`mean_score_drop_shuffle`: `+0.00053` at 10%, `-0.00048` at 30%, `-0.00007` at 50%), showing SentenceBERT CVE embeddings have near-zero causal effect on masked-edge scores.

#### Table C — EPSS Temporal Arms ([phase5/phase3\_epss\_arms.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fphase3_epss_arms.json))

| Arm | Description | Spearman Mean ± Std | P@10 Mean | Recall@Top-10% |
| :--- | :--- | ---: | ---: | ---: |
| `arm_a_closure_max` | Deterministic closure-max ($K=1$) | `0.9463 ± 0.0000` | `1.00` | `0.7203` |
| `arm_b_closure_decayed_sum_oracle` | Deterministic closure-decayed-sum (Oracle) | `1.0000 ± 0.0000` | `1.00` | `1.0000` |
| `arm_c_ridge_raw` | Ridge on raw 10-dim features → EPSS | **`0.6371 ± 0.0000`** | **`0.50`** | `0.3846` |
| `arm_d_hr_head_epss` | HR head on frozen embeddings → EPSS (5 seeds) | `0.5614 ± 0.0014` | `0.20` | `0.4112` |
| `arm_e1_cross_vpss_head_on_epss_test` | VPSS head evaluated on EPSS (zero-shot) | `0.4678 ± 0.0000` | `0.30` | `0.3986` |
| `arm_e2_cross_epss_head_on_vpss_test` | EPSS head evaluated on VPSS (zero-shot) | `0.3948 ± 0.0000` | `0.20` | `0.3706` |

#### Table D — VulnGAT v2 / v2.1-dc / v2.2 Forensic Results

- **v2 Original Quarantine ([V2\_AUTOPSY.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2FV2_AUTOPSY.md)):** 35 checkpoints quarantined due to 3 execution defects: (A1) unreachable `0.70` eligibility threshold (`max = 0.6667`) yielding `AUC = NaN`; (A2) missing reverse edges disconnecting `CVE`/`Author` from `Package` (`Δpred = 0.000e+00` on 100% edge masking); (A3) unnormalized raw features causing preactivation explosion (`std ≈ 476`, `|logit|` up to `531`) and dead sigmoid gradients (weights moved only `0.2–1.3%` $L_2$). Counterfactual evaluation yielded `AUC = 0.495 ± 0.039`.
- **v2.1 Defect-Corrected Multi-Seed ([v2dc\_final\_results.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fv2dc_final_results.json), 5 seeds: `42, 123, 456, 789, 1024`):** All `full_v2` arms **failed** both primary (`0.7391`) and secondary (`0.6571`) gates:
  - `full_v2 (p=0.1)`: AUC `0.4156 ± 0.0904`, Spearman `0.1507 ± 0.1122`
  - `full_v2 (p=0.3)`: AUC `0.4031 ± 0.1009`, Spearman `0.1503 ± 0.1118`
  - `full_v2 (p=0.5)`: AUC `0.3916 ± 0.1120`, Spearman `0.1489 ± 0.1104`
  - `no_masking (p=0.0)`: AUC `0.4251 ± 0.0837`, Spearman `0.1634 ± 0.1253` (beat every masked arm)
  - `no_ranking (p=0.1/0.3/0.5)`: AUC `0.4126 ± 0.0949`, Spearman `0.0808 ± 0.0649`
- **v2.2 Sanity Diagnostics ([v22\_sanity\_results.json](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fv22_sanity_results.json)):** Adding zero-label packages cured clean AUC (`0.9927` live / `0.9936` zeroed-global at 100 epochs; `0.7822` / `0.8069` at 300 epochs), and 300 epochs lifted `test_spearman` from `0.1221` to `0.6702`, but masked AUC remained below chance (`0.3503–0.4034` at 100ep; `0.3167–0.3456` at 300ep).

#### Table E — `npm audit` vs. VulnChain Demo ([phase5/demo/DEMO\_REPORT.md](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fphase5%2Fdemo%2FDEMO_REPORT.md))

| Lockfile | Packages (`npm` / `VC`) | Alerts (`npm` / `VC >= 0.40`) | Critical (`npm` / `VC`) | High (`npm` / `VC`) | Own-CVE / Prop-Only | Attack Paths | Notable Anomaly |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `personal_132pkg` | `138` / `132` | `11` / `10` | `2` / `10` | `5` / `2` | `6` / `4` | `9` | Elevated `express@5.2.1` (`0.9998`), `socket.io@4.8.3` (`0.9825`), `concurrently@9.2.1`, `socket.io-adapter@2.5.6` via transitive CVEs |
| `vuln_test` | `11` / `11` | `4` / `1` | `2` / `1` | `1` / `2` | `1` / `0` | `4` | **False negative:** `handlebars@4.0.5` has direct `GHSA-xjpj-3mr7-gcpf` yet scored `0.0404` (`No known risk`) |
| `legacy_app` | `9` / `9` | `7` / `5` | `2` / `5` | `2` / `2` | `5` / `0` | `7` | `express@4.17.1` scored `1.0000` |

#### Forensic Diagnostics, Missing Split Numbers & Verification Audits (`phase4/`, `TrainModel/`, `phase5/`)

- **Phase 4 Collapse Refutation (`phase4/diagnose_embedding_collapse.py`, `phase4/embedding_collapse_diagnosis.json`, `phase5/DIAGNOSIS_39to85.md`):**
  - Tests `vulngat_51repo.pt` (early-stopped at epoch `13` / `3.32s`, best val MSE at epoch `3` per `WORKER_REPORT_PHASE4.md`) under pre-registered rule (`participation_ratio < 8` AND `cos_mean > 0.95` AND embedding Ridge probe `RankAcc` `< raw_racc - 0.05`). Verdict: **COLLAPSE REFUTED**.
  - 128-d Package embedding geometry: `participation_ratio = 4.97 / 128`, `12` PCA components for `95%` variance (`25` for `99%`), `0/128` dims with `std < 1e-3`, `cos_mean = 0.7627` (`std = 0.1354`, `frac > 0.99 = 0.73%`), `norm_mean = 11.34`.
  - Linear Ridge probe (`alpha = 0.001`) on frozen embeddings achieves Test `RankAcc = 88.54%`, `Spearman_all = 0.7775`, `Spearman_nz = 0.6036`, `Pearson_nz = 0.6296`, `AUC_nz = 0.9430` (vs raw-feature Ridge `alpha = 1.0`: `RankAcc = 77.13%`, `Spearman_all = 0.5520`, `AUC_nz = 0.7970`).
  - Trained classifier head (`||W|| = 0.5626`, `bias = 0.0011`, `logit_std = 0.5530`) correlated negatively (`r = -0.1799`) with the Ridge embedding direction; InfoNCE accounted for `~93%` of total loss (`7.860–7.873` eval-mode vs `ln(4095) = 8.32` chance) while contributing only `~0.9%` of gradient movement (`DIAGNOSIS_39to85.md`). Refitting the head with `val_spearman_nz` selection (`epoch 179`, `batch_size=32`, MSE-only) lifted Test `RankAcc` from `39.11%` to `85.55%` (`Spearman_all -0.2357 -> +0.7210`; `RankAcc_nz = 69.98%` = `97.2%` of the `72.03%` linear ridge ceiling on frozen embeddings).
- **Phase 4 Archived Split & Masked-Audit Numbers (`phase4/results_colab/phase4/`):**
  - `vulngat_51repo_metrics.json`: Train (`10,523`, `3,024 nz`) `MAE 0.1692`, `MSE 0.0612`, `Pearson_nz 0.2632`, `Spearman_nz 0.1607`, `Spearman_all -0.2036`, `RankAcc 38.75%`; Val (`541`, `161 nz`) `MAE 0.1607`, `MSE 0.0684`, `Pearson_nz 0.1394`, `Spearman_nz 0.0981`, `Spearman_all -0.0445`, `RankAcc 48.68%`; Test (`1,341`, `538 nz`) `MAE 0.1677`, `MSE 0.0581`, `Pearson_nz 0.4263`, `Spearman_nz 0.2227`, `Spearman_all -0.2357`, `RankAcc 39.11%`.
  - `mlp_baseline_results_51repo.json` (`best_val_mse = 0.051481`, `seed = 42`): Train `RankAcc 79.49%` (`MAE 0.1346`, `MSE 0.0359`, `Spearman_all 0.5325`, `Spearman_nz 0.3696`); Val `RankAcc 75.10%` (`MAE 0.1537`, `MSE 0.0515`, `Spearman_all 0.4645`, `Spearman_nz 0.4259`); Test `RankAcc 72.18%` (`MAE 0.1436`, `MSE 0.0383`, `Pearson_nz 0.5716`, `Spearman_nz 0.4944`, `Spearman_all 0.4426`).
  - `masked_edge_audit_51repo.json` (Outcome `3`; `645` eligible, `8,682` negatives): 50% mask overall `model = 0.4040` (`shared = 0.3973`, `orphaned = 0.4297`), `bfs_baseline = 0.5350`, `label_prop = 0.7150` (`shared = 0.7208`, `orphaned = 0.6925`), `feat_shuffle = 0.4041` (`mean_score_drop_shuffle = -6.6e-5`, `Hits@10 = 0.0090`, `MRR = 0.0079`); 10% overall `model = 0.3801` vs `label_prop = 0.7087` (`orphaned: 0.5605` vs `0.6648`); 30% overall `model = 0.4200` vs `label_prop = 0.7233` (`orphaned: 0.5710` vs `0.6952`).
  - `nodetestbench_51repo.json` (`threshold = 0.40`, `N = 671`): As-trained `25 TP / 0 FP / 52 FN` (`100.0%` Precision, `32.47%` Recall). Retracted under `VulnGAT-HR`: `41` flagged (`31 TP / 10 FP / 46 FN`, `75.6%` Precision, `40.3%` Recall per `DIAGNOSIS_39to85.md` & `WORKER_REPORT_PHASE5.md`).
- **9-Repo Historical Blueprint & Leaked Report (`TrainModel/implementation_plan.md`, `TrainModel/VULNGAT_EVALUATION_REPORT.md`):**
  - `TrainModel/implementation_plan.md` documents the Stage 5 blueprint (`5,578` Package, `326` CVE, `2,035` Author, `21,812` edges), explicit adjustment of CVE dim from `768` to `769` (`768 + 1 CVSS`), `Adam(lr=1e-3)`, `ReduceLROnPlateau(patience=5)`, `patience=10`, `max_epochs=100`.
  - `TrainModel/VULNGAT_EVALUATION_REPORT.md` records the Aug-28 9-repo run (`45` epochs on leaked `TrainModel/repo_split_mapping.json`: `train=3,759`, `val=550` `webpack`, `test=1,269` `juice-shop`): Test `MSE 0.019580`, `RMSE 0.139930`, `MAE 0.085469`, `Pearson r 0.4320`, `Spearman 0.3567`, `R^2 0.0597`, `RankAcc 77.24%` (`Val RankAcc 79.95%`), plus 9-repo `NodeTestBench` (`N=671`, `40` CVEs, `31 TP / 0 FP / 9 FN`, `100.0%` Precision, `77.50%` Recall). Invalidated by `69.8%` test overlap (`CURRENT_CONTEXT.md` §9.1).
- **Phase 5 Pre-Registration, v2.2 Sanity & Dim-6 Re-Verification (`phase5/VULNGAT_V2_PREREGISTRATION.md`, `phase5/V22_SANITY.md`, `phase5/WORKER_REPORT_PHASE5.md`, `phase5/check_temporal_split.py`, `phase5/verify_and_recompute_all.py`):**
  - **Pre-registered v2 Gates (`VULNGAT_V2_PREREGISTRATION.md`):** 5-seed mean `{42,123,456,789,1024}`: Primary 50% masked AUC $\ge 0.7391$ (`label-prop 0.7191 ± 0.0069 + 0.0200` margin; `5`-seed HR baseline `0.6315 ± 0.0045` per `WORKER_REPORT_PHASE5.md` Part C); Secondary clean-test Spearman $\ge 0.6571$ (`ridge_raw 0.6371 + 0.0200` margin); explicit `"NO v3"` terminality clause. Appended **Retraction Notice** (defects A1–A3), **Rerun Addendum** (`v2.1-defect-corrected`, notebook SHA-256 `aeaeae83c2c3afe91fdf5f1768ef0e6cfc329644099bf490f130c6e6a440372d`, D10 P3 horizon corrected `50 -> 100` epochs after crossing `0.30` at ep `91`), and **Result Notice** confirming terminal failure (`0.3916–0.4156` AUC; `0.1489–0.1507` Spearman).
  - **v2.2 Sanity & Additional Defects A4–A5 (`V22_SANITY.md`, CPU Seed 42 `full_v2 p=0.3`):** Confirmed `(A4)` v2.1 excluded all `8,714` zero-label packages from `train_mask` (causing inverted clean AUC `0.2078–0.2222`), and `(A5)` `patience=15` with `lr=5e-4` full-batch (~70-epoch mean-fitting phase) caused `27/35` runs to early-stop at epoch `16` or `21`, restoring near-init epoch `0`/`5` weights. Adding zero-label packages (`N_train = 10,521`) passed the **Sanity Bar** ($\ge \max(0.60, 0.7879 - 0.05) = 0.7379$): Clean AUC (dim-6 zeroed global) reached `0.9936` at 100ep (`348.9s` CPU) / `0.8069` at 300ep (`994.9s` CPU), **but failed the Matrix Trigger** ($\ge 0.65$ masked-50 AUC): `0.3791` official zeroed / `0.3503` live at 100ep; `0.3416` / `0.3167` at 300ep—enacting formal training close-out.
  - **Dim-6 Confound Audit (`V22_SANITY.md` §4, `verify_and_recompute_all.py`):** On Phase 4 test (`N=1,341`), zeroing dim 6 (`has_known_cve_history`) at inference drops `VulnGAT-HR` RankAcc `85.55% -> 80.59%` (`Spearman 0.7210 -> 0.6285`), vs `Ridge-Raw` (`77.13%` live, `73.81%` zeroed inf, `73.34%` 9-d refit) and `MLP` (`77.45%` live, `74.39%` zeroed inf, `68.23%` 9-d refit); on nonzero packages (`N=538`), `HR` (`69.45%–69.98%` RankAcc, `0.4914–0.5487` Spearman) roughly ties `Ridge` (`67.39%–67.87%`, `0.5165–0.5443`). On `NodeTestBench` (`>=0.40`), `VulnGAT-HR` drops from `31 TP / 10 FP / 46 FN / 584 TN` (`75.6%` prec, `40.3%` rec, capped) to `20 TP / 8 FP / 57 FN / 586 TN` (`71.4%` prec, `26.0%` rec, dim-6 zeroed capped), while uncapped raw precision collapses to `33.7%` live (`31 TP / 61 FP`) and `24.7%` zeroed (`20 TP / 61 FP`). On temporal EPSS (`N=1,433`), `VulnGAT-HR` achieves `0.4678` live / `0.4493` zeroed Spearman (not `0.642`, which was mislabeled from masked-50 AUC). *(Note: `verify_and_recompute_all.py:470` constructs v2 CVE features as `emb + [cvss]` rather than `dataset.py`'s `[cvss] + emb`, matching v2 notebook position order.)*
  - **Temporal Split & Inference Swap Reconciliation (`check_temporal_split.py`, `phase4_compare.py`, `phase4_compare_reconciled.py`, `WORKER_REPORT_PHASE5.md`):** `check_temporal_split.py` tests cutoffs `2026-01-01..2026-08-01` (with `cve_epss > 0` depth-5 BFS filter, yielding `N_test = 1,430` vs `1,433` unfiltered in the v2 notebook). `phase4_compare.py` initially reported `85.4%–97.6%` "neither" rates on `marked` (`41/42`), `meteor` (`22/24`), and `socket_io` (`70/82`) because it matched against `attack_paths` (direct roots only); `phase4_compare_reconciled.py` re-evaluated emitted `has_own_cve`/`has_vuln_descendant` flags across all 7 lockfiles (`phase5/phase4_inference_swap.json`) and proved **0 true neither survivors** (every non-own-CVE flagged package had `has_vuln_descendant == true`). `WORKER_REPORT_PHASE5.md` also documents `92.4%` (`816/883`) real EPSS coverage via FIRST.org + CISA KEV and notes that under the 51-repo KB on `user_package_lock.json` (`132` pkgs), the actual elevated benign parents (`>0.08` cap) are `socket.io@4.8.3` (`0.3046`), `express@5.2.1` (`0.2220`), `concurrently@9.2.1` (`0.2195`), and `socket.io-adapter@2.5.6` (`0.1330`), distinct from the 9-repo `§13.4` lore (`@google/genai` `0.2453`, `socket.io-client` `0.1989`, `vite` `0.1232`, `protobufjs` `0.1229`).

---

## 6. Application Layer, Explainability & Outputs

### 6.1 Active Web Application (`webapp/`)

- **Backend ([webapp/server.py](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Fserver.py)):** FastAPI app on `127.0.0.1:8000` exposing `POST /api/analyze` (multipart upload, `15 MB` cap, `120s` subprocess timeout, rejects `yarn.lock` and `pnpm-lock.yaml`, supports `VULNCHAIN_OFFLINE=1`) and serving built static assets from `webapp/frontend/dist/`.
- **Frontend ([App.jsx](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fsrc%2FApp.jsx), [api.js](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fsrc%2Fapi.js), [tiers.js](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fsrc%2Ftiers.js), [ResultsView.jsx](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fsrc%2Fcomponents%2FResultsView.jsx), [PackageTable.jsx](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2Fwebapp%2Ffrontend%2Fsrc%2Fcomponents%2FPackageTable.jsx)):**
  - State machine: `'idle' | 'loading' | 'results' | 'error'` with `150s` client `AbortController`.
  - Interactive table with tier filters (`All`, `Critical`, `High`, `Moderate`, `No known risk`), dependency-type filters (`Direct`, `Transitive`), package search, column sorting, and badges (`Known advisory`, `Not checked`, `Inherited risk`).
  - **Unopened Component & Documentation Verification (`origin/main` @ `390d971`):**
    - `webapp/frontend/src/components/SummaryBar.jsx`: Renders `report.summary` verbatim across `TIER_ORDER` (`critical`, `high`, `moderate`, `no_known_risk` with `summary.safe` fallback) with percentage share bars (`.summary-fill`), plus a conditional `.not-checked-banner` (`role="status"`) whenever `summary.not_checked > 0` displaying `not_checked` count and formatted `not_checked_reasons` (`"<count> <reason>"`). *(Note: uncommitted working-tree edits on local branch `hybrid-cs` refactor `SummaryBar.jsx` into `.summary-bar` / `.tier-cell` tiles with an unconditional `Not checked` cell—dropping `.not-checked-banner` and `not_checked_reasons`—alongside newly added uncommitted UI components `AttackPaths.jsx`, `Charts.jsx`, `ExplainPanel.jsx`, `Remediations.jsx`, and `StatusStrip.jsx`.)*
    - `webapp/frontend/src/components/UploadZone.jsx`: Keyboard-accessible (`role="button"`, `Enter`/`Space`) drag-and-drop file selector (`accept=".json,application/json"`, resets `e.target.value = ''` so the same file can be re-selected) displaying chip `"npm only · lockfileVersion 1 / 2 / 3"`.
    - `webapp/frontend/src/components/LoadingView.jsx`: Renders spinner, `1s`-interval elapsed counter (`{elapsed}s`), active `fileName`, and note `"Building the dependency graph and running VulnGAT inference. This can take up to a minute on larger lockfiles."`
    - `webapp/frontend/src/components/ErrorPanel.jsx`: Renders `role="alert"` panel showing `error.title`, `error.detail`, conditional `"Try again"` button (`canRetry` → `onRetry`), and `"Choose another file"` (`onReset`).
    - `webapp/README.md`: Documents setup (`pip install -r webapp/requirements.txt`, `cd webapp/frontend && npm install && npm run build`), presentation launch (`webapp\start.bat` or `python webapp/server.py` at `http://127.0.0.1:8000`), `POST /api/analyze` status codes (`400` bad file, `502` analyzer failure, `504` timeout at `120s`), and explicit design guarantees (no caching, no history, no auth, verbatim `summary`/`risk_score`, no invented dependency paths).

### 6.2 Explainability & Export Formats

- **CLI / Backend JSON (`phase5/bench_run/analyze_project.py --json <out>`):** Generates `total_packages`, `summary` (including `not_checked_count` and `not_checked_reasons`), `packages` (per-package `risk_score`, `has_own_cve`, `cap_applied`, `has_vuln_descendant`, `not_checked`), `graph` (`nodes`, `edges`), `attack_paths` (BFS sink→root paths `< 5` hops), `project_audit` (live edge-masking comparison), and `remediations` (`simulated_risk_reduction_pct`).
- **Web UI Explainability (`PackageTable.jsx::ExpandedDetail`):** Expanding a row displays only a template sentence (direct CVE link to GitHub Advisory/NVD, downstream vulnerability notice, or no known vulnerability), whether `cap_applied` lowered the score, `dependents_count`, and direct/transitive status. **The UI does NOT render `attack_paths`, `remediations`, `project_audit`, or any graph visualization.**
- **Export Formats:** CLI supports `--json` export only. **No PDF, CSV, SARIF, CycloneDX, or UI JSON download button** exists in `ResultsView.jsx` or `PackageTable.jsx`.

### 6.3 Legacy Dashboard ([TrainModel/server.js](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FsudhindraSD%2FVulnChain%2Fblob%2Fmain%2FTrainModel%2Fserver.js))

- Older Node.js HTTP server on port `4173` serving `TrainModel/web/index.html`, `app.js`, and `styles.css` and wrapping `TrainModel/analyze_project.py` (`300s` timeout, `15 MB` body cap, plus preset/audit endpoints `/api/sample`, `/api/presets`, `/api/audit`, `/api/audit/run`). Superseded by `webapp/server.py`.
- **Root `README.md` Verification:** `README.md` (28 lines) summarizes top-level directories and instructions to rebuild `phase5/v2dc_checkpoints.zip` via `phase5/generate_v2_notebook_rerun.py` and `phase5/build_v2_colab_zip.py`. It contains **no deprecation notice** for `TrainModel/server.js` (or `TrainModel/analyze_project.py`), provides **no setup/run commands** for `webapp/`, and inaccurately states `v2dc_checkpoints.zip` holds `"20 defect-corrected model checkpoints"` (actual count in `v2dc_final_results.json` and `vulngat_v2_checkpoints/` is `35`).
- **Legacy `TrainModel/web/` Features Missing from `webapp/` (`origin/main` @ `390d971`):**
  1. 5-step hash-routed workflow (`#/scan` → `#/results` → `#/graph` → `#/remediation` → `#/audit`).
  2. Built-in preset project loader (`airtwin`, `sample-app`, `demo-test`, `benchmark` via `/api/presets`, `/api/preset/:id`, `/api/sample`).
  3. Executive project health grade (`A`–`F`, score `10–100`) with side inspection drawer (`renderInspectionDrawer()`).
  4. Interactive HTML5 Canvas force-directed dependency graph (pan, zoom `0.4x–3.0x`, node dragging, diamond CVE nodes, red `hasVulnerability` edges) plus `Attack Chains` cards (`report.attack_paths`).
  5. Interactive remediation simulator (`report.remediations`) with `"Simulate Patch & Upgrade"` toggles that dynamically update the project health grade.
  6. AI Model Proof view (`#/audit`) reading `/api/audit`, triggering `/api/audit/run`, and displaying live `report.project_audit.audit_rows` (using legacy `"Clean / Safe"` tier label and raw JSON `POST /api/analyze` payloads, plus hardcoded invalidated 9-repo numbers `51.9%` vs `76.4%`).

---

## 7. Critical Audit for IEEE Publication Readiness

### 7.1 Concrete Technical Strengths

1. **Rigorous Forensic Engineering & Negative-Result Transparency:** `phase0_validity.json` (`max_abs_diff = 8.94e-8`), `V2_AUTOPSY.md`, `v22_sanity_results.json`, and `v2dc_final_results.json` demonstrate disciplined reproducibility checks, bootstrap 95% CIs (1,000 iterations), multi-seed evaluation (5 seeds), and honest quarantine of defective runs.
2. **Real-World Heterogeneous Supply-Chain Graph:** 51 real npm repositories (`12,405` packages, `883` CVEs, `2,632` vulnerability edges) integrating npm registry metadata, OSV advisories, GitHub maintainer signals, FIRST EPSS, and CISA KEV.
3. **Production-Resilient Inference Engineering:** `phase5/bench_run/analyze_project.py` + `webapp/` handle npm lockfiles v1/v2/v3 with on-disk OSV caching, `--offline` mode, 3s timeout + 3-failure circuit breaker, and transparent `not_checked` tracking.
4. **Pre-Registration, Gate Enforcement & Post-Hoc Reconciliation Discipline:** `WORKER_ORDERS_PHASE4.md` (Gates B1/B5 `>= 150` non-zero test nodes, `CURRENT_CONTEXT.md` §10.3 pre-registered domain-shift caveat), `phase5/VULNGAT_V2_PREREGISTRATION.md` (locked thresholds, `"NO v3"` terminality, dated retraction/rerun/result notices), `phase5/V22_SANITY.md` (exposing defects A4–A5), and `phase5/phase4_compare_reconciled.py` (retracting false `85–97%` `"neither"` rates down to `0` true survivors) enforce strict anti-cherry-picking accountability.

### 7.2 Blocking Gaps, Bugs, Dead Code & Experimental Weaknesses to Fix Before IEEE Submission

1. **Core Research Claim Undermined by Baselines (SHOWSTOPPER):**
   - On **Masked-Edge Recovery**, simple 1-hop `Label Propagation` outperforms `VulnGAT-HR` across all mask ratios (`0.7087–0.7233` vs. `0.6423–0.7002` overall; `0.6648–0.6952` vs. `0.4925–0.6237` orphaned), and defect-corrected `v2dc` / `v2.2` models score **below chance** (`0.3167–0.4251` masked AUC).
   - On **EPSS Risk Prediction**, linear `ridge_raw` (`0.6371` Spearman, `0.50` P@10) beats `VulnGAT-HR` (`0.5614` Spearman, `0.20` P@10), and deterministic graph closure (`arm_a = 0.9463`) vastly outperforms both.
   - **Action Required:** Either pivot the paper's contribution to an empirical/negative-result study (analyzing why GNNs fail against deterministic propagation & label leakage in supply-chain graphs) OR fix the task formulation and model so the GNN demonstrably beats deterministic/linear baselines on a non-circular, leak-free target (e.g., malware/supply-chain attack detection or zero-day triage without target-derived features).
2. **Label Leakage & Circularity Must Be Eliminated:**
   - Remove `has_known_cve_history` (Package dim 6), `packages_with_known_cves` (Author dim 2), and CVE-derived `reputation_score` (Author dim 6) from training features, or prove performance with all three ablated.
   - Quantified impact (`phase5/V22_SANITY.md` §4, `phase5/verify_and_recompute_all.py`): zeroing dim 6 at inference drops `VulnGAT-HR` Phase-4 RankAcc `85.55% -> 80.59%` (`Spearman 0.7210 -> 0.6285`), leaves `HR` roughly tied with `Ridge-Raw` on non-zero packages (`69.45%` vs `67.39%` RankAcc; `0.4914` vs `0.5443` Spearman), and drops capped `NodeTestBench` performance from `75.6%` Prec / `40.3%` Rec (`31 TP / 10 FP`) to `71.4%` Prec / `26.0%` Rec (`20 TP / 8 FP`; uncapped raw precision collapses to `33.7%` live / `24.7%` zeroed).
   - Move median imputation (`merge_graph.py`) and min-max normalization (`dataset.py`) strictly inside `train_mask` (fit on train, transform val/test), and restrict `InfoNCE` to training subgraphs.
3. **Architecture Misnomer ("HAN" vs. Relational GAT):**
   - `TrainModel/core/model/layers.py::HANLayer` averages 1-hop `HeteroGATConv` outputs across edge types without metapath-level semantic attention. Rename accurately in the paper (e.g., *Heterogeneous Graph Attention Network / Relational GAT*) or implement true semantic-level attention over metapaths.
4. **Dead / Zero-Variance Features & Unused Embeddings:**
   - `Author` feature `[5]` (`has_2fa`) is hardcoded `0` for all nodes; `Author` feature `[0]` (`account_age_days`) has only `43.6%` (`1,691/3,878`) real coverage in the 51-repo graph (`WORKER_REPORT_PHASE4.md` §B3).
   - `Feature-Shuffle` ablation proves 768-dim `all-mpnet-base-v2` CVE embeddings change masked-edge predictions by `< 0.0006` — justifying either dropping them or diagnosing why the encoder ignores text semantics.
5. **Evaluation & Split Weaknesses:**
   - **Single-Repo Holdouts:** `val` (`practica`, 541 nodes) and `test` (`saleor-storefront`, 1,341 nodes) each contain only **1** repository; expand to multi-repo k-fold or stratified multi-repo splits.
   - **Missing Metrics & Ablations:** Compute `PR-AUC`, `FPR`, and inference latency; resolve missing ablation `A3` in `TrainModel/training/ablation.py` and run ablations on the 51-repo dataset (not just the pilot).
   - **Ground-Truth Bug:** Remove Java's `log4j-core` from `CISA_KEV_GROUND_TRUTH` in `TrainModel/training/evaluate.py`.
   - **False Negative on Known Direct CVE:** Investigate why `handlebars@4.0.5` (`GHSA-xjpj-3mr7-gcpf`) scored `0.0404` (`No known risk`) in `phase5/demo/DEMO_REPORT.md`.
   - **CVE Feature Position Mismatch (`verify_and_recompute_all.py`):** `phase5/verify_and_recompute_all.py:470` constructs v2 CVE vectors as `emb + [cvss]` (matching v2 notebook order) vs. `TrainModel/training/dataset.py:94` (`[cvss] + emb`).
6. **Codebase Hygiene, Duplication & Hardcoded Paths:**
   - Hardcoded Windows paths in `data_pipeline/jsonGraphExtractor.py`, `data_pipeline/merge_graph.py`, `data_pipeline/supplement_packages.py`, `data_pipeline/deep_you_search.py`, `phase4/diagnose_embedding_collapse.py`, and `phase5/verify_and_recompute_all.py` (`C:\Users\Admin\Desktop\Major VulnChain\...`), plus CWD trap `os.path.exists("epss_labels.json")` in `TrainModel/training/dataset.py:125` (with unused `epss_labels_path` on line 124).
   - `npm:` alias dependency bug (`3` dangling `dependsOn` edges dropped at merge in `WORKER_REPORT_PHASE4.md` §B4).
   - Three duplicated copies of `analyze_project.py` (`TrainModel/`, `phase5/bench_run/`, `phase5/bench_run_astrained/`) and two competing servers (`TrainModel/server.js` vs. `webapp/server.py`).
   - Dependency drift (`numpy==2.2.6` vs. `2.5.2`) and missing `sentence-transformers` / `cvss` in all `requirements.txt` files.
   - Live analyzer uses sequential single-package `POST /v1/query` capped at 50 packages instead of `POST /v1/querybatch` (which supports up to 1,000 packages/request).
   - Frontend on `origin/main` (`390d971`) drops backend explainability fields (`attack_paths`, `remediations`, `project_audit`) and lacks any export button; legacy `TrainModel/web/app.js` still hardcodes invalidated 9-repo numbers (`51.9%` vs `76.4%`).
   - Stale / contradictory documentation across root `README.md` (no `webapp/` instructions, no deprecation of `TrainModel/server.js`, claims `20` checkpoints in `v2dc_checkpoints.zip` instead of `35`) and `CURRENT_CONTEXT.md` (§3.1 wrong 10-dim feature schema; §12.2 still marks Phase 4 Steps 2–7 `PENDING` below §12.1 `COMPLETE`).

---

## 8. Narrative Docs vs. Code Contradictions & Reference Inventory

### 8.1 Claim vs. Verified Code Contradictions

| Topic | Narrative / Doc / Prompt Claim | Verified Ground Truth in Code & Results |
| :--- | :--- | :--- |
| **GNN Architecture & Attention** | `docs/VULNCHAIN_DESIGN_v1.0.md` (§2.2, §8.1, D5) & `CURRENT_CONTEXT.md` (§2.2) claim `"true HAN"` with learned semantic attention vectors $\beta_r$. `docs/vulnchain_everything_explained.md.resolved` (Part 6) & `presentations/PPT_Prompt.txt` (Slide 8) describe a homogeneous 3-layer `GATConv` (`10->128->128->32->1`, `ReLU`, heads `4/4/2`). `phase5/DIAGNOSIS_39to85.md` (§3.1, §4.3) calls `VulnGAT-HR` a `"2-layer GAT"` with `"batch normalization"`. | `TrainModel/core/model/vulngat.py` & `layers.py`: `VulnGAT` v1/`HR` has **3** `HANLayer` blocks with `LayerNorm` + residual (no batch norm) that **unweighted-average** (`.mean(dim=0)`) `HeteroGATConv` outputs across 4 forward + 4 reverse edge types (zero $\beta_r$ semantic attention). `2`-layer `HeteroConv(GATConv)` with `128->64->1` MLP head applies only to `VulnGAT v2`/`v2.1-dc` (`phase5/VULNGAT_V2_PREREGISTRATION.md` §6.1). |
| **CVE Embeddings & Fallback** | `docs/VULNCHAIN_DESIGN_v1.0.md` (§5.2) cites `all-MiniLM-L6-v2` or `nomic-embed-text` (`768`-dim) with synthetic CVSS text fallback when length `<50` chars or no action verb (§5.2.1); `CURRENT_CONTEXT.md` (§2.4, §13.1) repeats synthetic text fallback; `PPT_Prompt.txt` (Slide 8) omits text embeddings completely. | `data_pipeline/embedCveNodes.py` uses `SentenceTransformer("all-mpnet-base-v2")` (`768`-dim) and falls back only to `node["id"]` when `(summary + " " + details).strip()` is empty (no synthetic CVSS fallback; `vague_ids.json` is empty `[]` per `WORKER_REPORT_PHASE4.md` §B2). `dataset.py:94` prepends `cvss_score / 10.0` to form **769-dim** CVE vectors. |
| **10-Dim Package Feature Schema** | `CURRENT_CONTEXT.md` (§3.1) lists `[is_direct, is_dev, dependency_depth, version_recency_days, versions_behind_latest, has_known_cve_history (idx 5), num_dependencies, num_dependents, is_scoped_package, weekly_downloads_log]`. `VULNCHAIN_DESIGN_v1.0.md` (§5.1) & `PPT_Prompt.txt` (Slide 8) place `cvss_max`/`cve_count` in Package dims `0–2` and `ecosystem`/`scope` at dim `9`. | `data_pipeline/merge_graph.py:60-71` (`PACKAGE_FEATURE_ORDER`): `[is_direct_dependency, is_dev_dependency, out_degree, depth_in_tree, version_recency_days, versions_behind_latest, has_known_cve_history (idx 6), weekly_downloads_log, is_deprecated, license_risk_flag]` (noted in `WORKER_REPORT_PHASE4.md` Deviation #4). |
| **VPSS Weak-Supervision Formula** | `docs/vulnchain_everything_explained.md.resolved` (Part 7) & `presentations/PPT_Prompt.txt` (Slide 10) define `risk_label = (cvss/10) * (0.85^depth) * scope_multiplier` (`runtime=1.0, build=0.5, test=0.2`, `dev=0.5x`). | `data_pipeline/vpss_labeler.py`: Sums `CVSS * 0.7^d * exposure(is_direct, is_dev)` (`1.00 / 0.50 / 0.30 / 0.15`) over reachable `(V, C)` pairs, then applies Hill transform `raw / (raw + 10.0)`. |
| **Data Sources, Infra & Ecosystems** | `VULNCHAIN_DESIGN_v1.0.md` (§10, §12, §14), `docs/VulnChain_Problems_and_Fixes.txt`, `docs/vulnchain_everything_explained.md.resolved`, `docs/vulnchain_final_assessment.md.resolved`, & `PPT_Prompt.txt` claim NVD + OSV + GitHub Advisory dumps (`data/nvd_cache/`, `scripts/download_databases.py`), **Redis (24h TTL)**, **PostgreSQL + SQLAlchemy + Alembic**, **Celery**, **WebSockets**, **Docker Compose**, and **npm + pip + Maven** support. | Zero NVD API calls, zero Redis/PostgreSQL/SQLAlchemy/Celery/WebSocket/Docker files, and zero `pip`/`Maven` parsers exist anywhere in the repo. Ingestion is npm-only (`package-lock.json` v1/v2/v3 + offline classic `yarn.lock`) with JSON caches + live OSV API (`data_pipeline/`, `phase5/bench_run/analyze_project.py`). |
| **Web UI, Explainability & Exports** | `VULNCHAIN_DESIGN_v1.0.md` (§4.1, §12), `PPT_Prompt.txt` (Slides 6, 9, 12), & `docs/vulnchain_final_assessment.md.resolved` claim TypeScript + **D3.js** force graph + TailwindCSS + React Query + Zustand, GAT **attention-weight explanations** (`"73% attention from X"`), and **PDF/SARIF/JSON exports**. Conversely, `webapp/README.md:51-52` says `"the backend provides none"` for dependency paths. | `webapp/frontend/` on `origin/main` (`390d971`) is plain JS React 18 + Vite + plain CSS with **zero** D3/Tailwind/export buttons, does not render `attack_paths`/`remediations`/`project_audit` (even though `analyze_project.py` emits them in JSON and legacy `TrainModel/web/app.js` renders an HTML5 Canvas graph + patch simulator), and neither server extracts GAT attention weights. |
| **Demo Mode (`log4shell_results.json`)** | `VULNCHAIN_DESIGN_v1.0.md` (§13) & `vulnchain_project_status.md:293` claim the demo displays a pre-computed `demo/log4shell_results.json` for Java `log4j-core@2.14.1` with zero network calls. | `demo/log4shell_results.json` does not exist (`demo/sample-lock.json` is an npm lockfile). `webapp/server.py` invokes live `analyze_project.py` subprocesses (`VULNCHAIN_OFFLINE=1` optional); `log4j-core` appears only as a misfit entry in `TrainModel/training/evaluate.py::CISA_KEV_GROUND_TRUTH`. |
| **Dataset Scale, Results & Baselines** | `PPT_Prompt.txt` (Slides 10–11) claims `500` repos (`~100k` nodes, `~250k` edges), `70/15/15` split, Pearson `>0.85`, Spearman `>0.80`, Top-K `>80%` vs `Random Forest`. `TrainModel/VULNGAT_EVALUATION_REPORT.md` & `TrainModel/web/app.js:860-870` report `77.24%` RankAcc, `100%` NTB precision (`31/31`), and `76.4%` masked accuracy. `README.md:18` states `v2dc_checkpoints.zip` holds `20` checkpoints. `CURRENT_CONTEXT.md` §12.2 marks Phase 4 Steps 2–7 `PENDING`. | Corpus is `51` repos (`12,405` packages, `883` CVEs, `3,878` authors); 9-repo `77.24%` test split had `69.8%` overlap leakage; `VulnGAT-HR` gets `75.6%` NTB precision (`10` FPs) and loses to `Label Propagation` on masked-edge AUC (`0.6315–0.6423` vs `0.7150–0.7191`) and `Ridge` on EPSS (`0.5614` vs `0.6371`); `v2dc`/`v2.2` fail all gates (`0.3167–0.4251` masked AUC); `v2dc_final_results.json` & `vulngat_v2_checkpoints/` hold **35** checkpoints. |
| **Utility / Doc Counts & Minor Discrepancies** | `vulnchain_project_status.md:58` states `"pdfs/ \| 12 research papers"`; `VULNCHAIN_DESIGN_v1.0.md:1167` lists `"8 papers"` (`P3`/`P4` TBD); `VULNCHAIN_LESSONS_LEARNED.md:20,62,65` references `mask_package_for_eval()`, `train_robust.py`, `author_extractor_v2.py`, and `>=90%` OOD precision; `WORKER_REPORT_PHASE4.md:109,112` cites `38.8%` train RankAcc and `0.397` vs `0.721` at `50%` mask. | `pdfs/` contains **11** files; `mask_package_for_eval()`, `train_robust.py`, and `author_extractor_v2.py` do not exist; `vulngat_51repo_metrics.json` train RankAcc is `38.75%`, and `masked_edge_audit_51repo.json` `50%` **overall** AUCs are `0.4040` vs `0.7150` (`0.3973` / `0.7208` are the `50% shared` stratum). |

### 8.2 Complete Reference Inventory (`pdfs/` — 11 Files)

1. `pdfs/HGNN ResearchPaper[2019].pdf`
2. `pdfs/HGNN ResearchPaper[2023].pdf`
3. `pdfs/Malicious Packages in PyPI Ecosystem [2025].pdf`
4. `pdfs/npm and PyPi Ecosystem [2024].pdf`
5. `pdfs/research 1.pdf`
6. `pdfs/research 4.pdf`
7. `pdfs/research 7.pdf`
8. `pdfs/research 8 (1).pdf`
9. `pdfs/software supply attack[npm].pdf`
10. `pdfs/transformer on CVE text[2024].pdf`
11. `pdfs/VulnChain_Complete_Documentation.pdf`

---

## 9. `hybrid-cs` Branch, Uncommitted Edits & Fix Readiness

*(Branch state audited against checked-out `hybrid-cs` @ `a17eef0`, 2026-11-19 — 31 commits ahead of local `main` `8989cd4` and 32 ahead of `origin/main` `390d971` — plus current local working-tree edits. Intentionally unread: binary `.pt`/`.npy`/`.zip`/`.docx` [`paper/VulnChain_IEEE_Paper.docx`, `46,278` B], `webapp/frontend/dist/` minified bundles, raw JSON graph/output dumps in `proof/out/*` and `proof/explorer_export/*`, and tracked XML bundles `part3-5.xml` / `repomix-output.xml`.)*

### 9.1 C&S Hybrid, Leak-Fix & Confirmatory Results

1. **Answer (a) — Did C&S Hybrid Beat Label Propagation After Removing Leakage?: NO.**
   - **Stage 1 (`LP_original` Label Leak Removed — [TrainModel/masked\_edge\_audit\_leakfix.py](file:///c:/Users/soumy/Desktop/VulnChain/TrainModel/masked_edge_audit_leakfix.py), [phase5/LP\_LEAKCHECK.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/LP_LEAKCHECK.md), [phase5/HYBRID\_GATE.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_GATE.md)):** `LP_original` (`0.719099 ± 0.006897` on 50% mask seeds `[42, 123, 456, 789, 1024]`, population `ddof=0` std) averaged **unmasked** `vpss_labels_51repo.json` across `build_lp_neighbors()`, leaking closed masked-node vulnerability mass. Recomputing masked-graph VPSS labels via `vpss_labeler.label_all()` (`0` mismatches on unmasked `12,405` packages; mean `2,548.2` labels changed overall, `2,534.6` in LP pool; Pearson `r = 0.960427`, Spearman `ρ = 0.940285`) dropped `LP_clean` to **`0.632905 ± 0.007867`** (`Δ = -0.086194`), essentially tied with `VulnGAT-HR` (`0.631473 ± 0.004468`; `BFS = 0.528650 ± 0.003851`).
   - **Stage 2 (`C&S` Initial "PASS" Retracted as Invalid Negative Leak — [TrainModel/masked\_edge\_hybrid\_cs.py](file:///c:/Users/soumy/Desktop/VulnChain/TrainModel/masked_edge_hybrid_cs.py), [phase5/HYBRID\_RESULT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_RESULT.md), [TrainModel/masked\_edge\_hybrid\_audit.py](file:///c:/Users/soumy/Desktop/VulnChain/TrainModel/masked_edge_hybrid_audit.py), [phase5/HYBRID\_AUDIT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_AUDIT.md), [HYBRID\_GATE\_ADDENDUM2.md](file:///c:/Users/soumy/Desktop/VulnChain/HYBRID_GATE_ADDENDUM2.md)):** Correct & Smooth propagated residuals `E0[known] = y_clean[known] - hr[known]` (`E <- (1-α)E0 + α S E`) and smoothed `Y0[known] = y_clean[known]` (`Y <- (1-α)Y0 + α S Y` without re-clamping) over symmetric normalized binary adjacency $S = D^{-1/2}(A + I)D^{-1/2}$, freezing `α = 0.5, n_iter = 25` on tuning seeds `[52, 72, 92]` (`0.825298`). Although `C&S_CURRENT` initially scored `0.824964 ± 0.002222` (`+0.192059` paired delta vs `LP_clean`, 95% bootstrap CI `[+0.185094, +0.198864]`; ridge control `C&S_RIDGE = 0.997288 ± 0.000584`, gap `-0.172324`), `masked_edge_hybrid_audit.py` proved `known_CURRENT` (`12,080–12,097` nodes) contained `0` masked positives (`308–325`) and **all `8,682 / 8,682` evaluated `never_vuln` negatives** (`Y0[neg] = label_clean[neg] = 0`, `frac_neg_eq_label = 0.077056..0.077402`, neg mean `0.028572..0.031769` vs pos mean `0.090103..0.097645`). Under `known_STRICT` (`3,398–3,415` nodes, excluding all positives and all `8,682` negatives), **`C&S_STRICT = 0.598608 ± 0.004281`** vs `LP_clean` **`0.632905 ± 0.007867`** (`Δ = -0.034297`, **FAIL**). `HYBRID_GATE_ADDENDUM2.md` formally withdraws the `0.825 / +0.192` PASS as invalid.

2. **Answer (b) — Exact Clean Features & Edges Used:**
   - **Masking Protocol (`apply_edge_mask`, `masked_edge_audit_leakfix.py`):** Per-eligible-package Bernoulli(`0.50`) draw (`N_eligible = 645` due to pre-existing `compute_own_vpss` `10x` scaling mismatch forcing `0.70 -> 0.30` auto-relaxation; `N_never_vuln = 8,682` fixed from original `y = 0`), stripping all `hasVulnerability` edges of masked packages (`752–882` edges removed; `~299–325` masked positives per seed).
   - **Graph / Label / Feature Inputs (`confirm_gate_run.py`, `masked_edge_audit_complement.py`):**
     - `y_clean`: recomputed on the masked graph via `vpss_labeler.label_all()` over surviving `hasVulnerability` + `dependsOn` edges.
     - `LP_clean` & C&S adjacency: undirected `Package <-> Package` `dependsOn` edges plus shared surviving `CVE` `Package <-> Package` links (`build_lp_neighbors()`, ignoring `Author`/cross-type edges); `LP_clean` averages neighbor `y_clean` (isolated fallback `mean(y_clean)`).
     - `Package.x[:, 6]` (`has_known_cve_history`): explicitly zeroed in-memory for masked packages (`confirm_gate_run.py`, `phase5/LEARNING_CURVE.md`).
     - `RIDGE_RAW`: `Ridge(alpha=1.0)` fit on masked `Package.x` over `train_mask` against `y_clean`, passed through sigmoid.
     - **Model Provenance Caveat (`phase5/CONFIRM_POSTHOC.md` §6, `paper_notes/claims_ledger.md`):** Frozen `VulnGAT-HR` (`phase5/models/vulngat_hr_full.pt`) runs in inference mode on masked `edge_index_dict` + dim-6-cleared `x_dict`, **but was trained/refit on the unmasked full graph with `hasVulnerability` edges visible** (masking applied at inference only, no retraining).

3. **Answer (c) — Gate Verdicts Summary (`HYBRID_*`, `LEARNING_CURVE.md`, `CONFIRM_*`):**

| Protocol / Gate | Config / Seeds | Key Metrics (Mean ± Std) | Margin / Null Check | Verdict | Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Original `LP_original` Gate | `HR` vs `LP_original`, `[42..1024]` (`ddof=0`) | `HR 0.631473 ± 0.004468` vs `LP_original 0.719099 ± 0.006897` | Required `>= 0.739099` (`+0.02`) | **FAIL** *(LP leaky)* | [HYBRID\_GATE.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_GATE.md) |
| `C&S` Initial Run (`CURRENT`) | `α=0.5, n_iter=25`, `[42..1024]` (`ddof=0`) | `0.824964 ± 0.002222`; `LP_clean 0.632905 ± 0.007867` | `Δ = +0.192059` (`8,682` negs clamped in `Y0`) | **INVALID / WITHDRAWN** | [HYBRID\_RESULT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_RESULT.md), [HYBRID\_GATE\_ADDENDUM2.md](file:///c:/Users/soumy/Desktop/VulnChain/HYBRID_GATE_ADDENDUM2.md) |
| `C&S_STRICT` (Leak-Fixed) | Excludes all `pos ∪ 8,682 neg` from `known` | `0.598608 ± 0.004281`; `STRICT` perm `0.662439 ± 0.014961` | `Δ = -0.034297`; `\|perm-0.5\| = 0.162439` | **FAIL** *(mis-spec. null)* | [HYBRID\_AUDIT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/HYBRID_AUDIT.md) |
| Exploratory `RANK_AVG(HR, LP_clean)` | Equal rank-avg, `[42..1024]` (`ddof=0`) | `0.692055 ± 0.006061` (`z-avg = 0.667745 ± 0.004510`) | `+0.059150` over `max(HR,LP)`; `r_all = 0.008021`, `r_pos = -0.179661` | **EXPLORATORY** *(claim retracted)* | [COMPLEMENT\_CHECK.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/COMPLEMENT_CHECK.md) |
| Learning Curve Diagnostic | `25/50/75/100%` train-repo subgraphs (`[1,2,3]`) | `977` pkgs had dim-6 cleared; up to `360/645` pos & `3,735/8,682` neg dropped | Assertions A & B failed in `9/10` runs (`100%` only passed) | **STOPPED / NOT EVALUABLE** | [LEARNING\_CURVE.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/LEARNING_CURVE.md) |
| **Task D PRIMARY** (`CANDIDATE`) | `RANK_AVG(HR, LP_clean)` vs `LP_clean`, fresh `[2001..2005]` (`ddof=1`) | `CANDIDATE 0.681459 ± 0.010294`; `LP_clean 0.615713 ± 0.011494` | `mean_delta = +0.065746` (`sd = 0.005480`) vs `0.020000` | **PASS** | [confirm\_metrics.json](file:///c:/Users/soumy/Desktop/VulnChain/phase5/confirm_metrics.json), [CONFIRM\_RESULT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/CONFIRM_RESULT.md) |
| **Task D Secondaries & Nulls** | Fresh seeds `[2001..2005]` (`ddof=1`) | `HR 0.636213 ± 0.005788`; `RIDGE_RAW 0.588090 ± 0.009313`; `RANK_AVG(RIDGE,LP) 0.650563 ± 0.012042`; `CANDIDATE_perm 0.602495 ± 0.015987`; `PERM_ALL 0.516906 ± 0.026527` | `CAND-HR = +0.045246 ± 0.007993` (`>0.02`); `CAND-R_AVG(R,LP) = +0.030896 ± 0.003026` (`>0`); `PERM_ALL` seed `2004 = 0.560368 > 0.55` | **PASS** *(with band caveat)* | [CONFIRM\_RESULT.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/CONFIRM_RESULT.md), [CONFIRM\_POSTHOC.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/CONFIRM_POSTHOC.md) |
| Task D Post-Hoc Locality Controls | `[2001..2005]` recomputed in [CONFIRM\_POSTHOC.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/CONFIRM_POSTHOC.md) | `BINARISED_LP 0.619624 ± 0.012295`; `NONZERO_NBR 0.632159 ± 0.008801`; `DEGREE 0.553806 ± 0.007909`; `RANK_AVG(HR, NONZERO_NBR) 0.682398 ± 0.008153`; **`RANK_AVG(HR, BINARISED_LP) 0.692395 ± 0.011203`**; `RANK_AVG(HR, DEGREE) 0.614218 ± 0.007836` | `CAND - R_AVG(HR, BINARISED_LP) = -0.010936 ± 0.001219` (loses on all 5 seeds); `CAND - R_AVG(HR, NONZERO_NBR) = -0.000939 ± 0.004553` | **POST-HOC** *(bounds GNN claim)* | [CONFIRM\_POSTHOC.md](file:///c:/Users/soumy/Desktop/VulnChain/phase5/CONFIRM_POSTHOC.md) |

---

### 9.2 Standalone Proof Module & Export Pipeline

- **Package Architecture ([pyproject.toml](file:///c:/Users/soumy/Desktop/VulnChain/pyproject.toml), `vulnchain/proof/` — 5 files):**
  - Installable stdlib-only package (`name = "vulnchain-proof"`, `version = "0.0.0"`, `requires-python >= 3.9`, `dependencies = []`; zero PyTorch/NumPy/network requirement for path verification). Files: `__init__.py` (`32` B), `__main__.py` (`140` B), `advisories.py` (`2,109` B), `cli.py` (`6,626` B), `graph.py` (`7,834` B).
  - **CLI Entrypoint (`python -m vulnchain.proof <lockfile> [--json OUT] [--repo-root ROOT]`):**
    - `graph.py`: parses npm `package-lock.json` v1/v2/v3 with nearest-first `node_modules` resolution; enumerates simple root-to-vulnerable paths (`MAX_HOPS = 8`, `MAX_PATHS = 200000`; continues past intermediate vulnerable nodes per `4ca1791`), selecting shortest + lexicographically smallest path per flagged node.
    - `advisories.py`: builds offline advisory map `ADV_OFF(name@version)` strictly from `phase5/bench_run/vulnchain_graph.json` (`edges.hasVulnerability`) + `phase5/bench_run/osv_cache.json` (`cve_id`).
    - `cli.py`: looks up frozen `model_score` on exact `name@version` across `phase5/bench_run/bench_results_hr.json`, `hr_*_lock.json`, and `phase5/demo/vc_*.json` (emits `null` / `UNRESOLVED` if absent; no inference).
- **Pre-Registered Protocol, Script Suite & Generated Directories:**
  - *(Note: despite prompt shorthand `proof/PROOF_*.md`, all six proof markdown documents reside at the **repo root**: [PROOF\_PROTOCOL.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_PROTOCOL.md), [PROOF\_RESULT.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_RESULT.md), [PROOF\_ADDENDUM.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_ADDENDUM.md), [PROOF\_ADDENDUM2.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_ADDENDUM2.md), [PROOF\_POSTHOC.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_POSTHOC.md), [PROOF\_POSTHOC2.md](file:///c:/Users/soumy/Desktop/VulnChain/PROOF_POSTHOC2.md).)*
  - **`proof/` Scripts (8):** `case_studies.py` (`5,803` B), `compare_npm_audit.py` (`12,290` B), `fresh_clone_test.py` (`7,544` B), `independence_audit.py` (`3,757` B), `make_explorer_export.py` (`58,446` B), `make_exports.py` (`11,543` B), `offline_online.py` (`5,679` B), `verify_paths.py` (`12,190` B — standalone stdlib parser verifying Criterion (a) independently of `vulnchain/proof/`).
  - **`proof/out/` (11 JSON files, bodies excluded):** `audit_scores.json`, `case_studies.json`, `flagged_packages.json`, `fresh_clone_log.json`, `graph_subgraph.json` (300-node cap), `independence_audit.json`, `meta.json`, `npm_audit_comparison.json`, `offline_online.json`, `tool_bug_cases.json`, `verify_report.json`.
  - **`proof/explorer_export/` (10 files, JSON bodies excluded):** `advisories.json`, `edge_evidence.json`, `independence.json`, `lockfile_graph.json`, `meta.json`, `MISSING.md`, `npm_audit_detail.json`, `reproduce.json`, `sample-lock.json`, `SCHEMA.md`. Generated deterministically (sorted keys, LF newlines, zero generated timestamps) by `proof/make_explorer_export.py` with hard pre-write reconciliation assertions (`193` entries, `266` edges, `34/34` verified, `24/1/6` npm vs `28/5/2` unit2); unrecorded raw `npm audit` stdout (`70,866` B, SHA-256 only), `32` missing advisory aliases, and absent fields are left `null` and enumerated in `proof/explorer_export/MISSING.md`.
- **Verified Pass/Fail Outcomes (`demo/sample-lock.json` — `193` entries, `266` resolved edges, `0` unresolved, `26` vuln nodes, `34` flagged records / `33` distinct `name@version` pids):**
  - **Criterion (a) Path Verification — PASS:** `paths_total = 34`, `paths_pass = 34`, `paths_fail = 0`, `packages_with_no_path = 0`, `truncated = false`, `truncated subgraphs = 0`, `max closure size = 84` (`2` unreachable excluded: `fsevents@2.3.3`, `uglify-js@3.18.0`; `156` no-vuln-descendant excluded). **Independence Audit (`proof/independence_audit.py`) — PASS:** `verify_paths.py` contains exactly `5` stdlib imports (`argparse`, `collections`, `json`, `pathlib`, `sys`), `0` relative/project imports; negative mutation controls correctly yield `VERSION`, `EDGE`, and `ADVISORY_ENDPOINT`. **Score Coverage Gap (`PROOF_POSTHOC.md`):** `25/34` (`24` distinct pids) printed **`model_score: UNRESOLVED`** (`9` resolved), with `0` frozen scores anywhere in repo files for those `24` packages.
  - **Criterion (b) `npm audit` Comparison — PASS (`COMPLETED`):** `npm audit --json` exited `1` (`29` vulnerability keys, `31` `nodes[]` paths, `0` unmatched). Pre-registered unit `VC_ITEMS = 25` vs `NPM_ITEMS = 30`: `found_by_both = 24`, `vulnchain_only = 1` (`multer@1.4.5-lts.1`, R2 `version_range_resolution`), `npm_audit_only = 6` (`version_range_resolution = 2`, `advisory_db_differences = 3`, **`UNEXPLAINED = 1`** [`cookie-parser@1.4.6`]). `PROOF_POSTHOC.md` / `PROOF_POSTHOC2.md` establish that `cookie-parser@1.4.6` carried indirect `via = ["cookie"]` (`GHSA-pxg6-pf52-xh8x`, missed by `compare_npm_audit.py`'s dict-only `via[]` reader), **was** flagged by the CLI as an internal ancestor (`-> cookie@0.4.1`), and returned `NO_PATH` (`NO_PATH_TO_VERIFY`) in CS3 only because `case_studies.py::path_for_endpoint()` matched `path[-1] == item`. Mechanical case studies: `CS1 = anymatch@3.1.3` (`4` hops, `PASS`), `CS2 = multer@1.4.5-lts.1` (`1` hop, `PASS`), `CS3 = cookie-parser@1.4.6` (`NO_PATH_TO_VERIFY`). Post-hoc `VC_FLAGGED` unit (`PROOF_POSTHOC2.md`, `33` distinct pids vs `30` `NPM_ITEMS`): `both = 28`, `VC-flagged-only = 5`, `npm-only = 2` (`moment@2.30.1`, `proxy-addr@2.0.7` lack `ADV_OFF` descendants).
  - **Criterion (c) Fresh-Clone Test — PASS:** `proof/fresh_clone_test.py` cloned `proof-module`, built fresh Python `3.13.12` venv, ran `pip install --no-deps -e .`, CLI, `verify_paths.py`, and `make_exports.py`: `ALL_SIX_VALID=True`, `criterion_c_pass=true` (`verify_report.json` and `graph_subgraph.json` byte-identical; `PROOF_ADDENDUM.md` §2 logs `core.autocrlf=true` CRLF vs git-blob LF hash differences on `confirm_metrics.json` and `osv_cache.json`).
  - **Offline vs Online OSV Agreement:** `156 / 168 = 0.928571` (`0` `NO_ONLINE_RESULT`, `disagree_count = 12`: `offline_only_count = 0`, `online_only_count = 3` `newer_advisory`, `both_nonempty_disagree_count = 9`, `both_empty_agree_count = 140`; `PROOF_POSTHOC2.md` alias normalization across `171` IDs / `127` edges still yielded `0/9` equal).

---

### 9.3 Paper Claims Ledger, Tables & Local `paper/` Draft Status

- **Managed Paper Artifacts:**
  - [paper\_notes/claims\_ledger.md](file:///c:/Users/soumy/Desktop/VulnChain/paper_notes/claims_ledger.md): Commit-pinned claim register (`PRE-REGISTERED` / `POST-HOC` / `INVALID`, `MISSING count = 0`).
  - [paper\_notes/make\_tables.py](file:///c:/Users/soumy/Desktop/VulnChain/paper_notes/make_tables.py) → [paper\_notes/paper\_tables.md](file:///c:/Users/soumy/Desktop/VulnChain/paper_notes/paper_tables.md): Stdlib table parser/generator producing Tables 1–5 from committed gate, audit, sanity, Task D, post-hoc, and proof files.
  - **Untracked `paper/` (3 files):**
    - [paper/vulnchain\_ieee.tex](file:///c:/Users/soumy/Desktop/VulnChain/paper/vulnchain_ieee.tex) (`19,235` B, `391` lines): `\documentclass[conference]{IEEEtran}` manuscript with Abstract, Sections I–X, 7 `booktabs` tables (`tab:schema`, `tab:gate`, `tab:negative`, `tab:taskd`, `tab:posthoc`, `tab:proof`, `tab:stage4`), 2 numbered equations, 12 `\bibitem` references, 0 figures.
    - [paper/make\_paper\_docx.py](file:///c:/Users/soumy/Desktop/VulnChain/paper/make_paper_docx.py) (`26,148` B, `493` lines): `python-docx` twin script generating Tables I–VII and Sections I–X into `paper/VulnChain_IEEE_Paper.docx` (`46,278` B — **`[unreadable: binary Word .docx file]`**).
  - **Draft Completeness / TODOs:** Both `vulnchain_ieee.tex` and `make_paper_docx.py` retain unfilled author placeholders (`[Author Name], [Co-author Name]`, `[Department, Institution], [City, Country]`, `author@example.edu`).
- **Verified Contradictions Flagged Between `paper_notes/` / `paper/` and Verified Ground Truth:**

| Severity | Conflict | `paper_notes/` / `paper/` Claim | Verified Ground Truth |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | **Task D `CANDIDATE` Formula Misdefined** | `paper_notes/make_tables.py:356`, `paper_notes/paper_tables.md:39`, `paper/vulnchain_ieee.tex:235-236` (`tab:taskd` caption), and `paper/make_paper_docx.py:371,385` (body prose + Table IV caption) state **`CANDIDATE = RANK_AVG(RIDGE, LP_clean)`**. | `phase5/confirm_metrics.json`, `phase5/CONFIRM_GATE.md`, `paper_notes/claims_ledger.md`, and their own Table 4 / Table V row define **`CANDIDATE = RANK_AVG(HR, LP_clean)`** (`RANK_AVG(RIDGE, LP_clean)` is the secondary comparator beaten by `+0.030896`). |
| **HIGH** | **`dependsOn` Edge Count Mismatch** | `paper/vulnchain_ieee.tex:32` & `paper/make_paper_docx.py:186` state `60,792 dependsOn edges`. | `phase5/bench_run/vulnchain_graph.json` contains **`60,789` `dependsOn` edges** (`3` dangling `npm:` alias edges dropped in `merge_graph.py`; §7.2 #6). |
| **HIGH** | **10-Dim Package Feature Schema Wrong** | `paper/vulnchain_ieee.tex:114-116` & `paper/make_paper_docx.py:275-277` list `dependency and dependent counts` and `scoped-name flag` with index-shifted `CVE-history flag` (echoing stale `CURRENT_CONTEXT.md` §3.1). | `data_pipeline/merge_graph.py:60-71` (§3.2): uses `out_degree`, `depth_in_tree`, `version_recency_days`, `versions_behind_latest`, `has_known_cve_history` (`[6]`), `weekly_downloads_log`, `is_deprecated`, `license_risk_flag` — no `dependent count` or `scoped-name flag`. |
| **HIGH** | **HAN Attention & v2 vs Task D Hyperparameter Conflation** | `paper/vulnchain_ieee.tex:149-165` & `paper/make_paper_docx.py:309-323` claim `"learned semantic attention"` across relations, and state `"The headline configuration (Task D) trains with AdamW, lr 5e-4, weight decay 1e-4, at most 100 epochs with patience 15, rank-loss weight 0.20 and auxiliary weight 0.30, across seeds 42/123/456/789/1024"`. | `TrainModel/core/model/layers.py` (`HANLayer`, §4.2) performs **unweighted `.mean(dim=0)`** (zero learned semantic attention). `AdamW (lr=5e-4, rank=0.20, aux=0.30, p=0.10/0.30)` across seeds `42..1024` are the **failed/terminal `VulnGAT v2.1-dc`** training specs (§4.2, §5.3 Table D), whereas Task D trained **no model** and evaluated frozen `VulnGAT-HR` (`vulngat_hr_full.pt`, base `seed=42`, `Adam lr=1e-3`) on fresh masking seeds **`[2001..2005]`**. |
| **MEDIUM** | **Single Lockfile vs Plural + Post-Hoc Unit in Prose** | `paper/vulnchain_ieee.tex:92,307-310` & `make_paper_docx.py:255,403-406` write `"on the same lockfiles"` (plural) and state `28 of 33 ... 5 by VulnChain only, 2 by npm audit only` in body prose without flagging it as post-hoc. | Proof ran on **a single lockfile** (`demo/sample-lock.json`; `PROOF_POSTHOC2.md` §5 explicitly writes *"On this single lockfile..."*); `28/5/2` is the **POST-HOC** `VC_FLAGGED` unit (`24/1/6` is pre-registered `VC_ITEMS` — both shown in Table VI). |
| **MEDIUM** | **External Unverified Stage 4 Sibling Repo Claims** | `claims_ledger.md:42-44`, `vulnchain_ieee.tex:312-331` (`tab:stage4`), and `make_paper_docx.py:418-427` (Table VII) cite `Ridge_raw` PR-AUC `0.208244` (`+0.151926` vs random, `+0.114275` vs popularity-only, `630` matched negatives, null margin `+0.005857`) from `../vulnchain-rebuild-gate/`. | `../vulnchain-rebuild-gate/` (`STAGE4_RESULT.md` @ `9e2883c`, `STAGE4_POSTHOC.md` @ `d6f8901`) does **not** exist in the `VulnChain` repo on `hybrid-cs`, and `claims_ledger.md:44` records *"no commits before d18ac03 so Stage 1-3 files are untracked and not time-verifiable"*. |

---

### 9.4 Uncommitted Working-Tree Changes & Broken/Incomplete Items (`git status` + `git diff`)

- **Branch & Tracked-History Hygiene on `hybrid-cs` (`a17eef0`):**
  - Clean fast-forward descendant of `main` (`8989cd4`), `learning-curve` (`f589943`), and `proof-module` (`7a4a28d`); zero commits touched `webapp/` or `requirements.txt`. Only one pre-existing file was modified vs `origin/main`: `phase5/bench_run/osv_cache.json` (`+28` lines in `8442952`).
  - Commit `8442952` also checked in four multi-megabyte XML context dumps (`part3.xml` `137,802` B, `part4.xml` `492,971` B, `part5.xml` `114,633` B, `repomix-output.xml` `10,624,389` B — bodies skipped). Root `README.md` (`neon.md` §6.3) remains un-updated.
- **Uncommitted Working-Tree Modifications & New Files:**
  - `requirements.txt`: trailing newline removal only (`1` line diff; zero package changes).
  - `webapp/resp_body.json` (`106,712` B, untracked): recorded API JSON output from running `analyze_project.py` on `demo/sample-lock.json` (`total_packages = 167`, `summary: critical=23, high=7, moderate=2, no_known_risk=135, safe=135, not_checked=0`, `attack_paths = 23`, `remediations = 5`, `project_audit.audit_rows = 8`, `graph = 191 nodes / 248 edges`, `109` packages with `cap_applied == true`).
  - `webapp/frontend/dist/`: rebuilt and synchronized with working-tree source (`index.html`, `assets/index-C19RrKhU.js` `171,175` B, `assets/index-LhUjTFqj.css` `13,481` B; tracked `index-Bbe7iCWw.css` & `index-CtlhyzUn.js` deleted).
  - `webapp/frontend/src/` Refactored (`App.jsx`, `tiers.js`, `styles.css` [1,024-line diff], `SummaryBar.jsx`, `PackageTable.jsx`, `ResultsView.jsx`) + **5 New Untracked Components (`webapp/frontend/src/components/`):**
    - `StatusStrip.jsx` (`35` lines): displays `MODEL HEALTH {coverage}% SCORED`, `NODES {total}`, `NOT CHECKED {notChecked}`, formatted `summary.not_checked_reasons` (guarded via `|| {}` when omitted by backend at `not_checked == 0`), and `ANALYZED {time}`.
    - `SummaryBar.jsx` (`30` lines): replaces proportional `.summary-track` bars and `.not-checked-banner` with 5 equal `.tier-cell` tiles (`critical`, `high`, `moderate`, `no_known_risk`/`safe`, plus unconditional `Not checked`); `not_checked_reasons` display moved to `StatusStrip.jsx`.
    - `Charts.jsx` (`183` lines — `RiskHistogram`, `TierDonut`, `RiskLandscape`): inline SVG visualizations matching `analyze_project.py` fields (`risk_score`, `summary`, `total_packages`, `is_direct`, `has_own_cve`, `not_checked`). **Minor bugs:** `RiskHistogram` Y-axis ticks compute `f * max` without integer rounding (producing fractional counts like `33.75` when `max % 4 != 0`) and bar click selects the first array-order matching package; `RiskLandscape:132` computes an unused `const n` variable.
    - `AttackPaths.jsx` (`57` lines): renders clickable `report.attack_paths` cards (`id`, `chain`, `hops`, `cve`), matching `analyze_project.py:545-555`. **Caveats:** panel note says `"Direct dependency -> vulnerable sink"`, whereas `analyze_project.py` also emits `hops: 0` single-node self-paths (`chain = [pkg]`, `root === sink`, confirmed in `webapp/resp_body.json`) and still hard-caps BFS upward walk at `len(curr_path) < 5` (distinct from `vulnchain.proof`'s `MAX_HOPS=8` root-to-descendant paths); line 27 has a no-op ternary (`? node : node`).
    - `Remediations.jsx` (`40` lines): read-only display of `report.remediations` (`package`, `cve`, `recommended_action`, `simulated_risk_reduction_pct`), matching `analyze_project.py:614-628` (`[:5]`, heuristic `(pkg_score * 0.8 + affected * 0.15) / total * 100` capped at `95.0%`; no interactive toggle).
    - `ExplainPanel.jsx` (`125` lines): displays selected package signals (`has_own_cve`, `has_vuln_descendant`, `is_direct`, `cap_applied`, `not_checked`, `dependents_count`) alongside `project_audit.audit_rows` (`unmasked_model_score`, `masked_model_score`, `masked_bfs_floor`, `label_prop_score`, `feature_shuffle_score`, `model_vs_bfs_gain`).
- **Broken / Scientifically Invalid Items Found in Working-Tree UI + Backend:**
  1. **BROKEN UI NAVIGATION — `ResultsView.jsx` Dropped `onReset` Button:** `App.jsx:76` passes `onReset={reset}` and `ResultsView.jsx:10` accepts `onReset`, **but the `<button className="btn btn-ghost" onClick={onReset}>Analyze another lockfile</button>` present on `HEAD` was deleted in the refactor**, leaving no UI control to scan another lockfile without a browser reload.
  2. **CONFOUNDED / MISLEADING LIVE `project_audit` (`phase5/bench_run/analyze_project.py:561-656` → `ExplainPanel.jsx:102-122`):** `analyze_project.py` deletes only `hasVulnerability` edges **without clearing `Package.x[:, 6]` (`has_known_cve_history`)**, causing `masked_model_score` and `feature_shuffle_score` to stay artificially pinned near `0.9999` (verified in `webapp/resp_body.json` `express@4.19.2`: `unmasked=0.9997`, `masked=0.9999`, `feature_shuffle=0.9999`, `label_prop=0.1678`, `gain="+92.0%"`). It also hardcodes `masked_bfs_floor = 0.08 if direct else 0.04` while still computing `model_vs_bfs_gain` against `0.08` on line `607`, and emits `summary_claim = "VulnGAT maintains higher risk signal on masked nodes via dependency message-passing, surpassing naive BFS traversal."` — **directly contradicting `phase5/HYBRID_AUDIT.md`, `CONFIRM_POSTHOC.md`, and `claims_ledger.md`**. Additionally, `ExplainPanel.jsx:108-112` calls `.toFixed()` without null-guards.
  3. **Unrendered / Missing Frontend Capabilities:** `report.graph` (`nodes`, `edges`) remains **unrendered** (no node-link force graph), **no export button** (JSON/CSV/SARIF/PDF) exists, and `webapp/frontend/` is not connected to `proof/explorer_export/` or `vulnchain.proof`'s `MAX_HOPS=8` verified root-to-descendant paths (`proof/out/verify_report.json`).

---

### 9.5 Prioritized Fix Queue Before Merge / IEEE Submission

- **P0 — Blockers & Regressions (Fix First):**
  1. **Correct Task D `CANDIDATE` Label Across Table Generator & Paper:** Update `paper_notes/make_tables.py:356` (regenerate `paper_notes/paper_tables.md`), `paper/vulnchain_ieee.tex:235-236`, and `paper/make_paper_docx.py:371,385` (+ regenerate `.docx`) from `RANK_AVG(RIDGE, LP_clean)` to **`RANK_AVG(HR, LP_clean)`**.
  2. **Restore `"Analyze another lockfile"` Control & Bundle:** Re-wire `onReset` in `webapp/frontend/src/components/ResultsView.jsx` and rebuild `webapp/frontend/dist/`.
  3. **Fix or Remove Leak-Confounded Live `project_audit`:** Update `phase5/bench_run/analyze_project.py:567-608,655` to zero `Package.x[:, 6]` under edge masking, use the actual per-node `masked_bfs_floor` in `model_vs_bfs_gain`, remove/replace the contradicted `summary_claim`, and add null-safe formatting in `ExplainPanel.jsx:108-112`.
- **P1 — Manuscript Ground-Truth & Provenance Cleanup:**
  4. **Reconcile `paper/vulnchain_ieee.tex` & `paper/make_paper_docx.py` Against Verified Code:** Fix `dependsOn` edge count (`60,792` → `60,789`), exact 10-dim `Package` feature schema (`merge_graph.py:60-71`), `HANLayer` aggregation (unweighted `.mean(dim=0)`, no learned semantic attention), separate failed `VulnGAT v2.1-dc` hyperparameters from frozen Task D (`vulngat_hr_full.pt`, fresh masking seeds `[2001..2005]`), replace single/plural `"lockfiles"` and qualify `28/5/2` as post-hoc, and fill `[Author Name]` / `author@example.edu` placeholders.
  5. **Resolve External Stage 4 Provenance:** Either vendor `../vulnchain-rebuild-gate` (`STAGE4_GATE.md`, `STAGE4_RESULT.md`, `STAGE4_POSTHOC.md`) into the repository with complete provenance or remove external Stage 4 claims from `claims_ledger.md` and `paper/`.
- **P2 — Repository Hygiene, Proof Extractor & UI Polish:**
  6. **Prune Bloat & Scratch Files Before Merging `hybrid-cs` to `main`:** Remove tracked XML dumps (`repomix-output.xml`, `part3-5.xml`) and untracked `webapp/resp_body.json` (`webapp/README.md` / root `README.md` update).
  7. **Polish `Charts.jsx` / `AttackPaths.jsx` & Clarify Scope:** Round `RiskHistogram` Y-ticks to integers, remove dead code (`Charts.jsx:132`, `AttackPaths.jsx:27`), consider surfacing `proof/explorer_export/` verified paths / export download, and apply the Section 7.2 core ML / `compare_npm_audit.py` indirect `via[]` string fixes cleanly in a new gated branch.