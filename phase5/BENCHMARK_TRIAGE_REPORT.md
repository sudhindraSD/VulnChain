# Benchmark: Triage, Remediation Leverage & Multi-Lockfile Proof

Generated: 2026-12-02T13:57:25Z  
Graph: `phase4/vulnchain_graph.json` -- 12,405 packages, 883 CVE nodes  
Direct dependencies: 1,211 (production-only 541)

## Part A -- Remediation leverage (all direct dependencies)

Universe: 8,595 (direct_root -> vuln_pkg) pairs, 877 distinct vulnerable packages, 847 distinct CVEs, 26 high-exploitability CVEs (EPSS >= 0.1 or KEV).

| Strategy | K | Pairs eliminated % | Vuln packages covered % | High-exploit CVEs covered % |
|---|---|---|---|---|
| `flat_cvss` | 1 | 0.03 | 0.34 | 7.69 |
| `flat_cvss` | 3 | 0.19 | 1.82 | 11.54 |
| `flat_cvss` | 5 | 0.49 | 3.65 | 19.23 |
| `flat_cvss` | 10 | 0.86 | 5.93 | 19.23 |
| `flat_cvss` | 20 | 1.34 | 9.35 | 30.77 |
| `flat_cvss` | 50 | 4.72 | 25.77 | 57.69 |
| `out_degree` | 1 | 0.83 | 8.10 | 15.38 |
| `out_degree` | 3 | 0.98 | 9.35 | 15.38 |
| `out_degree` | 5 | 2.63 | 18.59 | 19.23 |
| `out_degree` | 10 | 4.12 | 24.74 | 26.92 |
| `out_degree` | 20 | 9.02 | 34.89 | 30.77 |
| `out_degree` | 50 | 15.38 | 47.21 | 30.77 |
| `vulnchain_vpss` | 1 | 1.12 | 10.95 | 3.85 |
| `vulnchain_vpss` | 3 | 3.15 | 21.66 | 23.08 |
| `vulnchain_vpss` | 5 | 6.10 | 31.47 | 23.08 |
| `vulnchain_vpss` | 10 | 10.13 | 35.46 | 30.77 |
| `vulnchain_vpss` | 20 | 18.60 | 47.32 | 53.85 |
| `vulnchain_vpss` | 50 | 36.84 | 57.92 | 61.54 |
| `vulnchain_blast_greedy` | 1 | 2.01 | 19.73 | 26.92 |
| `vulnchain_blast_greedy` | 3 | 5.83 | 28.85 | 26.92 |
| `vulnchain_blast_greedy` | 5 | 8.89 | 31.70 | 26.92 |
| `vulnchain_blast_greedy` | 10 | 14.39 | 39.45 | 26.92 |
| `vulnchain_blast_greedy` | 20 | 24.34 | 47.55 | 30.77 |
| `vulnchain_blast_greedy` | 50 | 45.01 | 54.50 | 30.77 |
| `vulnchain_blast_greedy_cve` | 1 | 2.01 | 19.73 | 26.92 |
| `vulnchain_blast_greedy_cve` | 3 | 3.37 | 24.29 | 38.46 |
| `vulnchain_blast_greedy_cve` | 5 | 4.24 | 28.85 | 42.31 |
| `vulnchain_blast_greedy_cve` | 10 | 7.63 | 39.45 | 53.85 |
| `vulnchain_blast_greedy_cve` | 20 | 12.18 | 49.26 | 61.54 |
| `vulnchain_blast_greedy_cve` | 50 | 19.44 | 61.35 | 84.62 |

### Production-only direct dependencies

Universe: 2,609 pairs, 622 vulnerable packages, 25 high-exploitability CVEs.

| Strategy | K | Pairs eliminated % | Vuln packages covered % | High-exploit CVEs covered % |
|---|---|---|---|---|
| `flat_cvss` | 1 | 0.12 | 0.48 | 8.00 |
| `flat_cvss` | 3 | 0.61 | 2.57 | 12.00 |
| `flat_cvss` | 5 | 1.61 | 5.14 | 20.00 |
| `flat_cvss` | 10 | 2.84 | 8.36 | 20.00 |
| `flat_cvss` | 20 | 4.45 | 13.34 | 32.00 |
| `flat_cvss` | 50 | 14.56 | 33.76 | 56.00 |
| `out_degree` | 1 | 2.72 | 11.41 | 16.00 |
| `out_degree` | 3 | 7.93 | 26.85 | 28.00 |
| `out_degree` | 5 | 13.99 | 36.98 | 32.00 |
| `out_degree` | 10 | 16.40 | 40.51 | 32.00 |
| `out_degree` | 20 | 20.74 | 46.95 | 44.00 |
| `out_degree` | 50 | 49.87 | 67.52 | 56.00 |
| `vulnchain_vpss` | 1 | 3.68 | 15.43 | 4.00 |
| `vulnchain_vpss` | 3 | 10.39 | 30.55 | 24.00 |
| `vulnchain_vpss` | 5 | 20.08 | 44.37 | 24.00 |
| `vulnchain_vpss` | 10 | 33.38 | 50.00 | 32.00 |
| `vulnchain_vpss` | 20 | 48.29 | 56.91 | 56.00 |
| `vulnchain_vpss` | 50 | 69.91 | 68.01 | 68.00 |
| `vulnchain_blast_greedy` | 1 | 6.09 | 25.56 | 24.00 |
| `vulnchain_blast_greedy` | 3 | 13.49 | 35.53 | 24.00 |
| `vulnchain_blast_greedy` | 5 | 20.54 | 40.35 | 24.00 |
| `vulnchain_blast_greedy` | 10 | 35.30 | 49.04 | 28.00 |
| `vulnchain_blast_greedy` | 20 | 52.32 | 57.07 | 48.00 |
| `vulnchain_blast_greedy` | 50 | 73.97 | 68.97 | 56.00 |
| `vulnchain_blast_greedy_cve` | 1 | 6.09 | 25.56 | 24.00 |
| `vulnchain_blast_greedy_cve` | 3 | 11.46 | 37.78 | 36.00 |
| `vulnchain_blast_greedy_cve` | 5 | 14.34 | 43.09 | 48.00 |
| `vulnchain_blast_greedy_cve` | 10 | 21.04 | 49.84 | 52.00 |
| `vulnchain_blast_greedy_cve` | 20 | 23.73 | 55.47 | 56.00 |
| `vulnchain_blast_greedy_cve` | 50 | 39.59 | 69.61 | 92.00 |

### Bootstrap (1,000 iterations, seed 42)

| Strategy | K | Metric | Delta vs flat_cvss (pp) | 95% CI |
|---|---|---|---|---|
| `vulnchain_vpss` | 10 | pairs_eliminated_pct | 15.02 | [11.44, 18.11] |
| `vulnchain_vpss` | 10 | vulnerable_packages_covered_pct | 38.47 | [31.25, 44.25] |
| `vulnchain_vpss` | 20 | pairs_eliminated_pct | 24.58 | [20.31, 28.80] |
| `vulnchain_vpss` | 20 | vulnerable_packages_covered_pct | 39.02 | [30.74, 46.39] |
| `vulnchain_blast_greedy` | 10 | pairs_eliminated_pct | 19.26 | [16.56, 21.78] |
| `vulnchain_blast_greedy` | 10 | vulnerable_packages_covered_pct | 39.73 | [33.76, 44.68] |
| `vulnchain_blast_greedy` | 20 | pairs_eliminated_pct | 30.99 | [27.47, 34.29] |
| `vulnchain_blast_greedy` | 20 | vulnerable_packages_covered_pct | 39.35 | [31.27, 46.63] |

## Part B -- Non-circular KEV capture & alert fatigue

| Corpus statistic | Value |
|---|---|
| vulnerable_packages | 977 |
| distinct_cves | 871 |
| cves_with_real_epss | 804 |
| cves_with_imputed_epss | 67 |
| cves_in_cisa_kev | 2 |
| cves_cvss_ge_7 | 502 |
| cves_cvss_ge_9 | 108 |

KEV positive packages: **3** (`computed`). No ranker reads `in_kev`; the flag is used only as the evaluation target.

| Ranker | ROC-AUC | PR-AUC | Recall@10 | Recall@25 | Recall@50 | Recall@100 |
|---|---|---|---|---|---|---|
| `flat_cvss` | 0.48 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| `pure_epss` | 1.00 | 0.56 | 1.00 | 1.00 | 1.00 | 1.00 |
| `vpss_closure` | 0.89 | 0.03 | 0.00 | 0.33 | 0.33 | 0.33 |
| `epss_exposure_closure` | 0.99 | 0.58 | 0.67 | 0.67 | 1.00 | 1.00 |

### Alert-fatigue breakdown (flat CVSS >= 7.0)

| Bucket | Count | Share of High/Critical |
|---|---|---|
| Flagged High/Critical | 680 | 100.00% |
| Dev-only | 291 | 42.79% |
| Low-exploitability (EPSS < 0.05, no KEV) | 535 | 78.68% |
| Production AND high-exploitability | 50 | 7.35% |

Alert-volume reduction: **92.65%**; KEV retention: **0.00%** (KEV packages in flagged set: 1).

## Part C -- Multi-lockfile proof verification & latency

| Lockfile | paths_total | paths_pass | paths_fail | no-path pkgs | npm audit total | VC crit+high |
|---|---|---|---|---|---|---|
| `demo/sample-lock.json` | 34 | 34 | 0 | 0 | 29 | 30 |
| `TrainModel/sample_test_lock.json` | 2 | 2 | 0 | 0 | 3 | 2 |
| `TrainModel/target_package_lock.json` | 13 | 13 | 0 | 0 | 16 | 10 |
| `TrainModel/user_package_lock.json` | 9 | 9 | 0 | 0 | 12 | 5 |
| `webapp/frontend/package-lock.json` | 0 | 0 | 0 | 0 | 3 | 0 |

| Lockfile | pkgs | edges | crit | high | mod | no-risk | not-checked | KEV | high-EPSS | paths | remediations |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `demo/sample-lock.json` | 167 | 248 | 23 | 7 | 2 | 135 | 0 | 0 | 1 | 23 | 5 |
| `TrainModel/sample_test_lock.json` | 4 | 3 | 2 | 0 | 0 | 1 | 1 | 0 | 1 | 2 | 2 |
| `TrainModel/target_package_lock.json` | 17 | 19 | 5 | 5 | 0 | 0 | 7 | 0 | 3 | 10 | 5 |
| `TrainModel/user_package_lock.json` | 132 | 215 | 5 | 0 | 1 | 117 | 9 | 0 | 0 | 4 | 4 |
| `webapp/frontend/package-lock.json` | 110 | 92 | 0 | 0 | 0 | 42 | 68 | 0 | 0 | 0 | 0 |

| Lockfile | parse | advisories | graph | inference | synthesis | cold ms | median ms |
|---|---|---|---|---|---|---|---|
| `demo/sample-lock.json` | 2.41 | 333.45 | 0.26 | 74.64 | 0.25 | 7331.1 | 7250.9 |
| `TrainModel/sample_test_lock.json` | 0.33 | 349.94 | 0.02 | 79.99 | 0.10 | 7799.6 | 7248.4 |
| `TrainModel/target_package_lock.json` | 0.43 | 272.10 | 0.02 | 71.21 | 0.18 | 6028.1 | 6158.7 |
| `TrainModel/user_package_lock.json` | 1.89 | 270.71 | 0.11 | 65.84 | 0.32 | 5939.9 | 6127.0 |
| `webapp/frontend/package-lock.json` | 1.33 | 261.84 | 0.37 | 64.53 | 0.08 | 5874.9 | 5935.8 |

## Caveats & Limitations

- CISA KEV ground truth is very small in this corpus (2 of 871 CVEs, 3 KEV positive packages), so ROC-AUC, PR-AUC and Recall@K rest on only 3 positive packages and are indicative, not stable estimates; nothing is imputed or padded.
- 67 of 871 reachable CVEs have no real EPSS score and fall back to CVSS/100 for the EPSS-based ranker inputs.
- Exposure pairs are keyed by their direct root, so patching root u can only eliminate pairs (u, v) and the pair-greedy marginal rule is separable across roots: it reduces to ranking by reachable vulnerable-package count. The CVE-coverage greedy variant is genuinely submodular.
- Offline coverage gap: `webapp/frontend/package-lock.json` matched no advisory in the bundled KB, so zero dependency paths were produced despite a successful proof run; its row is kept for transparency and is excluded from the paths_fail==0 count.
- Part C runs `analyze_project.py` with `--offline` against the bundled KB and OSV cache, not live OSV; `npm audit` queries the public registry and may carry a different advisory set.
- Scope is static lockfile analysis: no install and no runtime instrumentation; transitive resolution follows the tree recorded in each lockfile.
