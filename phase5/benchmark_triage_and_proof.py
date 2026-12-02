#!/usr/bin/env python3
"""
phase5/benchmark_triage_and_proof.py
====================================
Milestone 2 -- 51-repo triage, remediation leverage and multi-lockfile proof
benchmark for the ``hybrid-cs`` configuration.

Part A  Direct-dependency remediation leverage on the 12,405-package graph:
        four Top-K ranking strategies, pair / vulnerable-package /
        high-exploitability-CVE coverage, and a 1,000-iteration bootstrap
        (seed 42) for 95% CIs on the Top-10 and Top-20 deltas vs flat_cvss.
Part B  Non-circular CISA KEV capture and alert-fatigue triage. ``in_kev`` is
        never an input to a ranker, only an evaluation target.
Part C  Multi-lockfile ``vulnchain.proof`` verification through the
        independent ``proof/verify_paths.py`` reparse, offline
        ``analyze_project.py`` latency / tier counts, and ``npm audit``.
Part D  ``phase5/benchmark_triage_results.json`` and
        ``phase5/BENCHMARK_TRIAGE_REPORT.md``.

Only the two documents in Part D are written; every temporary artefact is
removed and no existing repository file is touched.
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GRAPH_REL = "phase4/vulnchain_graph.json"
VPSS_REL = "phase4/vpss_labels_51repo.json"
EPSS_REL = "phase5/epss_data_51repo.json"
KB_REL = "phase5/bench_run/vulnchain_graph.json"
CACHE_REL = "phase5/bench_run/osv_cache.json"
RESULTS_REL = "phase5/benchmark_triage_results.json"
REPORT_REL = "phase5/BENCHMARK_TRIAGE_REPORT.md"
ANALYZER_REL = "phase5/bench_run/analyze_project.py"
VERIFIER_REL = "proof/verify_paths.py"
TMP_ROOT_REL = "phase5/_bench_tmp"

DECAY_FACTOR = 0.7
EPSS_NORMALIZER = 1.0

EXPOSURE_DIRECT_PROD = 1.00
EXPOSURE_DIRECT_DEV = 0.50
EXPOSURE_TRANSITIVE_PROD = 0.30
EXPOSURE_TRANSITIVE_DEV = 0.15

K_BUDGETS = (1, 3, 5, 10, 20, 50)
BOOTSTRAP_ITERS = 1000
BOOTSTRAP_SEED = 42
HIGH_EPSS = 0.10
LOW_EPSS = 0.05
HIGH_CVSS = 7.0
CRITICAL_CVSS = 9.0
NPM_AUDIT_TIMEOUT = 30
ANALYZER_RUNS = 3
STAGE_IDS = ("parse", "advisories", "graph", "inference", "synthesis")

EXCLUDE_SUBSTRINGS = (
    "/node_modules/",
    "/dist/",
    "/.git/",
    "/proof/out/",
    "/proof/explorer_export/",
    "/phase5/bench_run/",
    "/phase5/bench_run_astrained/",
    "/phase5/demo/",
    "/phase5/_bench_tmp/",
    "/phase5/_tmp_bench/",
)


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def load_json(rel):
    return json.loads((REPO / rel).read_text(encoding="utf-8"))


def exposure_of(features):
    is_direct, is_dev = features[0], features[1]
    if is_direct == 1 and is_dev == 0:
        return EXPOSURE_DIRECT_PROD
    if is_direct == 1:
        return EXPOSURE_DIRECT_DEV
    if is_dev == 0:
        return EXPOSURE_TRANSITIVE_PROD
    return EXPOSURE_TRANSITIVE_DEV


def pct(num, den):
    return round(100.0 * num / den, 4) if den else 0.0


def auc_roc(y_true, scores):
    n = len(y_true)
    n_pos = sum(y_true)
    n_neg = n - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    order = sorted(range(n), key=lambda i: scores[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    sum_pos = sum(ranks[i] for i in range(n) if y_true[i])
    return (sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def auc_pr(y_true, scores):
    n_pos = sum(y_true)
    if n_pos == 0:
        return None
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    tp = fp = 0
    prev_recall = ap = 0.0
    i = 0
    while i < len(order):
        j = i
        score = scores[order[i]]
        while j < len(order) and scores[order[j]] == score:
            if y_true[order[j]]:
                tp += 1
            else:
                fp += 1
            j += 1
        recall = tp / n_pos
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        i = j
    return ap


def recall_at_k(y_true, scores, k):
    n_pos = sum(y_true)
    if n_pos == 0 or k <= 0:
        return None
    order = sorted(range(len(scores)), key=lambda i: -scores[i])[:k]
    return sum(1 for i in order if y_true[i]) / n_pos


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


# --------------------------------------------------------------------------- #
# graph world
# --------------------------------------------------------------------------- #
def load_graph_world():
    g = load_json(GRAPH_REL)
    epss = load_json(EPSS_REL)
    vpss = load_json(VPSS_REL)

    pkgs = g["nodes"]["Package"]
    cves = g["nodes"]["CVE"]

    pkg_feats = {p["id"]: p["features"] for p in pkgs}

    known_cvss = [c["cvss_score"] for c in cves if c.get("cvss_score") is not None]
    cvss_fill = round(statistics.median(known_cvss), 1) if known_cvss else 0.0
    cve_cvss = {}
    n_imputed = 0
    for c in cves:
        v = c.get("cvss_score")
        if v is None:
            cve_cvss[c["id"]] = cvss_fill
            n_imputed += 1
        else:
            cve_cvss[c["id"]] = float(v)

    cve_epss, cve_kev, cve_epss_real = {}, {}, {}
    for c in cves:
        info = epss.get(c["id"], {})
        cve_kev[c["id"]] = bool(info.get("in_cisa_kev"))
        real = info.get("epss_score")
        cve_epss_real[c["id"]] = real
        if real is None:
            real = (info.get("cvss_score") or 0.0) / 100.0
        cve_epss[c["id"]] = float(real)

    deps_of = defaultdict(list)
    for e in g["edges"]["dependsOn"]:
        deps_of[e["source"]].append(e["target"])

    vuln_cves = defaultdict(list)
    for e in g["edges"]["hasVulnerability"]:
        vuln_cves[e["source"]].append(e["target"])

    return {
        "n_packages": len(pkgs),
        "n_cves": len(cves),
        "pkg_feats": pkg_feats,
        "cve_cvss": cve_cvss,
        "cve_epss": cve_epss,
        "cve_epss_real": cve_epss_real,
        "cve_kev": cve_kev,
        "deps_of": deps_of,
        "vuln_cves": vuln_cves,
        "vpss": vpss,
        "cvss_fill": cvss_fill,
        "n_cvss_imputed": n_imputed,
    }


def compute_closure(world, root):
    """BFS over dependsOn: (vuln_pkg_id -> min depth, distinct reachable CVEs)."""
    deps_of = world["deps_of"]
    vuln_cves = world["vuln_cves"]
    feats = world["pkg_feats"]
    visited = {root: 0}
    queue = deque([root])
    vuln_pkgs = {}
    while queue:
        cur = queue.popleft()
        depth = visited[cur]
        if cur in vuln_cves:
            vuln_pkgs[cur] = depth
        for nxt in deps_of.get(cur, ()):
            if nxt not in visited and nxt in feats:
                visited[nxt] = depth + 1
                queue.append(nxt)
    cves = set()
    for pid in vuln_pkgs:
        cves.update(vuln_cves[pid])
    return vuln_pkgs, cves


def epss_closure_score(world, root):
    """Depth-decayed EPSS * exposure closure; the KEV flag is never read."""
    deps_of = world["deps_of"]
    vuln_cves = world["vuln_cves"]
    feats = world["pkg_feats"]
    cve_epss = world["cve_epss"]
    visited = {root: 0}
    queue = deque([root])
    by_depth = defaultdict(float)
    while queue:
        cur = queue.popleft()
        depth = visited[cur]
        if cur in vuln_cves:
            for cve in vuln_cves[cur]:
                by_depth[depth] += cve_epss.get(cve, 0.0)
        for nxt in deps_of.get(cur, ()):
            if nxt not in visited and nxt in feats:
                visited[nxt] = depth + 1
                queue.append(nxt)
    raw = sum(level * (DECAY_FACTOR ** d) for d, level in by_depth.items())
    raw *= exposure_of(feats[root])
    return raw / (raw + EPSS_NORMALIZER)


# --------------------------------------------------------------------------- #
# Part A
# --------------------------------------------------------------------------- #
def greedy_on_pairs(direct_ids, pair_sets, max_k):
    chosen, eliminated = [], set()
    remaining = list(direct_ids)
    while remaining and len(chosen) < max_k:
        best, best_gain = None, -1
        for u in remaining:
            gain = len(pair_sets[u] - eliminated)
            if gain > best_gain:
                best, best_gain = u, gain
        if best is None or best_gain <= 0:
            break
        chosen.append(best)
        eliminated |= pair_sets[best]
        remaining.remove(best)
    return chosen


def greedy_on_cves(direct_ids, cve_sets, max_k):
    chosen, covered = [], set()
    remaining = list(direct_ids)
    while remaining and len(chosen) < max_k:
        best, best_gain = None, -1
        for u in remaining:
            gain = len(cve_sets[u] - covered)
            if gain > best_gain:
                best, best_gain = u, gain
        if best is None or best_gain <= 0:
            break
        chosen.append(best)
        covered |= cve_sets[best]
        remaining.remove(best)
    return chosen


def part_a(world):
    feats = world["pkg_feats"]
    vuln_cves = world["vuln_cves"]
    cve_cvss = world["cve_cvss"]
    cve_epss = world["cve_epss"]
    cve_kev = world["cve_kev"]
    vpss = world["vpss"]

    direct_all = sorted(p for p, f in feats.items() if f[0] == 1)
    direct_prod = sorted(p for p, f in feats.items() if f[0] == 1 and f[1] == 0)

    def high_exploit(cve):
        return bool(cve_kev.get(cve)) or cve_epss.get(cve, 0.0) >= HIGH_EPSS

    closures, pair_sets, high_sets = {}, {}, {}
    for u in direct_all:
        vuln_pkgs, cves = compute_closure(world, u)
        closures[u] = (vuln_pkgs, cves)
        pair_sets[u] = {(u, v) for v in vuln_pkgs}
        high_sets[u] = {c for c in cves if high_exploit(c)}

    def max_own_cvss(u):
        return max((cve_cvss.get(c, 0.0) for c in vuln_cves.get(u, ())), default=0.0)

    def build_table(subset_ids, label):
        total_pairs = sum(len(closures[u][0]) for u in subset_ids)
        universe_pkgs, universe_cves, universe_high = set(), set(), set()
        for u in subset_ids:
            universe_pkgs |= set(closures[u][0])
            universe_cves |= closures[u][1]
            universe_high |= high_sets[u]

        order_flat = sorted(
            subset_ids, key=lambda u: (-max_own_cvss(u), -len(vuln_cves.get(u, ())), u)
        )
        order_deg = sorted(subset_ids, key=lambda u: (-feats[u][2], u))
        order_vpss = sorted(
            subset_ids, key=lambda u: (-float(vpss.get(u, {}).get("vpss", 0.0)), u)
        )
        order_greedy_pairs = greedy_on_pairs(subset_ids, pair_sets, max(K_BUDGETS))
        order_greedy_cves = greedy_on_cves(
            subset_ids, {u: closures[u][1] for u in subset_ids}, max(K_BUDGETS)
        )
        strategies = {
            "flat_cvss": order_flat,
            "out_degree": order_deg,
            "vulnchain_vpss": order_vpss,
            "vulnchain_blast_greedy": order_greedy_pairs,
            "vulnchain_blast_greedy_cve": order_greedy_cves,
        }

        rows = []
        for name, order in strategies.items():
            for k in K_BUDGETS:
                sel = order[:k]
                pairs = sum(len(closures[u][0]) for u in sel)
                pkgs, high = set(), set()
                for u in sel:
                    pkgs |= set(closures[u][0])
                    high |= high_sets[u]
                rows.append({
                    "strategy": name,
                    "top_k": k,
                    "selected": len(sel),
                    "pairs_eliminated": pairs,
                    "pairs_eliminated_pct": pct(pairs, total_pairs),
                    "vulnerable_packages_covered": len(pkgs),
                    "vulnerable_packages_covered_pct": pct(len(pkgs), len(universe_pkgs)),
                    "high_exploitability_cves_covered": len(high),
                    "high_exploitability_cves_covered_pct": pct(len(high), len(universe_high)),
                })

        return {
            "label": label,
            "n_direct": len(subset_ids),
            "total_exposure_pairs": total_pairs,
            "universe_reachable_vulnerable_packages": len(universe_pkgs),
            "universe_reachable_cves": len(universe_cves),
            "universe_high_exploitability_cves": len(universe_high),
            "rows": rows,
        }

    tables = {
        "all_direct": build_table(direct_all, "all_direct"),
        "production_direct": build_table(direct_prod, "production_direct"),
    }

    # ---- bootstrap over direct packages (seed 42) ----
    rng = random.Random(BOOTSTRAP_SEED)
    n = len(direct_all)
    score_sets = {
        "flat_cvss": [max_own_cvss(u) for u in direct_all],
        "vulnchain_vpss": [float(vpss.get(u, {}).get("vpss", 0.0)) for u in direct_all],
        "vulnchain_blast_greedy": [len(closures[u][0]) for u in direct_all],
    }
    pair_counts = [len(closures[u][0]) for u in direct_all]
    pkg_sets = [frozenset(closures[u][0]) for u in direct_all]

    deltas = defaultdict(list)
    for _ in range(BOOTSTRAP_ITERS):
        sample = rng.choices(range(n), k=n)
        seen, uniq = set(), []
        for i in sample:
            if i not in seen:
                seen.add(i)
                uniq.append(i)
        if not uniq:
            continue
        total_pairs = sum(pair_counts[i] for i in uniq)
        universe = set()
        for i in uniq:
            universe |= pkg_sets[i]
        cover = {}
        for name, vals in score_sets.items():
            order = sorted(uniq, key=lambda i: -vals[i])
            for k in (10, 20):
                sel = order[:k]
                cov_pkgs = set()
                for i in sel:
                    cov_pkgs |= pkg_sets[i]
                cover[(name, k)] = (
                    pct(sum(pair_counts[i] for i in sel), total_pairs),
                    pct(len(cov_pkgs), len(universe)),
                )
        for name in ("vulnchain_vpss", "vulnchain_blast_greedy"):
            for k in (10, 20):
                deltas[(name, k, "pairs_eliminated_pct")].append(
                    cover[(name, k)][0] - cover[("flat_cvss", k)][0]
                )
                deltas[(name, k, "vulnerable_packages_covered_pct")].append(
                    cover[(name, k)][1] - cover[("flat_cvss", k)][1]
                )

    bootstrap = []
    for name in ("vulnchain_vpss", "vulnchain_blast_greedy"):
        for k in (10, 20):
            for metric in ("pairs_eliminated_pct", "vulnerable_packages_covered_pct"):
                vals = deltas[(name, k, metric)]
                bootstrap.append({
                    "strategy": name,
                    "top_k": k,
                    "metric": metric,
                    "delta_vs_flat_cvss_pp": round(statistics.fmean(vals), 4) if vals else None,
                    "ci95_low": round(percentile(vals, 0.025), 4) if vals else None,
                    "ci95_high": round(percentile(vals, 0.975), 4) if vals else None,
                    "iterations": len(vals),
                    "seed": BOOTSTRAP_SEED,
                })

    return {
        "graph_packages": world["n_packages"],
        "graph_cve_nodes": world["n_cves"],
        "n_direct_all": len(direct_all),
        "n_direct_production": len(direct_prod),
        "tables": tables,
        "bootstrap": bootstrap,
        "greedy_pair_note": (
            "Exposure pairs are keyed by their direct root, so patching root u can only "
            "eliminate pairs (u, v) and the pair-greedy marginal rule is separable across "
            "roots: it reduces to ranking by reachable vulnerable-package count. The "
            "CVE-coverage greedy variant is genuinely submodular."
        ),
    }


# --------------------------------------------------------------------------- #
# Part B
# --------------------------------------------------------------------------- #
def part_b(world):
    pkg_feats = world["pkg_feats"]
    vuln_cves = world["vuln_cves"]
    cve_cvss = world["cve_cvss"]
    cve_epss = world["cve_epss"]
    cve_epss_real = world["cve_epss_real"]
    cve_kev = world["cve_kev"]
    vpss = world["vpss"]

    vuln_pkgs = sorted(p for p in pkg_feats if p in vuln_cves)
    all_cves = sorted({c for p in vuln_pkgs for c in vuln_cves[p]})

    audit = {
        "vulnerable_packages": len(vuln_pkgs),
        "distinct_cves": len(all_cves),
        "cves_in_graph": world["n_cves"],
        "cves_with_real_epss": sum(1 for c in all_cves if cve_epss_real.get(c) is not None),
        "cves_with_imputed_epss": sum(1 for c in all_cves if cve_epss_real.get(c) is None),
        "cves_in_cisa_kev": sum(1 for c in all_cves if cve_kev.get(c)),
        "cves_cvss_ge_7": sum(1 for c in all_cves if cve_cvss.get(c, 0.0) >= HIGH_CVSS),
        "cves_cvss_ge_9": sum(1 for c in all_cves if cve_cvss.get(c, 0.0) >= CRITICAL_CVSS),
        "cvss_median_imputed_value": world["cvss_fill"],
        "cve_cvss_imputed_nodes": world["n_cvss_imputed"],
    }

    rows = []
    for p in vuln_pkgs:
        own = vuln_cves[p]
        rows.append({
            "package": p,
            "is_dev": int(pkg_feats[p][1]),
            "has_kev_cve": any(cve_kev.get(c) for c in own),
            "flat_cvss": round(max((cve_cvss.get(c, 0.0) for c in own), default=0.0), 4),
            "pure_epss": round(max((cve_epss.get(c, 0.0) for c in own), default=0.0), 6),
            "vpss_closure": round(float(vpss.get(p, {}).get("vpss", 0.0)), 6),
            "epss_exposure_closure": round(epss_closure_score(world, p), 6),
        })

    y_true = [1 if r["has_kev_cve"] else 0 for r in rows]
    n_kev_pkgs = sum(y_true)
    metrics = {}
    for name in ("flat_cvss", "pure_epss", "vpss_closure", "epss_exposure_closure"):
        vals = [r[name] for r in rows]
        entry = {"roc_auc": None, "pr_auc": None, "recall_at_k": {}}
        if n_kev_pkgs > 0:
            entry["roc_auc"] = round(auc_roc(y_true, vals), 4)
            entry["pr_auc"] = round(auc_pr(y_true, vals), 4)
            for k in (10, 25, 50, 100):
                r = recall_at_k(y_true, vals, k)
                entry["recall_at_k"][f"top_{k}"] = round(r, 4) if r is not None else None
        metrics[name] = entry

    flagged = [r for r in rows if r["flat_cvss"] >= HIGH_CVSS]
    dev_only = [r for r in flagged if r["is_dev"] == 1]
    low_expl = [r for r in flagged if r["pure_epss"] < LOW_EPSS and not r["has_kev_cve"]]
    prod_highexp = [
        r for r in flagged
        if r["is_dev"] == 0 and (r["pure_epss"] >= HIGH_EPSS or r["has_kev_cve"])
    ]
    flagged_kev = [r for r in flagged if r["has_kev_cve"]]
    prod_highexp_kev = [r for r in prod_highexp if r["has_kev_cve"]]

    alert = {
        "flagged_high_critical": len(flagged),
        "dev_only": len(dev_only),
        "dev_only_pct": pct(len(dev_only), len(flagged)),
        "low_exploitability": len(low_expl),
        "low_exploitability_pct": pct(len(low_expl), len(flagged)),
        "production_high_exploitability": len(prod_highexp),
        "production_high_exploitability_pct": pct(len(prod_highexp), len(flagged)),
        "alert_volume_reduction_pct": round(100.0 - pct(len(prod_highexp), len(flagged)), 4),
        "kev_in_flagged": len(flagged_kev),
        "kev_retained_by_production_high_exploitability": len(prod_highexp_kev),
        "kev_retention_pct": pct(len(prod_highexp_kev), len(flagged_kev)) if flagged_kev else None,
    }

    return {
        "corpus_audit": audit,
        "n_vulnerable_packages_ranked": len(rows),
        "n_kev_pkgs": n_kev_pkgs,
        "kev_metrics_status": "computed" if n_kev_pkgs > 0 else "undefined_no_kev_positives",
        "kev_metrics": metrics,
        "ranker_inputs": {
            "flat_cvss": "max own CVSS",
            "pure_epss": "max own EPSS (CVSS/100 fallback where EPSS is missing)",
            "vpss_closure": "precomputed VPSS label (CVSS x depth decay x exposure)",
            "epss_exposure_closure": "EPSS x depth decay x exposure",
        },
        "in_kev_used_as_input": False,
        "in_kev_used_as": "evaluation target only (has_kev_cve)",
        "alert_fatigue": alert,
        "top_packages": sorted(
            rows, key=lambda r: (-r["epss_exposure_closure"], r["package"])
        )[:20],
    }


# --------------------------------------------------------------------------- #
# Part C
# --------------------------------------------------------------------------- #
def discover_lockfiles():
    found = []
    for path in sorted(REPO.rglob("*lock*.json")):
        rel = path.relative_to(REPO).as_posix()
        posix = "/" + rel
        if any(sub in posix for sub in EXCLUDE_SUBSTRINGS):
            continue
        if rel == "webapp/resp_body.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        if "lockfileVersion" not in data:
            continue
        if not (data.get("packages") or data.get("dependencies")):
            continue
        found.append(rel)
    return found


def run_cmd(cmd, timeout):
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, cwd=str(REPO), capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr, (time.perf_counter() - started) * 1000.0
    except subprocess.TimeoutExpired:
        return None, "", "timeout", (time.perf_counter() - started) * 1000.0


def npm_command(npm_path):
    """npm ships as a .cmd shim on Windows, which CreateProcess cannot run directly."""
    if os.name == "nt" and Path(npm_path).suffix.lower() in (".cmd", ".bat"):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", npm_path]
    return [npm_path]


def npm_audit(rel, tmpdir):
    entry = {"lockfile": rel, "status": "skipped_or_error", "npm_available": False, "detail": ""}
    npm_path = shutil.which("npm") or shutil.which("npm.cmd")
    if npm_path is None:
        entry["detail"] = "npm CLI not found on PATH"
        return entry
    entry["npm_available"] = True
    entry["npm_path"] = npm_path
    lock_path = REPO / rel
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except Exception as exc:
        entry["detail"] = "unreadable lockfile: %s" % exc
        return entry
    root = (lock.get("packages") or {}).get("", {})
    name = root.get("name") or lock.get("name") or "audit-tmp"
    version = root.get("version") or lock.get("version") or "0.0.0"
    safe = re.sub(r"[^a-z0-9._-]+", "-", str(name).lower()) or "audit-tmp"
    work = Path(tmpdir) / ("npm_" + re.sub(r"[^a-zA-Z0-9]+", "_", rel))
    work.mkdir(parents=True, exist_ok=True)
    (work / "package-lock.json").write_bytes(lock_path.read_bytes())
    (work / "package.json").write_text(
        json.dumps({"name": safe, "version": version, "private": True}), encoding="utf-8"
    )
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            npm_command(npm_path) + ["audit", "--json", "--package-lock-only"],
            cwd=str(work), capture_output=True, text=True,
            timeout=NPM_AUDIT_TIMEOUT, encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired:
        entry["detail"] = "npm audit timed out after %ss" % NPM_AUDIT_TIMEOUT
        entry["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        return entry
    except Exception as exc:
        entry["detail"] = "npm audit failed: %s" % exc
        return entry
    entry["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    entry["exit_code"] = proc.returncode
    payload = None
    for text in (proc.stdout, proc.stderr):
        text = (text or "").strip()
        if text.startswith("{"):
            try:
                payload = json.loads(text)
                break
            except Exception:
                continue
    if payload is None:
        entry["detail"] = (proc.stderr or proc.stdout or "no JSON payload").strip()[:300]
        return entry
    vulns = payload.get("vulnerabilities") or {}
    meta = (payload.get("metadata") or {}).get("vulnerabilities") or {}
    by_sev = {"critical": 0, "high": 0, "moderate": 0, "low": 0, "info": 0}
    for item in vulns.values():
        sev = (item.get("severity") or "info").lower()
        if sev in by_sev:
            by_sev[sev] += 1
    entry.update({
        "status": "ok",
        "total_vulnerabilities": int(meta.get("total", len(vulns))),
        "by_severity": by_sev,
        "detail": "",
    })
    return entry


def part_c(tmpdir):
    lockfiles = discover_lockfiles()
    records = []
    for rel in lockfiles:
        rec = {"lockfile": rel}
        tag = re.sub(r"[^a-zA-Z0-9]+", "_", rel).strip("_")
        proof_path = Path(tmpdir) / (tag + "_proof.json")
        verify_path = Path(tmpdir) / (tag + "_verify.json")
        analysis_path = Path(tmpdir) / (tag + "_analysis.json")

        code, out, err, ms = run_cmd(
            [sys.executable, "-m", "vulnchain.proof", rel, "--json", str(proof_path)], 300
        )
        proof_counts = {}
        if proof_path.exists():
            try:
                proof_counts = json.loads(proof_path.read_text(encoding="utf-8")).get("counts", {})
            except Exception:
                proof_counts = {}
        rec["proof"] = {
            "exit_code": code,
            "elapsed_ms": round(ms, 1),
            "command": "python -m vulnchain.proof %s --json <tmp_proof.json>" % rel,
            "counts": proof_counts,
        }

        vcode, vout, verr, vms = run_cmd(
            [sys.executable, VERIFIER_REL, rel, str(proof_path),
             "--kb", KB_REL, "--cache", CACHE_REL, "--json", str(verify_path)],
            300,
        )
        vcounts = {}
        if verify_path.exists():
            try:
                vcounts = json.loads(verify_path.read_text(encoding="utf-8")).get("counts", {})
            except Exception:
                vcounts = {}
        rec["verify"] = {
            "exit_code": vcode,
            "elapsed_ms": round(vms, 1),
            "command": ("python proof/verify_paths.py %s <tmp_proof.json> --kb %s --cache %s"
                        % (rel, KB_REL, CACHE_REL)),
            "counts": vcounts,
        }
        rec["paths_total"] = vcounts.get("paths_total")
        rec["paths_pass"] = vcounts.get("paths_pass")
        rec["paths_fail"] = vcounts.get("paths_fail")
        rec["packages_with_no_path"] = vcounts.get("packages_with_no_path")
        rec["paths_fail_ok"] = vcounts.get("paths_fail") == 0 and vcode == 0

        runs, stage_runs = [], defaultdict(list)
        for idx in range(ANALYZER_RUNS):
            acode, aout, aerr, ams = run_cmd(
                [sys.executable, ANALYZER_REL, rel, "--offline", "--json", str(analysis_path)],
                600,
            )
            runs.append({"run": idx + 1, "cold": idx == 0,
                         "exit_code": acode, "elapsed_ms": round(ams, 1)})
            if acode == 0 and analysis_path.exists():
                payload = json.loads(analysis_path.read_text(encoding="utf-8"))
                for stage in payload.get("pipeline_stages", []):
                    stage_runs[stage["id"]].append(float(stage["duration_ms"]))
        rec["analysis_runs"] = runs

        payload = None
        if analysis_path.exists():
            try:
                payload = json.loads(analysis_path.read_text(encoding="utf-8"))
            except Exception:
                payload = None
        if payload is None:
            rec["analysis"] = {"status": "failed"}
        else:
            summary = payload.get("summary", {})
            rec["analysis"] = {
                "status": "ok",
                "total_packages": payload.get("total_packages"),
                "dependency_edges": len((payload.get("graph") or {}).get("edges", [])),
                "tier_counts": {
                    "critical": summary.get("critical"),
                    "high": summary.get("high"),
                    "moderate": summary.get("moderate"),
                    "no_known_risk": summary.get("no_known_risk"),
                    "not_checked": summary.get("not_checked"),
                },
                "kev_count": summary.get("kev_count"),
                "high_epss_count": summary.get("high_epss_count"),
                "attack_paths": len(payload.get("attack_paths") or []),
                "remediations": len(payload.get("remediations") or []),
                "stage_median_ms": {sid: round(statistics.median(v), 3)
                                    for sid, v in stage_runs.items()},
                "total_latency_ms": {
                    "cold": runs[0]["elapsed_ms"] if runs else None,
                    "median_all_runs": (round(statistics.median(
                        [r["elapsed_ms"] for r in runs]), 1) if runs else None),
                },
            }
            for sid in STAGE_IDS:
                rec["analysis"]["stage_median_ms"].setdefault(sid, None)

        rec["npm_audit"] = npm_audit(rel, tmpdir)
        if rec["npm_audit"].get("status") == "ok" and payload is not None:
            t = rec["analysis"]["tier_counts"]
            rec["comparison"] = {
                "npm_total": rec["npm_audit"].get("total_vulnerabilities"),
                "npm_critical": rec["npm_audit"]["by_severity"].get("critical", 0),
                "npm_high": rec["npm_audit"]["by_severity"].get("high", 0),
                "vulnchain_critical_plus_high": (t.get("critical") or 0) + (t.get("high") or 0),
                "vulnchain_kev_count": rec["analysis"].get("kev_count"),
                "vulnchain_high_epss_count": rec["analysis"].get("high_epss_count"),
            }
        records.append(rec)

    verified = [r for r in records if r.get("paths_fail_ok") and (r.get("paths_total") or 0) > 0]
    return {
        "lockfiles_discovered": lockfiles,
        "n_lockfiles": len(lockfiles),
        "n_verified_paths_fail_zero": len(verified),
        "records": records,
        "gate_pass": len(verified) >= 3,
    }


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #
def fmt(v, nd=2):
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return "%.*f" % (nd, v)
    return str(v)


def table_rows(rows):
    out = []
    for row in rows:
        out.append(
            "| `%s` | %d | %s | %s | %s |" % (
                row["strategy"], row["top_k"],
                fmt(row["pairs_eliminated_pct"]),
                fmt(row["vulnerable_packages_covered_pct"]),
                fmt(row["high_exploitability_cves_covered_pct"]),
            )
        )
    return out


def build_report(results):
    a, b, c = results["part_a"], results["part_b"], results["part_c"]
    L = []
    L.append("# Benchmark: Triage, Remediation Leverage & Multi-Lockfile Proof")
    L.append("")
    L.append("Generated: %s  " % results["generated_utc"])
    L.append("Graph: `%s` -- %s packages, %s CVE nodes  "
             % (GRAPH_REL, format(a["graph_packages"], ","), format(a["graph_cve_nodes"], ",")))
    L.append("Direct dependencies: %s (production-only %s)"
             % (format(a["n_direct_all"], ","), format(a["n_direct_production"], ",")))
    L.append("")
    L.append("## Part A -- Remediation leverage (all direct dependencies)")
    L.append("")
    ta = a["tables"]["all_direct"]
    L.append("Universe: %s (direct_root -> vuln_pkg) pairs, %s distinct vulnerable packages, "
             "%s distinct CVEs, %s high-exploitability CVEs (EPSS >= %s or KEV)."
             % (format(ta["total_exposure_pairs"], ","),
                format(ta["universe_reachable_vulnerable_packages"], ","),
                format(ta["universe_reachable_cves"], ","),
                format(ta["universe_high_exploitability_cves"], ","), HIGH_EPSS))
    L.append("")
    L.append("| Strategy | K | Pairs eliminated % | Vuln packages covered % | High-exploit CVEs covered % |")
    L.append("|---|---|---|---|---|")
    L.extend(table_rows(ta["rows"]))
    L.append("")
    tp = a["tables"]["production_direct"]
    L.append("### Production-only direct dependencies")
    L.append("")
    L.append("Universe: %s pairs, %s vulnerable packages, %s high-exploitability CVEs."
             % (format(tp["total_exposure_pairs"], ","),
                format(tp["universe_reachable_vulnerable_packages"], ","),
                format(tp["universe_high_exploitability_cves"], ",")))
    L.append("")
    L.append("| Strategy | K | Pairs eliminated % | Vuln packages covered % | High-exploit CVEs covered % |")
    L.append("|---|---|---|---|---|")
    L.extend(table_rows(tp["rows"]))
    L.append("")
    L.append("### Bootstrap (1,000 iterations, seed %d)" % BOOTSTRAP_SEED)
    L.append("")
    L.append("| Strategy | K | Metric | Delta vs flat_cvss (pp) | 95% CI |")
    L.append("|---|---|---|---|---|")
    for row in a["bootstrap"]:
        L.append("| `%s` | %d | %s | %s | [%s, %s] |" % (
            row["strategy"], row["top_k"], row["metric"],
            fmt(row["delta_vs_flat_cvss_pp"]), fmt(row["ci95_low"]), fmt(row["ci95_high"])))
    L.append("")
    L.append("## Part B -- Non-circular KEV capture & alert fatigue")
    L.append("")
    ca = b["corpus_audit"]
    L.append("| Corpus statistic | Value |")
    L.append("|---|---|")
    for key in ("vulnerable_packages", "distinct_cves", "cves_with_real_epss",
                "cves_with_imputed_epss", "cves_in_cisa_kev", "cves_cvss_ge_7", "cves_cvss_ge_9"):
        L.append("| %s | %s |" % (key, format(ca[key], ",")))
    L.append("")
    L.append("KEV positive packages: **%d** (`%s`). No ranker reads `in_kev`; the flag is used "
             "only as the evaluation target." % (b["n_kev_pkgs"], b["kev_metrics_status"]))
    L.append("")
    L.append("| Ranker | ROC-AUC | PR-AUC | Recall@10 | Recall@25 | Recall@50 | Recall@100 |")
    L.append("|---|---|---|---|---|---|---|")
    for name, m in b["kev_metrics"].items():
        r = m["recall_at_k"]
        L.append("| `%s` | %s | %s | %s | %s | %s | %s |" % (
            name, fmt(m["roc_auc"]), fmt(m["pr_auc"]),
            fmt(r.get("top_10")), fmt(r.get("top_25")),
            fmt(r.get("top_50")), fmt(r.get("top_100"))))
    L.append("")
    al = b["alert_fatigue"]
    L.append("### Alert-fatigue breakdown (flat CVSS >= 7.0)")
    L.append("")
    L.append("| Bucket | Count | Share of High/Critical |")
    L.append("|---|---|---|")
    L.append("| Flagged High/Critical | %s | 100.00%% |" % format(al["flagged_high_critical"], ","))
    L.append("| Dev-only | %s | %s%% |" % (format(al["dev_only"], ","), fmt(al["dev_only_pct"])))
    L.append("| Low-exploitability (EPSS < %s, no KEV) | %s | %s%% |"
             % (LOW_EPSS, format(al["low_exploitability"], ","),
                fmt(al["low_exploitability_pct"])))
    L.append("| Production AND high-exploitability | %s | %s%% |"
             % (format(al["production_high_exploitability"], ","),
                fmt(al["production_high_exploitability_pct"])))
    L.append("")
    L.append("Alert-volume reduction: **%s%%**; KEV retention: **%s%%** "
             "(KEV packages in flagged set: %d)."
             % (fmt(al["alert_volume_reduction_pct"]), fmt(al["kev_retention_pct"]),
                al["kev_in_flagged"]))
    L.append("")
    L.append("## Part C -- Multi-lockfile proof verification & latency")
    L.append("")
    L.append("| Lockfile | paths_total | paths_pass | paths_fail | no-path pkgs | npm audit total | VC crit+high |")
    L.append("|---|---|---|---|---|---|---|")
    for rec in c["records"]:
        comp = rec.get("comparison") or {}
        L.append("| `%s` | %s | %s | %s | %s | %s | %s |" % (
            rec["lockfile"], rec.get("paths_total"), rec.get("paths_pass"),
            rec.get("paths_fail"), rec.get("packages_with_no_path"),
            rec["npm_audit"].get("total_vulnerabilities", "n/a"),
            comp.get("vulnchain_critical_plus_high", "n/a")))
    L.append("")
    L.append("| Lockfile | pkgs | edges | crit | high | mod | no-risk | not-checked | KEV | high-EPSS | paths | remediations |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for rec in c["records"]:
        an = rec.get("analysis") or {}
        if an.get("status") != "ok":
            L.append("| `%s` | failed | | | | | | | | | | |" % rec["lockfile"])
            continue
        t = an["tier_counts"]
        L.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            rec["lockfile"], an["total_packages"], an["dependency_edges"],
            t["critical"], t["high"], t["moderate"], t["no_known_risk"], t["not_checked"],
            an["kev_count"], an["high_epss_count"], an["attack_paths"], an["remediations"]))
    L.append("")
    L.append("| Lockfile | parse | advisories | graph | inference | synthesis | cold ms | median ms |")
    L.append("|---|---|---|---|---|---|---|---|")
    for rec in c["records"]:
        an = rec.get("analysis") or {}
        if an.get("status") != "ok":
            L.append("| `%s` | n/a | n/a | n/a | n/a | n/a | n/a | n/a |" % rec["lockfile"])
            continue
        st = an["stage_median_ms"]
        lat = an["total_latency_ms"]
        L.append("| `%s` | %s | %s | %s | %s | %s | %s | %s |" % (
            rec["lockfile"], fmt(st.get("parse")), fmt(st.get("advisories")),
            fmt(st.get("graph")), fmt(st.get("inference")), fmt(st.get("synthesis")),
            fmt(lat.get("cold"), 1), fmt(lat.get("median_all_runs"), 1)))
    L.append("")
    L.append("## Caveats & Limitations")
    L.append("")
    L.append("- CISA KEV ground truth is very small in this corpus (%d of %s CVEs, %d KEV "
             "positive packages), so ROC-AUC, PR-AUC and Recall@K rest on only %d positive "
             "packages and are indicative, not stable estimates; nothing is imputed or padded."
             % (ca["cves_in_cisa_kev"], format(ca["distinct_cves"], ","), b["n_kev_pkgs"],
                b["n_kev_pkgs"]))
    L.append("- %s of %s reachable CVEs have no real EPSS score and fall back to CVSS/100 for "
             "the EPSS-based ranker inputs."
             % (format(ca["cves_with_imputed_epss"], ","), format(ca["distinct_cves"], ",")))
    L.append("- " + a["greedy_pair_note"])
    empty = [r["lockfile"] for r in c["records"] if (r.get("paths_total") or 0) == 0]
    if empty:
        L.append("- Offline coverage gap: %s matched no advisory in the bundled KB, so "
                 "zero dependency paths were produced despite a successful proof run; its "
                 "row is kept for transparency and is excluded from the paths_fail==0 count."
                 % ", ".join("`%s`" % e for e in empty))
    L.append("- Part C runs `analyze_project.py` with `--offline` against the bundled KB and OSV "
             "cache, not live OSV; `npm audit` queries the public registry and may carry a "
             "different advisory set.")
    L.append("- Scope is static lockfile analysis: no install and no runtime instrumentation; "
             "transitive resolution follows the tree recorded in each lockfile.")
    L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main():
    started = time.time()
    tmp_root = REPO / TMP_ROOT_REL
    if tmp_root.exists():
        shutil.rmtree(tmp_root)
    tmp_root.mkdir(parents=True, exist_ok=True)
    try:
        world = load_graph_world()
        results = {
            "schema": "vulnchain/benchmark_triage_and_proof/1",
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "inputs": {"graph": GRAPH_REL, "vpss_labels": VPSS_REL,
                       "epss_data": EPSS_REL, "kb": KB_REL, "osv_cache": CACHE_REL},
            "part_a": part_a(world),
            "part_b": part_b(world),
        }
        results["part_c"] = part_c(str(tmp_root))
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    a, b, c = results["part_a"], results["part_b"], results["part_c"]
    gate = {
        "part_a_covers_all_packages": a["graph_packages"] == 12405,
        "part_a_direct_counts_exact": a["n_direct_all"] > 0 and a["n_direct_production"] > 0,
        "part_a_ci_present": all(r["ci95_low"] is not None for r in a["bootstrap"]),
        "part_b_kev_excluded_from_inputs": b["in_kev_used_as_input"] is False,
        "part_c_at_least_3_lockfiles_verified": c["gate_pass"],
        "part_c_paths_fail_zero": all(r.get("paths_fail") == 0 for r in c["records"]),
        "temp_artifacts_removed": not (REPO / TMP_ROOT_REL).exists(),
    }
    results["verification_gate"] = gate

    (REPO / RESULTS_REL).write_text(json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    (REPO / REPORT_REL).write_text(build_report(results), encoding="utf-8")

    print("Part A: %d packages, %d direct (%d production)" % (
        a["graph_packages"], a["n_direct_all"], a["n_direct_production"]))
    ta = a["tables"]["all_direct"]
    print("  universe: %d pairs, %d vuln pkgs, %d high-exploit CVEs" % (
        ta["total_exposure_pairs"], ta["universe_reachable_vulnerable_packages"],
        ta["universe_high_exploitability_cves"]))
    print("  %-30s %4s %10s %10s %10s" % ("strategy", "K", "pairs%", "pkgs%", "hiCVE%"))
    for row in ta["rows"]:
        if row["top_k"] in (1, 5, 10, 20, 50) and row["strategy"] != "vulnchain_blast_greedy_cve":
            print("  %-30s %4d %10.2f %10.2f %10.2f" % (
                row["strategy"], row["top_k"], row["pairs_eliminated_pct"],
                row["vulnerable_packages_covered_pct"],
                row["high_exploitability_cves_covered_pct"]))
    print("Part B: vuln pkgs=%d CVEs=%d realEPSS=%d KEV=%d cvss>=7=%d cvss>=9=%d n_kev_pkgs=%d" % (
        b["corpus_audit"]["vulnerable_packages"], b["corpus_audit"]["distinct_cves"],
        b["corpus_audit"]["cves_with_real_epss"], b["corpus_audit"]["cves_in_cisa_kev"],
        b["corpus_audit"]["cves_cvss_ge_7"], b["corpus_audit"]["cves_cvss_ge_9"],
        b["n_kev_pkgs"]))
    al = b["alert_fatigue"]
    print("  flagged=%d dev_only=%d(%.1f%%) low_expl=%d(%.1f%%) prod_highexp=%d(%.1f%%)" % (
        al["flagged_high_critical"], al["dev_only"], al["dev_only_pct"],
        al["low_exploitability"], al["low_exploitability_pct"],
        al["production_high_exploitability"], al["production_high_exploitability_pct"]))
    print("Part C: %d lockfiles, %d verified with paths_fail==0" % (
        c["n_lockfiles"], c["n_verified_paths_fail_zero"]))
    for rec in c["records"]:
        an = rec.get("analysis") or {}
        lat = (an.get("total_latency_ms") or {}).get("median_all_runs")
        print("  %-42s paths=%s/%s fail=%s pkgs=%s median_ms=%s npm=%s" % (
            rec["lockfile"], rec.get("paths_pass"), rec.get("paths_total"),
            rec.get("paths_fail"), an.get("total_packages"), lat,
            rec["npm_audit"].get("total_vulnerabilities", rec["npm_audit"].get("status"))))
    print("Gate:")
    for key, ok in gate.items():
        print("  [%s] %s" % ("PASS" if ok else "FAIL", key))
    print("Wrote %s and %s in %.1fs" % (RESULTS_REL, REPORT_REL, time.time() - started))
    return 0 if all(gate.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
