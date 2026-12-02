"""Build paper/VulnChain_IEEE_Paper.docx — IEEE conference-format research paper.

Every number is copied verbatim from the committed sources listed in
paper_notes/claims_ledger.md and paper_notes/paper_tables.md (both generated
from git-tracked files). Run from the repo root:

    ./venv/Scripts/python.exe paper/make_paper_docx.py
"""

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION_START
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

OUT = Path(__file__).with_name("VulnChain_IEEE_Paper.docx")

doc = Document()

# ---------------------------------------------------------------- page setup
sec = doc.sections[0]
sec.page_width, sec.page_height = Inches(8.5), Inches(11)
for attr in ("left_margin", "right_margin"):
    setattr(sec, attr, Inches(0.75))
sec.top_margin, sec.bottom_margin = Inches(0.75), Inches(1.0)

normal = doc.styles["Normal"]
normal.font.name = "Times New Roman"
normal.font.size = Pt(10)
normal.paragraph_format.space_after = Pt(2)


def set_cols(section, num):
    cols = section._sectPr.find(qn("w:cols"))
    if cols is None:
        cols = OxmlElement("w:cols")
        section._sectPr.append(cols)
    cols.set(qn("w:num"), str(num))
    cols.set(qn("w:space"), "432")


def para(text="", *, size=10, bold=False, italic=False, align=None,
         small_caps=False, space_after=2, indent=None):
    p = doc.add_paragraph()
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(space_after)
    if indent is not None:
        p.paragraph_format.left_indent = Inches(indent)
    if text:
        r = p.add_run(text)
        r.font.size = Pt(size)
        r.bold, r.italic = bold, italic
        r.font.small_caps = small_caps
    return p


def runs_para(parts, *, align=None, size=10, space_after=2, indent=None):
    """parts: list of (text, {bold, italic, sup, sc}) tuples."""
    p = doc.add_paragraph()
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(space_after)
    if indent is not None:
        p.paragraph_format.left_indent = Inches(indent)
    for text, fmt in parts:
        r = p.add_run(text)
        r.font.size = Pt(fmt.get("size", size))
        r.bold = fmt.get("bold", False)
        r.italic = fmt.get("italic", False)
        r.font.small_caps = fmt.get("sc", False)
        if fmt.get("sup"):
            r.font.superscript = True
    return p


def heading(text):
    para(text, size=10, small_caps=True, align=WD_ALIGN_PARAGRAPH.CENTER,
         space_after=3)


def subheading(text):
    para(text, size=10, italic=True, space_after=3)


def body(text, first=False):
    p = para(text, space_after=2)
    if not first:
        p.paragraph_format.first_line_indent = Inches(0.2)
    return p


def table_caption(label, title):
    para(label, size=8, small_caps=True, align=WD_ALIGN_PARAGRAPH.CENTER,
         space_after=0)
    para(title, size=8, small_caps=True, align=WD_ALIGN_PARAGRAPH.CENTER,
         space_after=3)


def add_table(header, rows, widths=None):
    t = doc.add_table(rows=1 + len(rows), cols=len(header))
    t.style = "Table Grid"
    t.autofit = True
    for j, h in enumerate(header):
        cell = t.rows[0].cells[j]
        cell.text = ""
        r = cell.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(8)
        cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            cell = t.rows[i].cells[j]
            cell.text = ""
            r = cell.paragraphs[0].add_run(str(val))
            r.font.size = Pt(8)
            if j > 0:
                cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    para("", space_after=4)
    return t


def wide_table(header, rows, label, title):
    """Full-width table: break to one column, insert, return to two."""
    s1 = doc.add_section(WD_SECTION_START.CONTINUOUS)
    set_cols(s1, 1)
    table_caption(label, title)
    add_table(header, rows)
    s2 = doc.add_section(WD_SECTION_START.CONTINUOUS)
    set_cols(s2, 2)


def eq(parts, number):
    """Display equation: centered content, right-aligned '(n)' via tab."""
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.tab_stops.add_tab_stop(Inches(6.9),
                                              WD_ALIGN_PARAGRAPH.RIGHT)
    for text, fmt in parts:
        r = p.add_run(text)
        r.font.size = Pt(10)
        r.italic = fmt.get("italic", False)
        if fmt.get("sup"):
            r.font.superscript = True
    r = p.add_run(f"\t({number})")
    r.font.size = Pt(10)
    return p


def cite(mark):
    return runs_para([(mark, {})], size=9, space_after=1)


# ------------------------------------------------------------ title block
para("VulnChain: Audited Weak Supervision and Heterogeneous Graph Attention "
     "for Software Supply-Chain Vulnerability Propagation",
     size=17, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=8)
para("[Author Name], [Co-author Name]", size=11,
     align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)
para("[Department, Institution], [City, Country] — [author@example.edu]",
     size=11, italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=10)

# ------------------------------------------------- abstract (single column)
s_abs = doc.add_section(WD_SECTION_START.CONTINUOUS)
set_cols(s_abs, 1)
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(4)
r = p.add_run("Abstract—")
r.bold = r.italic = True
r.font.size = Pt(9)
r = p.add_run(
    "Transitive dependencies dominate modern software supply chains, yet "
    "mainstream scanners emit binary alerts that ignore propagation topology, "
    "maintainer signals, and un-rated advisories. VulnChain models a "
    "lockfile-derived dependency universe as a heterogeneous graph of "
    "packages, CVE advisories, and authors, and trains VulnGAT, a "
    "three-layer heterogeneous graph attention network, to regress a "
    "continuous package risk score under weak supervision from a "
    "depth-decayed Vulnerability Propagation Scoring System (VPSS). The "
    "paper's central contribution is methodological: a pre-registered, "
    "leak-audited evaluation protocol under which every headline number is "
    "either gated or explicitly withdrawn. On a 51-repository npm graph "
    "(12,405 packages, 60,789 dependsOn edges), a rank-fusion candidate "
    "beats its strongest audited comparator by a pre-registered margin "
    "(mean paired Δ ROC-AUC +0.0657, threshold 0.02, PASS), while an "
    "in-repo remediation-leverage and multi-lockfile benchmark eliminates "
    "33.38%–35.30% of production exposure pairs at K=10 (+30.55 to +32.46 pp "
    "over flat CVSS), cuts High/Critical alert volume by 92.65%, and "
    "independently verifies 58/58 dependency paths across four vulnerable "
    "lockfiles with zero failures. Negative results — an invalid hybrid, a failing "
    "permuted-label control, and a failing temporal split — are reported "
    "in full.")
r.font.size = Pt(9)
p2 = doc.add_paragraph()
p2.paragraph_format.space_after = Pt(6)
r = p2.add_run("Keywords—")
r.bold = r.italic = True
r.font.size = Pt(9)
r = p2.add_run("software supply chain security, heterogeneous graph neural "
               "networks, weak supervision, vulnerability propagation, leak "
               "audit, pre-registered evaluation, npm")
r.italic = True
r.font.size = Pt(9)

# ------------------------------------------------------- body (two columns)
s_body = doc.add_section(WD_SECTION_START.CONTINUOUS)
set_cols(s_body, 2)

heading("I. Introduction")
body("A developer executing a single install command pulls in a transitive "
     "dependency tree of hundreds of libraries maintained by hundreds of "
     "unrelated developers. Existing tooling exhibits four structural "
     "deficiencies: (1) binary alerts without topology context — a CVE on a "
     "leaf package is reported, but its propagated effect on the application "
     "root is not computed; (2) alert fatigue, as a large share of flagged "
     "vulnerabilities sit in dormant or development-only paths; (3) zero-day "
     "blind spots, because advisories without an official CVSS vector "
     "receive zero risk from flat rule engines; and (4) neglect of human "
     "signals such as abandonment, single-maintainer ownership, or weak "
     "account hygiene.")
body("VulnChain addresses these gaps with relational deep learning over a "
     "heterogeneous dependency graph. Its contributions are: (i) a "
     "three-type, four-edge graph schema built end-to-end from lockfiles, "
     "the npm registry, GitHub, and OSV.dev; (ii) a bit-exact reconstruction "
     "of the VPSS weak-supervision formulation of [1] as the regression "
     "target; (iii) VulnGAT, a heterogeneous graph attention network with a "
     "contrastive regularizer; and (iv) an audited evaluation protocol in "
     "which every reported number is classified as pre-registered, "
     "post-hoc, or invalid, with all leakage discovered during the audit "
     "disclosed.")

heading("II. Related Work")
body("VPSS [1] defines depth-decayed vulnerability propagation scoring for "
     "supply chains and supplies the theoretical label function adopted "
     "here. HAN [2] contributes cross-relation attention, and HGCL [3] the "
     "contrastive-view recipe adapted for regularization. DySec [4] and "
     "OSCAR [5] demonstrate dynamic dependency-graph modeling for malicious "
     "package and poisoning-attack detection; graph-based vulnerability "
     "learning is further evidenced by [6], transformer-based advisory "
     "classification by [7], and graph attention for attack-path generation "
     "by [8]. Ecosystem-level malicious package detection in npm is studied "
     "in [9], whose authors' Amalfi tool [10] pioneered large-scale "
     "semantic analysis of registry metadata. Sentence-BERT [11] and MPNet "
     "[12] supply the frozen sentence encoder used for advisory text.")

heading("III. System Overview")
body("The pipeline proceeds in five stages: (1) repository extraction — "
     "clone, parse package-lock.json, resolve the full transitive closure; "
     "(2) enrichment — npm registry metadata, GitHub author profiles, OSV "
     "advisories with CVSS scores; (3) graph assembly into the schema of "
     "Table I; (4) weak labeling with VPSS (Section V) and training of "
     "VulnGAT (Section VI); (5) a proof module that explains every flagged "
     "package as a verified dependency path and compares the flagged set "
     "against npm audit on demo/sample-lock.json (extended to multi-lockfile "
     "verification in Section VIII).")

heading("IV. Graph Construction")
subheading("A. Schema")
body("The graph has three node types and four edge types (Table I). CVE "
     "advisories are embedded with a frozen Sentence-BERT model (all-mpnet-"
     "base-v2, an MPNet-class encoder [12]) over concatenated summary and "
     "detail text, appended with a scalar CVSS base score (median-imputed "
     "when absent, ≈6.5 in the active pool).")
wide_table(
    ["Element", "Name", "Representation", "Source"],
    [["Node", "Package", "10-dim continuous vector", "package-lock.json + npm registry"],
     ["Node", "CVE (GHSA)", "768-dim frozen embedding + scalar CVSS", "SentenceBERT on OSV advisory text"],
     ["Node", "Author", "7-dim continuous vector", "GitHub API + npm maintainer records"],
     ["Edge", "dependsOn", "directed Package→Package", "lockfile dependency requirements"],
     ["Edge", "hasVulnerability", "directed Package→CVE", "version-range match vs OSV.dev"],
     ["Edge", "maintainedBy", "directed Package→Author", "resolved maintainer identity"],
     ["Edge", "introducedBy", "directed CVE→Author", "advisory attribution"]],
    "Table I", "Heterogeneous graph schema")
subheading("B. Node Features")
body("Package features (10-dim PACKAGE_FEATURE_ORDER) are: [0] "
     "is_direct_dependency, [1] is_dev_dependency, [2] out_degree, [3] "
     "depth_in_tree, [4] version_recency_days, [5] versions_behind_latest, "
     "[6] has_known_cve_history, [7] weekly_downloads_log, [8] "
     "is_deprecated, and [9] license_risk_flag. Author features are account "
     "age, packages maintained, "
     "packages with known CVEs, days since last commit, organization flag, "
     "2FA flag (hard-coded 0 — not exposed by public APIs), and a derived "
     "reputation score. Missing values are median-imputed and the "
     "imputation is documented per feature.")

heading("V. Weak Supervision: VPSS")
body("Manual ground-truth risk labels do not exist at registry scale, so "
     "labels come from a bit-exact reconstruction of the VPSS formulation "
     "[1]. For package p, BFS runs outward through dependsOn; every "
     "surviving (vulnerability v, CVE c) pair at BFS depth d contributes:")
eq([("raw(p) = ", {"italic": False}),
    ("Σ", {}), ("d", {"italic": True, "sup": True}),
    (" [ Σ CVSS(c) · 0.7", {}), ("d", {"italic": True, "sup": True}),
    (" ] · exposure(p)", {})], 1)
body("where exposure(p) is a discrete tier multiplier: 1.00 direct "
     "production, 0.50 direct development, 0.30 transitive production, "
     "0.15 transitive development. Raw mass is squashed by a fixed "
     "Michaelis–Menten saturating transform with K = 10.0:", first=True)
eq([("VPSS(p) = raw(p) / (raw(p) + 10.0)", {})], 2)
body("Summation (not maximum) is used because blast radius is cumulative; "
     "the saturating transform is strictly monotonic, unlike hard clipping "
     "at 10, which would collapse all raw sums above 10 to 1.0 and zero "
     "the gradient in the tail. K is a fixed mathematical constant, not a "
     "learned parameter, so no label information can leak across splits. "
     "Labels are rounded to six decimals.", first=True)

heading("VI. VulnGAT Architecture")
subheading("A. Heterogeneous Attention")
body("Each node type is projected into a shared 128-dimensional space by a "
     "type-specific linear map Wτ (Package 10→128, CVE 769→128, Author "
     "7→128). Three stacked relational HANLayer blocks (hidden_dim=128, "
     "num_heads=4, dropout=0.3) then run per-relation HeteroGATConv modules "
     "across four forward and four reverse edge types and aggregate incoming "
     "relation messages per target node type via unweighted mean (.mean(dim=0)) "
     "with residual addition and per-type LayerNorm (with no cross-relation "
     "semantic-attention weights, adapting only per-relation attention from [2]). "
     "A classifier head Linear(128,1)→sigmoid produces the package risk score.")
subheading("B. Contrastive Regularization and Training")
body("Because labels are weak, base VulnGAT training optimizes "
     "L = L_MSE + 0.1·L_InfoNCE with edge-dropout graph views (p = 0.2, τ = 0.5) "
     "following the contrastive recipe of [3], using Adam (lr = 1e-3, weight "
     "decay = 1e-5, max 100 epochs, patience 10, base seed 42). MSE is mandatory: "
     "VPSS labels are continuous expected blast radii in [0,1], not binary "
     "classes. For VulnGAT-HR, the 51-repository encoder is frozen and a fresh "
     "Linear(128,1)→sigmoid head is refit with MSE only using Adam (lr = 1e-3, "
     "batch size 32, max 500 epochs, patience 50, base seed 42, selected on "
     "non-zero validation Spearman), yielding the frozen checkpoint "
     "vulngat_hr_full.pt. Separately, a failed/terminal intervention "
     "(VulnGAT v2.1-dc) evaluated a 2-layer HeteroConv(GATConv) model trained "
     "with AdamW (lr = 5e-4, weight decay 1e-4, max 100 epochs, patience 15, "
     "rank-loss weight 0.20, auxiliary weight 0.30 across masking arms "
     "0.10/0.30/0.50) on seeds 42/123/456/789/1024 and failed both "
     "pre-registered gates. By contrast, Task D trained no new model and "
     "evaluated the frozen VulnGAT-HR checkpoint (vulngat_hr_full.pt) in "
     "inference mode on fresh 50% edge-masking seeds [2001..2005].")

heading("VII. Evaluation Protocol")
body("All comparisons are pre-registered: the metric (ROC-AUC over "
     "flagged-vs-clean rankings), the success bar, and the seeds are fixed "
     "in committed files before any run, and no threshold is re-tuned "
     "afterwards. The audit discovered that the original label-propagation "
     "comparator (LP_original) scored against a known-set that leaked "
     "through shared-CVE edges; its 0.719099 ± 0.006897 is withdrawn and "
     "replaced by LP_clean, computed after recomputing VPSS labels on a "
     "masked graph with the audited hasVulnerability edges removed. A C&S "
     "hybrid whose 0.825 'PASS' rested on all 8,682 evaluated negatives "
     "lying inside the known set is likewise withdrawn (Table III). "
     "Repository-level splits follow a strict provenance rule: the held-out "
     "test repository saleor-storefront contributes 1,341 exclusive nodes "
     "(10.8%), validation practica 541 (4.4%), and training the remaining "
     "49 repositories plus 2,046 mixed-provenance nodes (10,523, 84.8%) of "
     "the 12,405-package graph, with zero leaked nodes verified. A "
     "pre-registered caveat records that the test repository is a "
     "React/Next.js frontend while training is dominated by Express/Node "
     "backends, so a test-side gap is interpreted as ecosystem domain "
     "shift, not model failure, and no re-splitting is permitted.")

heading("VIII. Results")
body("Table II reports the audited gate: with the leak removed, LP_clean "
     "drops from 0.719 to 0.633 and VulnGAT-HR (0.631473 ± 0.004468) is "
     "statistically indistinguishable from it; BFS is reference-only.")
wide_table(
    ["Comparator", "Mean ± Std ROC-AUC", "Status"],
    [["LP_original (withdrawn)", "0.719099 ± 0.006897", "INVALID — leaky known-set"],
     ["LP_clean (VPSS recomputed on masked graph)", "0.632905 ± 0.007867", "pre-registered"],
     ["VulnGAT-HR (candidate model)", "0.631473 ± 0.004468", "pre-registered"],
     ["BFS (reference only)", "0.528650 ± 0.003851", "pre-registered"]],
    "Table II", "Leak audit of gate comparators (5 seeds)")
body("Table III collects the negative results. The permuted-label control "
     "lands far from 0.5, indicating a mis-specified null rather than "
     "hidden signal; the learning-curve assertion failed in 9/10 runs and "
     "training was stopped before any run; and the temporal-split variant "
     "of the model reaches only 0.1221 test Spearman against a 0.6571 bar.")
wide_table(
    ["Result", "Value", "Verdict"],
    [["C&S hybrid (C&S_CURRENT) ROC-AUC", "0.824964 ± 0.002222", "INVALID — all 8,682 negatives in known set"],
     ["C&S hybrid paired Δ over LP_clean", "+0.192059", "withdrawn with the PASS"],
     ["C&S_STRICT (frozen α=0.5, n_iter=25)", "0.598608 ± 0.004281", "fails gate (Δ = −0.034297 vs LP_clean)"],
     ["Permuted-label control AUC", "0.662439 ± 0.014961", "not near 0.5 — mis-specified null"],
     ["Learning-curve assertions A/B", "failed in 9/10 runs", "not evaluable; stopped before training"],
     ["Temporal split (v2.2, nonzero cut) test Spearman", "0.1221 vs bar 0.6571", "FAIL"]],
    "Table III", "Negative and withdrawn results")
body("Task D gates the rank-fusion candidate CANDIDATE = RANK_AVG(HR, LP_clean) "
     "against its ingredients (mean paired Δ +0.065746 vs LP_clean; "
     "+0.045246 vs HR) and against the secondary comparator "
     "RANK_AVG(RIDGE, LP_clean) (+0.030896) with threshold max(0.02, 2·sd) = 0.02 "
     "(Table IV). The primary gate passes on every seed; both secondaries "
     "pass; the permuted-label null stays inside the 0.45–0.55 band "
     "except seed 2004 (0.560368), which is disclosed.")
wide_table(
    ["Seed", "CAND. − LP_clean", "CAND. − HR", "CAND. − R_AVG(RIDGE,LP_clean)", "PERM_ALL"],
    [["2001", "0.060650", "0.048452", "0.030911", "0.505358"],
     ["2002", "0.064259", "0.052039", "0.027404", "0.512437"],
     ["2003", "0.063598", "0.052104", "0.034233", "0.517253"],
     ["2004", "0.065154", "0.034580", "0.033545", "0.560368"],
     ["2005", "0.075071", "0.039053", "0.028389", "0.489114"],
     ["mean", "+0.065746", "+0.045246", "+0.030896", "0.516906"],
     ["std (ddof=1)", "0.005480", "0.007993", "0.003026", "0.026527"]],
    "Table IV", "Task D per-seed paired deltas (CANDIDATE = RANK_AVG(HR, LP_clean))")
body("Post-hoc fusion exploration (Table V) shows the supported claim is "
     "narrower than 'the model wins': HR combined with a locality signal "
     "beats either ingredient alone, but alternative fusions match or "
     "exceed the candidate, and HR–LP_clean correlation is only "
     "0.008021 ± 0.007011 overall (−0.179661 ± 0.022889 on positives), so "
     "the earlier 'complementary signal' interpretation was retracted.")
wide_table(
    ["Method", "Mean ROC-AUC", "Std", "CANDIDATE − method (mean ± std)"],
    [["CANDIDATE = RANK_AVG(HR, LP_clean)", "0.681459", "0.010294", "+0.000000"],
     ["NONZERO_NBR", "0.632159", "0.008801", "+0.049301 ± 0.005177"],
     ["RANK_AVG(HR, NONZERO_NBR)", "0.682398", "0.008153", "−0.000939 ± 0.004553"],
     ["RANK_AVG(HR, BINARISED_LP)", "0.692395", "0.011203", "−0.010936 ± 0.001219"],
     ["RANK_AVG(HR, DEGREE)", "0.614218", "0.007836", "+0.067241 ± 0.011150"]],
    "Table V", "Task D post-hoc fusion comparison (5 seeds, descriptive)")
body("The proof module grounds every flag in a verified dependency path on "
     "demo/sample-lock.json (Table VI): all 34 printed paths verify, the "
     "flagged set is exactly reproducible from the CLI, and offline/online "
     "agreement with live OSV data is 156/168 (0.928571). Against npm audit "
     "on this single lockfile, the pre-registered VC_ITEMS record unit yields "
     "24 items found by both tools, 1 by VulnChain only, and 6 by npm audit "
     "only (with a single comparison item left unexplained); in the post-hoc "
     "VC_FLAGGED distinct-pid unit (33 distinct pids vs 30 NPM_ITEMS), 28 are "
     "found by both tools, 5 by VulnChain only, and 2 by npm audit only "
     "(neither carrying a vulnerable descendant in ADV_OFF).")
wide_table(
    ["Quantity", "Value"],
    [["Verified paths (pass / total)", "34 / 34 (0 failures, 0 packages without a path)"],
     ["Flagged records / distinct packages", "34 / 33"],
     ["npm audit, pre-reg. VC_ITEMS unit (both / VulnChain only / npm audit only)", "24 / 1 / 6"],
     ["npm audit, post-hoc VC_FLAGGED unit (both / VulnChain only / npm audit only)", "28 / 5 / 2"],
     ["UNEXPLAINED comparison items", "1"],
     ["Offline vs online agreement (live OSV)", "156 / 168 = 0.928571 (12 disagree, 0 missing)"],
     ["CLI flagged-set completeness (recomputed)", "0 omitted, 0 extra"],
     ["Model-score coverage of UNRESOLVED records", "25 records / 24 packages, 0 with a frozen score"]],
    "Table VI", "Proof module on demo/sample-lock.json: explainability and npm audit comparison")
subheading("In-Repo Triage, Remediation Leverage, and Multi-Lockfile Verification")
body("We evaluate remediation leverage, alert triage, and multi-lockfile "
     "verification fully in-repo across the 51-repository graph (12,405 "
     "packages, 883 CVE nodes) and five repository lockfiles (Table VII). In "
     "Part A, prioritizing direct dependencies by propagated blast radius "
     "outperforms flat CVSS ranking on both the 541 production-only direct "
     "dependencies (2,609 exposure pairs, 622 vulnerable packages, 25 "
     "high-exploitability CVEs) and all 1,211 direct dependencies (8,595 "
     "pairs, 877 vulnerable packages, 26 high-exploitability CVEs). At K=10 "
     "production direct dependencies, vulnchain_vpss and "
     "vulnchain_blast_greedy eliminate 33.38% and 35.30% of exposure pairs and "
     "cover 50.00% and 49.04% of vulnerable packages, versus 2.84% and 8.36% "
     "for flat_cvss (and 16.40% / 40.51% for out_degree). At K=50 production "
     "dependencies, submodular vulnchain_blast_greedy_cve covers 92.00% "
     "(23/25) of high-exploitability CVEs versus 56.00% (14/25) for flat_cvss "
     "(and 84.62% vs 57.69% over all 1,211 direct dependencies). Across all "
     "1,211 direct dependencies, exact observed full-sample deltas over "
     "flat_cvss are +9.27 pp pairs / +29.53 pp vulnerable packages at K=10 "
     "(+17.27 / +37.97 pp at K=20) for vulnchain_vpss, and +13.53 / +33.52 pp "
     "at K=10 (+23.00 / +38.20 pp at K=20) for vulnchain_blast_greedy; "
     "1,000-iteration bootstrap 95% CIs (resampling direct dependencies with "
     "replacement and deduplicating each draw, which shrinks per-draw "
     "denominators and shifts bootstrap delta means upward relative to "
     "full-sample differences) yield +15.02 pp [11.44, 18.11] and +38.47 pp "
     "[31.25, 44.25] for vulnchain_vpss at K=10 (+24.58 [20.31, 28.80] and "
     "+39.02 [30.74, 46.39] at K=20), and +19.26 pp [16.56, 21.78] and +39.73 "
     "pp [33.76, 44.68] for vulnchain_blast_greedy at K=10 (+30.99 [27.47, "
     "34.29] and +39.35 [31.27, 46.63] at K=20). Pair-greedy marginal "
     "selection is separable across direct roots, whereas "
     "vulnchain_blast_greedy_cve is genuinely submodular.")
body("In Part B, of 680 packages flagged High or Critical by CVSS >= 7.0, "
     "78.68% (535) are low-exploitability (EPSS < 0.05, non-KEV) and 42.79% "
     "(291) are dev-only, leaving 50 (7.35%) production, high-exploitability "
     "packages (92.65% alert-volume reduction; 1 KEV package falls in the 680 "
     "High/Critical set and 0 are retained by the strict filter because two "
     "of the three KEV packages carry CVSS = 6.9 < 7.0 and the third is "
     "dev-only). Evaluating non-circular CISA KEV capture across all 977 "
     "vulnerable packages (871 reachable CVEs, 67 EPSS-imputed as CVSS/100, "
     "with in_kev excluded from all ranker inputs), flat_cvss obtains 0.48 "
     "(0.4778) ROC-AUC, 0.00 (0.0048) PR-AUC, and 0.00 Recall@100, compared "
     "with 1.00 (0.9973) / 0.56 (0.5556) / 1.00 Recall@10..100 for pure_epss, "
     "0.89 (0.8939) / 0.03 (0.0319) / 0.33 Recall@25..100 for vpss_closure, "
     "and 0.99 (0.9873) / 0.58 (0.5812) / 1.00 Recall@50,100 (0.67 at K=10,25) "
     "for epss_exposure_closure; because only n=3 KEV positive packages across "
     "2 CVEs exist in the corpus, these KEV metrics are indicative rather than "
     "stable estimates. In Part C, independent verification confirms 58/58 "
     "paths (paths_fail = 0, zero no-path packages) across the four vulnerable "
     "lockfiles (demo/sample-lock.json 34/34, TrainModel/sample_test_lock.json "
     "2/2, TrainModel/target_package_lock.json 13/13, and "
     "TrainModel/user_package_lock.json 9/9); webapp/frontend/package-lock.json "
     "matched zero offline KB advisories (0/0 paths, 68/110 not_checked, vs 3 "
     "live npm audit alerts) and is disclosed transparently while excluded "
     "from the paths_fail==0 verified count. Across the four vulnerable "
     "lockfiles, in-process stage medians sum to 338.9–430.4 ms (328.2 ms on "
     "webapp/frontend; inference 64.5–80.0 ms, advisories 261.8–349.9 ms) vs "
     "5.87–7.80 s subprocess cold-start (5.94–7.25 s subprocess median).")
wide_table(
    ["Component / Scope", "Setting / Strategy", "Primary Result", "Baseline / Comparator", "Notes / Caveats"],
    [["Part A: Prod. direct (541)", "vulnchain_vpss, K=10", "33.38% pairs / 50.00% pkgs", "flat_cvss: 2.84% / 8.36%", "32.00% vs 20.00% hi-exp. CVEs"],
     ["Part A: Prod. direct (541)", "vulnchain_blast_greedy, K=10", "35.30% pairs / 49.04% pkgs", "out_degree: 16.40% / 40.51%", "Pair-greedy separable across roots"],
     ["Part A: Prod. direct (541)", "vulnchain_blast_greedy_cve, K=50", "92.00% hi-exp. CVEs (23/25)", "flat_cvss: 56.00% (14/25)", "Submodular; 69.61% vuln. pkgs"],
     ["Part A: All direct (1,211)", "vulnchain_vpss, K=10 / K=20", "10.13% / 18.60% pairs", "flat_cvss: 0.86% / 1.34%", "Obs. Δ: +9.27 / +17.27 pp"],
     ["Part A: All direct (1,211)", "vulnchain_blast_greedy, K=10 / K=20", "14.39% / 24.34% pairs", "flat_cvss: 0.86% / 1.34%", "Obs. Δ: +13.53 / +23.00 pp"],
     ["Part A: Bootstrap (1,000 it.)", "vpss vs flat_cvss, K=10 (pairs / pkgs)", "+15.02 / +38.47 pp", "CI [11.44, 18.11] / [31.25, 44.25]", "Resampled w/ repl. + dedup."],
     ["Part A: Bootstrap (1,000 it.)", "blast_greedy vs flat_cvss, K=10", "+19.26 / +39.73 pp", "CI [16.56, 21.78] / [33.76, 44.68]", "Obs. Δ: +13.53 / +33.52 pp"],
     ["Part B: Alert fatigue", "CVSS >= 7.0 (680 flagged pkgs)", "50 prod.+hi-exp. (7.35%)", "78.68% low-EPSS; 42.79% dev-only", "92.65% alert-volume reduction"],
     ["Part B: KEV capture (n=3)", "pure_epss vs epss_exp._closure", "ROC 1.00 / 0.99; R@50 1.00 / 1.00", "flat_cvss: ROC 0.48, R@100 0.00", "vpss_closure ROC 0.89; in_kev held out"],
     ["Part C: Multi-lockfile proof", "4 vulnerable lockfiles (34+2+13+9)", "58 / 58 paths pass (0 fail)", "npm audit: 29+3+16+12", "Offline --offline vs live npm"],
     ["Part C: Coverage gap", "webapp/frontend/package-lock.json", "0 / 0 paths (68/110 not-chk.)", "Live npm audit: 3 alerts", "Excluded from paths_fail==0 count"],
     ["Part C: Latency (5 lockfiles)", "In-process stage medians (inf.)", "338.9–430.4 ms (inf. 64.5–80.0)", "Subprocess cold 5.87–7.80 s", "webapp/frontend: 328.2 ms total"]],
    "Table VII", "In-repo triage, remediation leverage, and multi-lockfile verification (Milestone 2 benchmark)")

heading("IX. Discussion")
body("Three lessons generalize. First, weak supervision audits are not "
     "optional: two headline numbers (LP_original, C&S) looked strong and "
     "were invalid, and the honest gate margins are modest. Second, "
     "pre-registration disciplines interpretation — the Task D PASS "
     "supports only 'HR plus a locality signal beats either alone', not "
     "GNN superiority, because the post-hoc fusions of Table V match the "
     "candidate. Third, negative controls must be designed, not narrated: "
     "the permuted-label control's distance from 0.5 exposed a "
     "mis-specified null, and the temporal-split failure bounds "
     "generalization claims. Limitations include the single ecosystem "
     "(npm), the constant reachability proxy of 1.0, the hard-coded 2FA "
     "feature, the domain-shift caveat on the test repository, the small "
     "CISA KEV positive sample (n = 3 packages across 2 CVEs; 67/871 CVEs "
     "EPSS-imputed), and offline KB coverage gaps on unseen lockfiles such as "
     "webapp/frontend/package-lock.json.")

heading("X. Conclusion")
body("VulnChain shows that a heterogeneous dependency graph with "
     "attention-based message passing, trained under depth-decayed weak "
     "labels, yields auditable package risk scores whose every headline "
     "claim is either gated, bounded, or withdrawn. The protocol — mask "
     "the leak, recompute labels, pre-register the bar, report the "
     "failures — is the transferable artifact; the margins are honest but "
     "small, and the negative results are as informative as the passes.")

# ------------------------------------------------------------- references
heading("References")
REFS = [
 '[1] B. Ruan, Z. Lin, J. Liu, C. Zhang, K. Ji, and Z. Liang, "Propagation-Based '
 'Vulnerability Impact Assessment for Software Supply Chains," Proc. ACM/IEEE '
 'Joint Int. Conf. on Data Science and Software Engineering (ASE), 2025, '
 'pp. 65–77 (arXiv:2506.01342).',
 '[2] X. Wang, H. Ji, C. Shi, B. Wang, P. Cui, and P. Yu, "Heterogeneous Graph '
 'Attention Network," Proc. Web Conf. (WWW), 2019.',
 '[3] M. Chen, C. Huang, L. Xia, and W. Wei, "Heterogeneous Graph Contrastive '
 'Learning for Recommendation," Proc. Web Conf. (WWW), 2023.',
 '[4] S. T. Mehedi, C. Islam, G. Ramachandran, and R. Jurdak, "DySec: A Machine '
 'Learning-based Dynamic Analysis for Detecting Malicious Packages in PyPI '
 'Ecosystem," 2025 (arXiv:2503.00324).',
 '[5] X. Zheng, C. Wei, and S. Wang, "Towards Robust Detection of Open Source '
 'Software Supply Chain Poisoning Attacks in Industry Environments" (OSCAR), '
 '2024 (arXiv:2409.09356).',
 '[6] X.-C. Wen, Y. Chen, C. Gao, H. Zhang, J. M. Zhang, and Q. Liao, '
 '"Vulnerability Detection with Graph Simplification and Enhanced Graph '
 'Representation Learning," 2022 (arXiv:2302.04675).',
 '[7] Y. Jiang, Y. Zhang, X. Su, C. Treude, and T. Wang, "StagedVulBERT: '
 'Multi-Granular Vulnerability Detection with a Novel Pre-trained Code '
 'Model," 2024 (arXiv:2410.05766).',
 '[8] M. G. Song, J. Choi, and H. K. Kim, "GAT-APG: Graph Attention '
 'Network-Based Attack Path Generation for Security Simulation," IEEE Access, '
 '2025, doi:10.1109/ACCESS.2025.3600669.',
 '[9] A. Sejfia and M. Schäfer, "Practical Automated Detection of Malicious '
 'npm Packages," 2022 (arXiv:2202.13953).',
 '[10] A. Sejfia and M. Schäfer, "Amalfi," Proc. Int. Conf. on Software '
 'Engineering (ICSE), 2022, pp. 1681–1692, doi:10.1145/3510003.3510104.',
 '[11] N. Reimers and I. Gurevych, "Sentence-BERT: Sentence Embeddings Using '
 'Siamese BERT-Networks," Proc. Conf. Empirical Methods in Natural Language '
 'Processing (EMNLP), 2019 (arXiv:1908.10084).',
 '[12] K. Song, X. Tan, T. Qin, J. Lu, and T.-Y. Liu, "MPNet," Proc. Advances '
 'in Neural Information Processing Systems (NeurIPS), 2020 (arXiv:2004.09297).',
]
for ref in REFS:
    cite(ref)

doc.save(OUT)
print(f"saved {OUT} ({OUT.stat().st_size} bytes)")
