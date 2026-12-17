"""Pure-stdlib editorial SVG chart generator for BEAR Capacity, Tooling Truth & Support Quadrants.

Generates three deterministic, light-mode publication SVGs under `docs/charts/` directly from
`data/capacity_and_truth_raw.json` and SQLite warehouse results (zero third-party libraries).
"""

from __future__ import annotations

from html import escape
from pathlib import Path
import statistics
from typing import Any


FONT = "-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"


def _svg_open(width: int, height: int, title: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="{escape(title)}">',
        f"  <title>{escape(title)}</title>",
        "  <defs>",
        f"    <style>",
        f"      .title {{ font: 700 20px {FONT}; fill: #141413; letter-spacing: -0.02em; }}",
        f"      .subtitle {{ font: 400 12.5px {FONT}; fill: #52524E; }}",
        f"      .sec {{ font: 700 13px {FONT}; fill: #1C1C1A; letter-spacing: 0.01em; }}",
        f"      .label {{ font: 600 12px {FONT}; fill: #262624; }}",
        f"      .small {{ font: 400 11px {FONT}; fill: #575753; }}",
        f"      .val {{ font: 700 12px {MONO}; fill: #141413; }}",
        f"      .val-light {{ font: 700 11.5px {MONO}; fill: #FFFFFF; }}",
        f"      .kicker {{ font: 700 10.5px {MONO}; fill: #0F766E; letter-spacing: 0.08em; text-transform: uppercase; }}",
        f"      .foot {{ font: 400 10.5px {FONT}; fill: #6B6B66; }}",
        "    </style>",
        "  </defs>",
        f'  <rect x="0" y="0" width="{width}" height="{height}" rx="12" fill="#FAF9F6" stroke="#E5E2DC" stroke-width="1"/>',
    ]


def _chart_01_caf_capacity(capacity_truth: dict[str, Any], warehouse_results: dict[str, Any]) -> str:
    repos = capacity_truth.get("repo_records") or []
    caf_win = capacity_truth.get("caf_window") or ["2025-12-01", "2026-11-30"]
    n_all = len(repos)
    weak = [r for r in repos if r.get("canonical_score") is not None and float(r["canonical_score"]) < 5.0]
    n_weak = len(weak)

    def _buckets(items: list[dict[str, Any]]) -> list[int]:
        return [
            sum(1 for r in items if int(r["caf"]) == 0),
            sum(1 for r in items if int(r["caf"]) == 1),
            sum(1 for r in items if int(r["caf"]) == 2),
            sum(1 for r in items if int(r["caf"]) >= 3),
        ]

    b_all = _buckets(repos)
    b_weak = _buckets(weak)
    weak_le1 = b_weak[0] + b_weak[1]
    weak_le1_pct = 100.0 * weak_le1 / max(n_weak, 1)

    colors = ["#B91C1C", "#D97706", "#2563EB", "#0F766E"]
    labels = [
        "CAF = 0 (Dormant / Archived)",
        "CAF = 1 (Solo Maintainer >=50%)",
        "CAF = 2 (Two Maintainers)",
        "CAF >= 3 (Team)",
    ]

    w, h = 920, 470
    s = _svg_open(w, h, "Who Carries Inherited Dependencies: CHAOSS Contributor Absence Factor Across 291 Repos")
    s.append('  <text x="36" y="34" class="kicker">OPENSSF BEAR · CHAOSS MAINTAINER CAPACITY AUDIT</text>')
    s.append(f'  <text x="36" y="60" class="title">{weak_le1_pct:.1f}% of "Weak" Inherited Dependencies Sit at CAF &lt;= 1</text>')
    s.append(
        f'  <text x="36" y="81" class="subtitle">Human git commits ({escape(caf_win[0])}..{escape(caf_win[1])}, bots &amp; AI agents excluded) '
        f'across {n_all} mapped GitHub repos from 32 roots (Cargo, PyPI, npm, Go)</text>'
    )

    # Legend
    lx = 36
    for idx, (lbl, col) in enumerate(zip(labels, colors)):
        s.append(f'  <rect x="{lx}" y="98" width="12" height="12" rx="3" fill="{col}"/>')
        s.append(f'  <text x="{lx + 18}" y="108" class="small">{escape(lbl)}</text>')
        lx += 215 if idx < 2 else 185

    # Stacked percentage bars for All 291 vs Weak 126
    bar_x, bar_w, bar_h = 36, 848, 38
    rows_meta = [
        (f"All Mapped Dependency Repos (n = {n_all})", b_all, n_all, 146),
        (f'Weak Dependencies · Live Scorecard &lt; 5.0 (n = {n_weak})', b_weak, n_weak, 224),
    ]
    for title_txt, counts, total, y in rows_meta:
        s.append(f'  <text x="{bar_x}" y="{y - 10}" class="label">{title_txt}</text>')
        cx = float(bar_x)
        for cnt, col in zip(counts, colors):
            seg_w = bar_w * (cnt / max(total, 1))
            pct = 100.0 * cnt / max(total, 1)
            s.append(f'  <rect x="{cx:.1f}" y="{y}" width="{max(seg_w - 1.5, 0):.1f}" height="{bar_h}" rx="4" fill="{col}"/>')
            if seg_w >= 64:
                s.append(
                    f'  <text x="{cx + seg_w / 2:.1f}" y="{y + 23}" text-anchor="middle" class="val-light">{cnt} ({pct:.1f}%)</text>'
                )
            elif seg_w >= 14:
                s.append(
                    f'  <text x="{cx + seg_w / 2:.1f}" y="{y - 8}" text-anchor="middle" class="val">{cnt}</text>'
                )
            cx += seg_w

    # Highlight callout pill under Weak bar
    le1_w = bar_w * (weak_le1 / max(n_weak, 1))
    s.append(
        f'  <line x1="{bar_x}" y1="270" x2="{bar_x + le1_w:.1f}" y2="270" stroke="#B45309" stroke-width="2" stroke-dasharray="4 3"/>'
    )
    s.append(
        f'  <text x="{bar_x + le1_w / 2:.1f}" y="286" text-anchor="middle" class="val" fill="#92400E">'
        f'{weak_le1}/{n_weak} ({weak_le1_pct:.1f}%) weak repos have 0 or 1 human carrying >=50% of commits — only {b_weak[3]} ({100.0*b_weak[3]/max(n_weak,1):.1f}%) have CAF >= 3</text>'
    )

    # Ecosystem mini-cards at bottom
    s.append('  <line x1="36" y1="308" x2="884" y2="308" stroke="#E5E2DC" stroke-width="1"/>')
    s.append('  <text x="36" y="330" class="sec">Share of Weak (&lt; 5.0) Repos at CAF &lt;= 1 by Ecosystem (SQLite: caf_capacity_by_weakness_and_ecosystem)</text>')

    eco_rows = warehouse_results["queries"].get("caf_capacity_by_weakness_and_ecosystem", [])
    card_w = 200
    gap = 16
    for i, r in enumerate(eco_rows[:4]):
        x = 36 + i * (card_w + gap)
        y = 344
        pct = float(r.get("weak_caf_le1_pct") or 0.0)
        s.append(f'  <rect x="{x}" y="{y}" width="{card_w}" height="84" rx="8" fill="#FFFFFF" stroke="#E5E2DC" stroke-width="1"/>')
        s.append(f'  <text x="{x + 14}" y="{y + 22}" class="label">{escape(str(r["ecosystem"]))}</text>')
        s.append(f'  <text x="{x + card_w - 14}" y="{y + 22}" text-anchor="end" class="val" fill="#B45309">{pct:.1f}%</text>')
        # Mini progress bar
        s.append(f'  <rect x="{x + 14}" y="{y + 32}" width="{card_w - 28}" height="8" rx="4" fill="#F1EFEA"/>')
        s.append(f'  <rect x="{x + 14}" y="{y + 32}" width="{(card_w - 28) * pct / 100.0:.1f}" height="8" rx="4" fill="#D97706"/>')
        s.append(
            f'  <text x="{x + 14}" y="{y + 58}" class="small">Weak CAF&lt;=1: {r["weak_caf_le1"]}/{r["weak_repos_lt5"]} repos</text>'
        )
        s.append(
            f'  <text x="{x + 14}" y="{y + 73}" class="small">Total: {r["repos_total"]} · Archived: {r["archived_repos"]}</text>'
        )

    s.append(
        '  <text x="36" y="452" class="foot">Source: inherited-risk-multi-eco offline SQLite warehouse (data/repo_capacity_truth.csv). '
        'Exact CHAOSS CAF method aligned with Salkimmich/cybersecurity-2026-review (Dec 2026).</text>'
    )
    s.append("</svg>\n")
    return "\n".join(s)


def _chart_02_tooling_truth_and_funnel(capacity_truth: dict[str, Any]) -> str:
    repos = capacity_truth.get("repo_records") or []
    pkgs = capacity_truth.get("package_provenance") or []
    funnel = capacity_truth.get("vuln_meaning_funnel") or {}

    upper_n = sum(1 for r in repos if int(r["has_uppercase"]) == 1)
    case_rec = sum(1 for r in repos if int(r["case_404_recovered"]) == 1)
    lags = [int(r["depsdev_staleness_days"]) for r in repos if r.get("depsdev_staleness_days") is not None]
    stale_30 = sum(1 for d in lags if d > 30)
    flips = sum(1 for r in repos if int(r["threshold_5_flip"]) == 1)
    med_dd = int(round(statistics.median(lags))) if lags else 0

    ver_lags = [int(p["version_lag_days"]) for p in pkgs if p.get("version_lag_days") is not None]
    ver_gt1y = sum(1 for d in ver_lags if d > 365)
    med_ver = int(round(statistics.median(ver_lags))) if ver_lags else 0

    att_pkgs = [p for p in pkgs if int(p.get("verified_attestations") or 0) > 0]
    att_miss = sum(1 for p in att_pkgs if p.get("live_signed_releases") in (-1, 0, None))

    wfs = [r for r in repos if int(r["workflows"]) > 0]
    not_pinned = sum(1 for r in wfs if int(r["fully_pinned"]) == 0)

    osv_n = int(funnel.get("unique_osv_advisories") or 0)
    cve_n = int(funnel.get("unique_cves_mapped") or 0)
    go_tot = int(funnel.get("go_osv_dep_vulns_total") or 0)
    go_reach = int(funnel.get("go_osv_dep_vulns_reachable") or 0)
    epss_hi = int(funnel.get("advisories_epss_ge_0_10") or 0)
    kev_n = int(funnel.get("advisories_in_cisa_kev") or 0)

    w, h = 920, 450
    s = _svg_open(w, h, "Tooling Truth Distortions and Discovery-vs-Meaning Vulnerability Funnel")
    s.append('  <text x="36" y="34" class="kicker">OPENSSF BEAR · TOOLING TRUTH &amp; DISCOVERY-VS-MEANING FUNNEL</text>')
    kev_pct = 100.0 * kev_n / max(osv_n, 1)
    s.append(f'  <text x="36" y="60" class="title">Signal Joins Distort Scores — While Only {kev_pct:.1f}% of OSV Hits Are in CISA KEV</text>')
    s.append(
        '  <text x="36" y="81" class="subtitle">Left: 5 measured data-join &amp; CI-verifiability blind spots across 291 repos / 396 pkgs · '
        'Right: OSV -> CVE -> govulncheck -> EPSS -> CISA KEV narrowing</text>'
    )

    # Panel containers
    s.append('  <rect x="36" y="102" width="424" height="312" rx="10" fill="#FFFFFF" stroke="#E5E2DC" stroke-width="1"/>')
    s.append('  <rect x="476" y="102" width="408" height="312" rx="10" fill="#FFFFFF" stroke="#E5E2DC" stroke-width="1"/>')

    # Left Panel: Signal-Join Distortions
    s.append('  <text x="54" y="128" class="sec">A. Measured Join &amp; CI Blind Spots (#86, #94, #101, #105)</text>')
    left_bars = [
        ("deps.dev Scorecard >30d stale", f"{stale_30}/{len(lags)} ({med_dd}d med, {flips} flips)", 100.0 * stale_30 / max(len(lags), 1), "#B91C1C"),
        ("Workflows NOT fully SHA-pinned", f"{not_pinned}/{len(wfs)} ({100.0*not_pinned/max(len(wfs),1):.1f}%)", 100.0 * not_pinned / max(len(wfs), 1), "#C2410C"),
        ("Pinned release >1yr behind HEAD", f"{ver_gt1y}/{len(ver_lags)} ({med_ver}d median)", 100.0 * ver_gt1y / max(len(ver_lags), 1), "#D97706"),
        ("Registry-attested Signed-Releases miss", f"{att_miss}/{len(att_pkgs)} ({100.0*att_miss/max(len(att_pkgs),1):.1f}%)", 100.0 * att_miss / max(len(att_pkgs), 1), "#1E3A5F"),
        ("Uppercase slug 404 -> live recovery", f"{case_rec}/{upper_n} ({100.0*case_rec/max(upper_n,1):.1f}%, 5 weak)", 100.0 * case_rec / max(upper_n, 1), "#0F766E"),
    ]
    max_bw = 384.0
    for idx, (lbl, stat, pct, col) in enumerate(left_bars):
        y = 152 + idx * 52
        s.append(f'  <text x="54" y="{y}" class="label">{escape(lbl)}</text>')
        s.append(f'  <text x="438" y="{y}" text-anchor="end" class="val">{escape(stat)}</text>')
        s.append(f'  <rect x="54" y="{y + 7}" width="{max_bw:.0f}" height="14" rx="4" fill="#F1EFEA"/>')
        s.append(f'  <rect x="54" y="{y + 7}" width="{max(max_bw * pct / 100.0, 6):.1f}" height="14" rx="4" fill="{col}"/>')

    # Right Panel: Discovery-vs-Meaning Funnel
    s.append('  <text x="494" y="128" class="sec">B. Discovery vs. Meaning Funnel (4 Ecosystems)</text>')
    funnel_stages = [
        ("1. Unique Public OSV Advisories", f"{osv_n} (100%)", 1.00, "#334155"),
        ("2. Mapped to Canonical CVE", f"{cve_n} CVEs ({100.0*cve_n/max(osv_n,1):.1f}%)", cve_n / max(osv_n, 1), "#1E3A5F"),
        ("3. Go Symbol-Reachable (govulncheck)", f"{go_reach}/{go_tot} ({100.0*go_reach/max(go_tot,1):.1f}%)", go_reach / max(go_tot, 1), "#2563EB"),
        ("4. High Exploit Prob (EPSS >= 0.10)", f"{epss_hi} IDs / 4 CVEs ({100.0*epss_hi/max(osv_n,1):.1f}%)", max(epss_hi / max(osv_n, 1), 0.08), "#D97706"),
        ("5. Actively Exploited (CISA KEV)", f"{kev_n} ({100.0*kev_n/max(osv_n,1):.1f}%)", max(kev_n / max(osv_n, 1), 0.045), "#B91C1C"),
    ]
    fw_max = 368.0
    center_x = 494.0 + fw_max / 2.0
    for idx, (lbl, stat, ratio, col) in enumerate(funnel_stages):
        y = 152 + idx * 50
        bw = max(fw_max * ratio, 26.0)
        bx = center_x - bw / 2.0
        s.append(f'  <text x="494" y="{y}" class="label">{escape(lbl)}</text>')
        s.append(f'  <text x="862" y="{y}" text-anchor="end" class="val">{escape(stat)}</text>')
        s.append(f'  <rect x="494" y="{y + 7}" width="{fw_max:.0f}" height="15" rx="4" fill="#F1EFEA"/>')
        s.append(f'  <rect x="{bx:.1f}" y="{y + 7}" width="{bw:.1f}" height="15" rx="4" fill="{col}"/>')

    s.append(
        '  <text x="494" y="401" class="small">CISA KEV hits: CVE-2026-48710 (starlette@0.38.6) &amp; CVE-2023-44487 (x/net@v0.10.0)</text>'
    )
    s.append(
        f'  <text x="36" y="434" class="foot">Snapshot: {escape(str(capacity_truth.get("snapshot_date", "2026-12-17")))} · '
        f'CISA KEV {escape(str(funnel.get("cisa_kev_catalog_version", "")))} ({funnel.get("cisa_kev_total_entries", 0)} entries) · FIRST.org EPSS v1 · govulncheck@v1.11.0.</text>'
    )
    s.append("</svg>\n")
    return "\n".join(s)


def _chart_03_support_quadrants(warehouse_results: dict[str, Any]) -> str:
    rows = {r["support_quadrant"]: r for r in warehouse_results["queries"].get("support_quadrant_action_matrix", [])}
    total_weak = sum(int(r["weak_repos_lt5"]) for r in rows.values())
    total_all = sum(int(r["all_repos"]) for r in rows.values())

    cards = [
        (
            "Q3_DOWNSTREAM_UPGRADE_OR_REPLACE",
            "Q3 · Downstream Upgrade / Replace",
            "Dormant (CAF = 0) or Archived Upstream",
            "No human committed in 12 months. Do NOT spam upstream PRs — fix belongs in downstream upgrades or replacements.",
            "#FEF2F2",
            "#B91C1C",
            36,
            106,
        ),
        (
            "Q2_SOLO_MAINTAINER_STEWARDSHIP",
            "Q2 · Solo-Maintainer Stewardship",
            "Active Solo Human (CAF = 1)",
            "One person carries >=50% of commits. Offer funding, co-maintainers, or low-friction opt-in automation — never drive-by shaming.",
            "#FFFBEB",
            "#B45309",
            468,
            106,
        ),
        (
            "Q1_MULTI_MAINTAINER_HYGIENE_PR",
            "Q1 · Multi-Maintainer 1-PR Hygiene",
            "Active Team (CAF >= 2)",
            "Real review capacity exists. Respectful, scoped 1-PR CI hygiene (permissions:, SHA pinning, SECURITY.md) actually lands.",
            "#EFF6FF",
            "#1D4ED8",
            36,
            262,
        ),
        (
            "Q4_FIX_OPENSSF_TOOLING",
            "Q4 · Fix OpenSSF Tooling First",
            "Scorecard Blind Spot / Case-404 / Attested -1",
            "Maintainer already ships provenance or has a real score hidden by lowercase 404. Fix Scorecard / BEAR tooling — don't nag them!",
            "#F0FDFA",
            "#0F766E",
            468,
            262,
        ),
    ]

    w, h = 920, 444
    s = _svg_open(w, h, "Non-Shaming 4-Quadrant Support Matrix for Weak Inherited Dependencies")
    s.append('  <text x="36" y="34" class="kicker">OPENSSF BEAR · NON-SHAMING INTERVENTION ROUTING</text>')
    s.append(f'  <text x="36" y="60" class="title">Where the {total_weak} Weak (&lt; 5.0) Dependencies Actually Need Help</text>')
    s.append(
        f'  <text x="36" y="81" class="subtitle">Joining live Scorecard with CHAOSS CAF, archive state, case-404 truth, and registry attestations '
        f'(all {total_all} mapped repos -> {total_weak} weak &lt; 5.0)</text>'
    )

    cw, ch = 416, 140
    for key, heading, sub, body, bg, accent, x, y in cards:
        r = rows.get(key, {"all_repos": 0, "weak_repos_lt5": 0, "weak_share_pct": 0.0})
        wk = int(r["weak_repos_lt5"])
        al = int(r["all_repos"])
        pct = float(r.get("weak_share_pct") or 0.0)
        s.append(f'  <rect x="{x}" y="{y}" width="{cw}" height="{ch}" rx="10" fill="{bg}" stroke="{accent}" stroke-opacity="0.35" stroke-width="1.2"/>')
        s.append(f'  <rect x="{x}" y="{y}" width="6" height="{ch}" rx="3" fill="{accent}"/>')
        s.append(f'  <text x="{x + 18}" y="{y + 26}" class="sec" fill="{accent}">{escape(heading)}</text>')
        s.append(f'  <text x="{x + 18}" y="{y + 44}" class="small">{escape(sub)}</text>')
        s.append(f'  <text x="{x + cw - 16}" y="{y + 32}" text-anchor="end" style="font: 700 22px {MONO}; fill: {accent};">{wk}</text>')
        s.append(f'  <text x="{x + cw - 16}" y="{y + 48}" text-anchor="end" class="small">{pct:.1f}% of weak ({al} all)</text>')

        # Simple 2-line wrap for body copy
        words = body.split()
        line1, line2 = [], []
        for wd in words:
            if len(" ".join(line1 + [wd])) <= 58:
                line1.append(wd)
            else:
                line2.append(wd)
        s.append(f'  <text x="{x + 18}" y="{y + 78}" class="small" fill="#262624">{escape(" ".join(line1))}</text>')
        if line2:
            line2_str = " ".join(line2)
            # Split into line2 and line3 if still long
            if len(line2_str) > 62:
                w2 = line2
                l2, l3 = [], []
                for wd in w2:
                    if len(" ".join(l2 + [wd])) <= 58:
                        l2.append(wd)
                    else:
                        l3.append(wd)
                s.append(f'  <text x="{x + 18}" y="{y + 95}" class="small" fill="#262624">{escape(" ".join(l2))}</text>')
                s.append(f'  <text x="{x + 18}" y="{y + 112}" class="small" fill="#262624">{escape(" ".join(l3))}</text>')
            else:
                s.append(f'  <text x="{x + 18}" y="{y + 95}" class="small" fill="#262624">{escape(line2_str)}</text>')

    q1_w = int((rows.get("Q1_MULTI_MAINTAINER_HYGIENE_PR") or {}).get("weak_repos_lt5", 0))
    q2_w = int((rows.get("Q2_SOLO_MAINTAINER_STEWARDSHIP") or {}).get("weak_repos_lt5", 0))
    q3_w = int((rows.get("Q3_DOWNSTREAM_UPGRADE_OR_REPLACE") or {}).get("weak_repos_lt5", 0))
    q1_pct = 100.0 * q1_w / max(total_weak, 1)
    q23_pct = 100.0 * (q2_w + q3_w) / max(total_weak, 1)
    s.append(
        f'  <text x="36" y="426" class="foot">SQLite query: support_quadrant_action_matrix (sql/bear_queries.sql) · '
        f'Only {q1_pct:.1f}% ({q1_w}/{total_weak}) of weak deps are suitable for upstream PRs; {q23_pct:.1f}% need downstream upgrades or solo stewardship.</text>'
    )
    s.append("</svg>\n")
    return "\n".join(s)


def generate_all_charts(
    *,
    capacity_truth: dict[str, Any],
    warehouse_results: dict[str, Any],
    charts_dir: Path,
) -> list[Path]:
    """Write all 3 deterministic SVG figures to docs/charts/ and return their paths."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    outputs = [
        (charts_dir / "01-inherited-caf-capacity.svg", _chart_01_caf_capacity(capacity_truth, warehouse_results)),
        (charts_dir / "02-tooling-truth-and-meaning-funnel.svg", _chart_02_tooling_truth_and_funnel(capacity_truth)),
        (charts_dir / "03-non-shaming-support-quadrants.svg", _chart_03_support_quadrants(warehouse_results)),
    ]
    paths: list[Path] = []
    for p, content in outputs:
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    return paths
