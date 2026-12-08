"""Multi-ecosystem analysis answering BEAR Q1, Q2, Q3 and all 5 Open Design Questions."""

from __future__ import annotations

from collections import Counter
import csv
import json
from pathlib import Path
from typing import Any

from .models import (
    WEEKLY_OMITTED_CHECKS,
    coverage_triplet,
    gini_coefficient,
    make_purl,
    wilson_ci,
)

HIGH_LEVERAGE_PRACTICES: tuple[str, ...] = (
    "Maintained",
    "Code-Review",
    "Branch-Protection",
    "Pinned-Dependencies",
    "SAST",
    "Fuzzing",
    "Security-Policy",
    "Token-Permissions",
)

PRACTICE_HELP_ACTIONS: dict[str, str] = {
    "Maintained": "Confirm if the package is simply stable/feature-complete; if backlog is growing, offer PR triage or co-maintainer help",
    "Code-Review": "Enable PR review expectations for non-trivial changes (where >1 maintainer is active)",
    "Branch-Protection": "Protect default branch from accidental force-pushes",
    "Pinned-Dependencies": "Pin GitHub Actions workflows by full commit SHA (e.g. via Dependabot)",
    "SAST": "Add a lightweight static analysis workflow (CodeQL, Clippy, or Bandit)",
    "Fuzzing": "Add a basic fuzz target or OSS-Fuzz integration for parsers/network inputs",
    "Security-Policy": "Add a SECURITY.md with a private vulnerability reporting address",
    "Token-Permissions": "Set top-level `permissions: contents: read` in GitHub Actions",
}


def _tree_size_band(dep_count: int) -> str:
    if dep_count <= 5:
        return "small_0_to_5"
    if dep_count <= 25:
        return "medium_6_to_25"
    return "large_26_plus"


def _weak_definition_rows(
    roots: list[dict[str, Any]],
    nodes_by_purl: dict[str, dict[str, Any]],
    min_root_score: float,
    max_depth: int | None = None,
) -> dict[str, Any]:
    """Compare six 'weak dependency' definitions with optimistic floor vs missing-data ceiling."""
    qualified = []
    for r in roots:
        rn = nodes_by_purl[make_purl(r["ecosystem"], r["name"], r["version"])]
        sc = rn["scorecard_aggregate"]
        if sc is not None and sc >= min_root_score:
            qualified.append(r)

    defs: list[tuple[str, Any, Any]] = [
        (
            "Overall score < 6.0",
            lambda dn: dn["scorecard_aggregate"] is not None and dn["scorecard_aggregate"] < 6.0,
            lambda dn: dn["scorecard_status"] != "scored",
        ),
        (
            "Code-Review check < 3",
            lambda dn: (
                dn["scorecard_checks"].get("Code-Review") is not None
                and 0 <= dn["scorecard_checks"]["Code-Review"] < 3
            ),
            lambda dn: dn["scorecard_status"] != "scored" or dn["scorecard_checks"].get("Code-Review", -1) == -1,
        ),
        (
            "Maintained check < 3",
            lambda dn: (
                dn["scorecard_checks"].get("Maintained") is not None
                and 0 <= dn["scorecard_checks"]["Maintained"] < 3
            ),
            lambda dn: dn["scorecard_status"] != "scored" or dn["scorecard_checks"].get("Maintained", -1) == -1,
        ),
        (
            "Overall score < 5.0",
            lambda dn: dn["scorecard_aggregate"] is not None and dn["scorecard_aggregate"] < 5.0,
            lambda dn: dn["scorecard_status"] != "scored",
        ),
        (
            "Overall score < 4.0",
            lambda dn: dn["scorecard_aggregate"] is not None and dn["scorecard_aggregate"] < 4.0,
            lambda dn: dn["scorecard_status"] != "scored",
        ),
        (
            "Known public OSV vuln",
            lambda dn: dn["osv_vuln_count"] > 0,
            lambda dn: False,
        ),
    ]

    n_q = len(qualified)
    rows: list[dict[str, Any]] = []
    for label, is_weak, is_unk in defs:
        floor_hits = 0
        ceil_hits = 0
        for r in qualified:
            dnodes = [
                nodes_by_purl[make_purl(n["ecosystem"], n["name"], n["version"])]
                for n in r["nodes"]
                if int(n["depth"]) > 0 and (max_depth is None or int(n["depth"]) <= max_depth)
            ]
            w = any(is_weak(dn) for dn in dnodes)
            u = any(is_unk(dn) for dn in dnodes)
            if w:
                floor_hits += 1
            if w or u:
                ceil_hits += 1
        rows.append(
            {
                "definition": label,
                "roots_qualified": n_q,
                "floor_roots_exposed": floor_hits,
                "floor_share": round(floor_hits / n_q, 4) if n_q else 0.0,
                "floor_wilson_95ci": list(wilson_ci(floor_hits, n_q) or []),
                "ceiling_with_missing_roots": ceil_hits,
                "ceiling_share": round(ceil_hits / n_q, 4) if n_q else 0.0,
                "ceiling_wilson_95ci": list(wilson_ci(ceil_hits, n_q) or []),
            }
        )
    return {
        "min_root_score": min_root_score,
        "roots_qualified": n_q,
        "definitions": rows,
    }


def analyze_dataset(dataset: dict[str, Any], max_depth: int | None = None) -> dict[str, Any]:
    """Compute Q1-Q3 tables, Wilson CIs, sensitivity bounds, depth curves, and GUAC summary."""
    nodes_by_purl: dict[str, dict[str, Any]] = {n["purl"]: n for n in dataset["nodes"]}
    ecosystems = ["CARGO", "PYPI", "NPM"]

    # 1. Per-root summary & filtered dependency views
    project_summaries: list[dict[str, Any]] = []
    dep_instances_by_eco: dict[str, list[tuple[dict[str, Any], int, str]]] = {e: [] for e in ecosystems}
    roots_reaching_pkg: dict[tuple[str, str], set[str]] = {}
    direct_roots_reaching_pkg: dict[tuple[str, str], set[str]] = {}

    for root in dataset["roots"]:
        eco = root["ecosystem"]
        root_purl = make_purl(eco, root["name"], root["version"])
        root_node = nodes_by_purl[root_purl]

        dep_nodes: list[tuple[dict[str, Any], int]] = []
        depth_counts: Counter[int] = Counter()
        depth_unknowns: Counter[int] = Counter()

        for n in root["nodes"]:
            d = int(n["depth"])
            if d == 0:
                continue
            if max_depth is not None and d > max_depth:
                continue
            npurl = make_purl(n["ecosystem"], n["name"], n["version"])
            full_node = nodes_by_purl[npurl]
            dep_nodes.append((full_node, d))
            depth_counts[d] += 1
            if full_node["scorecard_status"] != "scored":
                depth_unknowns[d] += 1
            dep_instances_by_eco[eco].append((full_node, d, root["project_id"]))
            roots_reaching_pkg.setdefault((n["ecosystem"], n["name"]), set()).add(root["project_id"])
            if d == 1:
                direct_roots_reaching_pkg.setdefault((n["ecosystem"], n["name"]), set()).add(root["project_id"])

        dep_scores = [fn["scorecard_aggregate"] for fn, _ in dep_nodes]
        low5, scored_cnt, obs_cnt = coverage_triplet(dep_scores, 5.0)
        osv_dep_cnt = sum(1 for fn, _ in dep_nodes if fn["osv_vuln_count"] > 0)

        unknown_share_by_depth = {
            str(d): round(depth_unknowns[d] / cnt, 4) if cnt else 0.0
            for d, cnt in sorted(depth_counts.items())
        }
        dep_count_by_depth = {str(d): cnt for d, cnt in sorted(depth_counts.items())}

        project_summaries.append(
            {
                "project_id": root["project_id"],
                "ecosystem": eco,
                "package": root["name"],
                "version": root["version"],
                "repo_url": root_node["repo_url"],
                "stratum": root["stratum"],
                "tree_size_band": _tree_size_band(obs_cnt),
                "in_criticality_snapshot": root_node["in_criticality_snapshot"],
                "criticality_score_202507": root_node["criticality_score_202507"],
                "retrieved_at": root["retrieved_at"],
                "scorecard_status": root_node["scorecard_status"],
                "scorecard_aggregate": root_node["scorecard_aggregate"],
                "scorecard_version": root_node["scorecard_version"],
                "scorecard_date": root_node["scorecard_date"],
                "depsdev_graph_status": root["depsdev_graph_status"],
                "depsdev_reported_deps": root.get("depsdev_reported_deps"),
                "dep_graph_source": root["dep_graph_source"],
                "dep_graph_status": root["dep_graph_status"],
                "syft_ran": root["syft_ran"],
                "syft_component_count": root["syft_component_count"],
                "total_deps": obs_cnt,
                "direct_deps": depth_counts.get(1, 0),
                "transitive_deps": sum(cnt for d, cnt in depth_counts.items() if d >= 2),
                "dep_count_by_depth_json": json.dumps(dep_count_by_depth, sort_keys=True),
                "deps_scored_count": scored_cnt,
                "deps_unknown_count": obs_cnt - scored_cnt,
                "deps_below_5_count": low5,
                "deps_with_osv_count": osv_dep_cnt,
                "unknown_share_by_depth_json": json.dumps(unknown_share_by_depth, sort_keys=True),
            }
        )

    # 2. Toolchain & Missing-Data Summary per Ecosystem
    toolchain_summary: dict[str, Any] = {}
    for eco in ecosystems:
        eco_roots = [r for r in dataset["roots"] if r["ecosystem"] == eco]
        eco_nodes = [n for n in dataset["nodes"] if n["ecosystem"] == eco]
        unknown_owners = Counter(
            n["repo_owner"] for n in eco_nodes
            if n["scorecard_status"] != "scored" and n["repo_owner"]
        )
        scored_n = sum(1 for n in eco_nodes if n["scorecard_status"] == "scored")
        no_res_n = sum(1 for n in eco_nodes if n["scorecard_status"] == "no_result")
        unmapped_n = sum(1 for n in eco_nodes if n["scorecard_status"] == "unmapped_repo")
        non_gh_n = sum(1 for n in eco_nodes if n["scorecard_status"] == "not_github")
        inconcl_n = sum(1 for n in eco_nodes if n["scorecard_status"] == "inconclusive")
        total_n = len(eco_nodes)
        toolchain_summary[eco] = {
            "roots_total": len(eco_roots),
            "depsdev_graph_ok": sum(1 for r in eco_roots if r["depsdev_graph_status"] == "ok"),
            "depsdev_graph_failed": sum(1 for r in eco_roots if r["depsdev_graph_status"] != "ok"),
            "fallback_recovered": sum(1 for r in eco_roots if r["dep_graph_source"] == "cargo_lock_syft"),
            "syft_sboms_generated": sum(1 for r in eco_roots if r["syft_ran"]),
            "roots_in_criticality_snapshot": sum(
                1 for ps in project_summaries if ps["ecosystem"] == eco and ps["in_criticality_snapshot"]
            ),
            "unique_package_versions": total_n,
            "nodes_scored": scored_n,
            "nodes_no_scorecard_result": no_res_n,
            "nodes_unmapped_repo": unmapped_n,
            "nodes_non_github": non_gh_n,
            "nodes_inconclusive": inconcl_n,
            "nodes_unmapped_or_non_github": unmapped_n + non_gh_n,
            "missing_scorecard_share": round((total_n - scored_n) / total_n, 4) if total_n else 0.0,
            "missing_scorecard_wilson_95ci": list(wilson_ci(total_n - scored_n, total_n) or []),
            "top_unknown_repo_owners": unknown_owners.most_common(3),
        }

    # 3. Q1: Per-check Scorecard failures & -1 inconclusive rate with Wilson 95% CIs
    all_check_names: set[str] = set()
    repos_by_eco: dict[str, dict[str, dict[str, Any]]] = {e: {} for e in ecosystems}
    for n in dataset["nodes"]:
        if n["repo_url"] and n["scorecard_status"] == "scored":
            repos_by_eco[n["ecosystem"]][n["repo_url"]] = n
            all_check_names.update(n["scorecard_checks"].keys())

    q1_checks: dict[str, dict[str, Any]] = {}
    for chk in sorted(all_check_names):
        q1_checks[chk] = {}
        for eco in ecosystems:
            repo_nodes = list(repos_by_eco[eco].values())
            total_repos = len(repo_nodes)
            vals = [rn["scorecard_checks"].get(chk) for rn in repo_nodes if chk in rn["scorecard_checks"]]
            minus_one = sum(1 for v in vals if v == -1)
            scored_vals = [v for v in vals if v is not None and v >= 0]
            below_5 = sum(1 for v in scored_vals if v < 5)
            q1_checks[chk][eco] = {
                "repos_evaluated": total_repos,
                "below_5": below_5,
                "scored_0_to_10": len(scored_vals),
                "inconclusive_minus_1": minus_one,
                "check_coverage_share": round(len(scored_vals) / total_repos, 4) if total_repos else None,
                "fail_rate_among_scored": round(below_5 / len(scored_vals), 4) if scored_vals else None,
                "fail_rate_wilson_95ci": list(wilson_ci(below_5, len(scored_vals)) or []),
                "naive_fail_rate_if_minus1_as_zero": round((below_5 + minus_one) / total_repos, 4) if total_repos else None,
            }

    # 4. Q2a: Hidden Inherited Risk Sensitivity Table across cutoffs (4.0, 5.0, 6.0, 7.0, 8.0)
    cutoffs = [4.0, 5.0, 6.0, 7.0, 8.0]
    q2_sensitivity: dict[str, dict[str, Any]] = {}
    for cutoff in cutoffs:
        ckey = f"{cutoff:.1f}"
        q2_sensitivity[ckey] = {}
        for eco in ecosystems:
            eco_roots = [r for r in dataset["roots"] if r["ecosystem"] == eco]
            well_scored_roots = 0
            roots_with_low_dep = 0
            roots_with_osv_dep = 0
            all_dep_scores_for_well_scored: list[float | None] = []

            for r in eco_roots:
                rpurl = make_purl(eco, r["name"], r["version"])
                rnode = nodes_by_purl[rpurl]
                rscore = rnode["scorecard_aggregate"]
                if rscore is None or rscore < cutoff:
                    continue
                well_scored_roots += 1
                dnodes = [
                    nodes_by_purl[make_purl(n["ecosystem"], n["name"], n["version"])]
                    for n in r["nodes"]
                    if int(n["depth"]) > 0 and (max_depth is None or int(n["depth"]) <= max_depth)
                ]
                dscores = [dn["scorecard_aggregate"] for dn in dnodes]
                all_dep_scores_for_well_scored.extend(dscores)
                low_c, _, _ = coverage_triplet(dscores, cutoff)
                if low_c > 0:
                    roots_with_low_dep += 1
                if any(dn["osv_vuln_count"] > 0 for dn in dnodes):
                    roots_with_osv_dep += 1

            low_tot, scored_tot, obs_tot = coverage_triplet(all_dep_scores_for_well_scored, cutoff)
            unknown_tot = obs_tot - scored_tot
            q2_sensitivity[ckey][eco] = {
                "roots_meeting_cutoff": well_scored_roots,
                "roots_inheriting_low_score_dep": roots_with_low_dep,
                "roots_inheriting_low_dep_share": (
                    round(roots_with_low_dep / well_scored_roots, 4) if well_scored_roots else None
                ),
                "roots_inheriting_low_dep_wilson_95ci": list(
                    wilson_ci(roots_with_low_dep, well_scored_roots) or []
                ),
                "roots_inheriting_osv_vuln_dep": roots_with_osv_dep,
                "dep_triplet_low_scored_observed": [low_tot, scored_tot, obs_tot],
                "best_case_low_dep_share": round(low_tot / obs_tot, 4) if obs_tot else 0.0,
                "worst_case_low_dep_share": round((low_tot + unknown_tot) / obs_tot, 4) if obs_tot else 0.0,
            }

    # 5. Q2b: Cumulative Depth Curve (within <=1, <=2, <=3, <=5, full hops) + Bucket Breakdown
    q2_by_depth: dict[str, dict[str, Any]] = {}
    q2_cumulative_depth_curve: dict[str, list[dict[str, Any]]] = {}
    for eco in ecosystems:
        buckets: dict[str, list[dict[str, Any]]] = {"depth_1": [], "depth_2": [], "depth_3_plus": []}
        for fn, d, _ in dep_instances_by_eco[eco]:
            bkey = "depth_1" if d == 1 else ("depth_2" if d == 2 else "depth_3_plus")
            buckets[bkey].append(fn)
        q2_by_depth[eco] = {}
        for bkey, fn_list in buckets.items():
            low_b, sc_b, obs_b = coverage_triplet([x["scorecard_aggregate"] for x in fn_list], 5.0)
            osv_b = sum(1 for x in fn_list if x["osv_vuln_count"] > 0)
            q2_by_depth[eco][bkey] = {
                "low_below_5": low_b,
                "scored": sc_b,
                "observed": obs_b,
                "unknown_share": round((obs_b - sc_b) / obs_b, 4) if obs_b else 0.0,
                "osv_affected_instances": osv_b,
            }

        eco_roots = [r for r in dataset["roots"] if r["ecosystem"] == eco]
        curve: list[dict[str, Any]] = []
        for hop_cap in (1, 2, 3, 5, 99):
            roots_exposed_low5 = 0
            roots_exposed_osv = 0
            for r in eco_roots:
                dnodes = [
                    nodes_by_purl[make_purl(n["ecosystem"], n["name"], n["version"])]
                    for n in r["nodes"]
                    if 0 < int(n["depth"]) <= hop_cap
                ]
                low_r, _, _ = coverage_triplet([dn["scorecard_aggregate"] for dn in dnodes], 5.0)
                if low_r > 0:
                    roots_exposed_low5 += 1
                if any(dn["osv_vuln_count"] > 0 for dn in dnodes):
                    roots_exposed_osv += 1
            curve.append(
                {
                    "max_hops": "full" if hop_cap == 99 else hop_cap,
                    "roots_total": len(eco_roots),
                    "roots_with_below_5_dep": roots_exposed_low5,
                    "roots_with_below_5_share": round(roots_exposed_low5 / len(eco_roots), 4) if eco_roots else 0.0,
                    "roots_with_below_5_wilson_95ci": list(wilson_ci(roots_exposed_low5, len(eco_roots)) or []),
                    "roots_with_osv_dep": roots_exposed_osv,
                }
            )
        q2_cumulative_depth_curve[eco] = curve

    # 6. Confounder check: popularity stratum + explicit tree-size band control
    q2_by_stratum: dict[str, Any] = {}
    for stratum in ("popular_critical", "long_tail"):
        s_rows = [ps for ps in project_summaries if ps["stratum"] == stratum]
        scored_roots = [ps["scorecard_aggregate"] for ps in s_rows if ps["scorecard_aggregate"] is not None]
        with_low5 = sum(1 for ps in s_rows if ps["deps_below_5_count"] > 0)
        q2_by_stratum[stratum] = {
            "root_count": len(s_rows),
            "mean_root_scorecard": round(sum(scored_roots) / len(scored_roots), 2) if scored_roots else None,
            "mean_total_deps": round(sum(ps["total_deps"] for ps in s_rows) / len(s_rows), 2) if s_rows else 0.0,
            "roots_with_below_5_dep": with_low5,
            "roots_with_below_5_wilson_95ci": list(wilson_ci(with_low5, len(s_rows)) or []),
            "roots_with_osv_dep": sum(1 for ps in s_rows if ps["deps_with_osv_count"] > 0),
        }

    q2_by_tree_size: dict[str, Any] = {}
    for band in ("small_0_to_5", "medium_6_to_25", "large_26_plus"):
        b_rows = [ps for ps in project_summaries if ps["tree_size_band"] == band]
        scored_roots = [ps["scorecard_aggregate"] for ps in b_rows if ps["scorecard_aggregate"] is not None]
        with_low5 = sum(1 for ps in b_rows if ps["deps_below_5_count"] > 0)
        q2_by_tree_size[band] = {
            "root_count": len(b_rows),
            "mean_root_scorecard": round(sum(scored_roots) / len(scored_roots), 2) if scored_roots else None,
            "mean_total_deps": round(sum(ps["total_deps"] for ps in b_rows) / len(b_rows), 2) if b_rows else 0.0,
            "roots_with_below_5_dep": with_low5,
            "roots_with_below_5_share": round(with_low5 / len(b_rows), 4) if b_rows else 0.0,
            "roots_with_below_5_wilson_95ci": list(wilson_ci(with_low5, len(b_rows)) or []),
            "roots_with_osv_dep": sum(1 for ps in b_rows if ps["deps_with_osv_count"] > 0),
        }

    # 7. Q3: Shared Weak Points with concentration measures (Gini + top-5 reach share) & help actions
    nodes_by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for n in dataset["nodes"]:
        nodes_by_pkg.setdefault((n["ecosystem"], n["package"]), []).append(n)

    all_weak_reaches: list[int] = []
    shared_opportunities: list[dict[str, Any]] = []
    for (eco, pkg), reaching_roots in roots_reaching_pkg.items():
        pnodes = nodes_by_pkg.get((eco, pkg), [])
        if not pnodes:
            continue
        rep = pnodes[0]
        checks = rep.get("scorecard_checks") or {}
        missing_practices = [
            p for p in HIGH_LEVERAGE_PRACTICES
            if p in checks and 0 <= checks[p] < 5
        ]
        osv_ids = sorted({vid for pn in pnodes for vid in pn.get("osv_primary_ids", [])})
        agg = rep.get("scorecard_aggregate")
        is_weak_or_vuln = (agg is not None and agg < 5.0) or bool(osv_ids) or len(missing_practices) >= 4
        if not is_weak_or_vuln:
            continue

        reach_n = len(reaching_roots)
        direct_n = len(direct_roots_reaching_pkg.get((eco, pkg), set()))
        all_weak_reaches.append(reach_n)

        if reach_n >= 2:
            shared_opportunities.append(
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "versions_observed": sorted({pn["version"] for pn in pnodes}),
                    "downstream_roots_reached": reach_n,
                    "direct_roots_reached": direct_n,
                    "transitive_only_roots_reached": reach_n - direct_n,
                    "scorecard_status": rep["scorecard_status"],
                    "scorecard_aggregate": agg,
                    "public_osv_advisories": osv_ids,
                    "support_opportunities_below_5": missing_practices,
                    "suggested_help_actions": [
                        f"{p}: {PRACTICE_HELP_ACTIONS[p]}"
                        for p in missing_practices[:3]
                        if p in PRACTICE_HELP_ACTIONS
                    ],
                }
            )

    shared_opportunities.sort(
        key=lambda x: (-x["downstream_roots_reached"], len(x["public_osv_advisories"]) == 0, x["package"])
    )

    sorted_reaches_desc = sorted(all_weak_reaches, reverse=True)
    total_weak_reach = sum(sorted_reaches_desc)
    top5_share = round(sum(sorted_reaches_desc[:5]) / total_weak_reach, 4) if total_weak_reach else 0.0
    q3_concentration = {
        "total_weak_or_vuln_packages_in_trees": len(all_weak_reaches),
        "shared_by_2_or_more_roots": len(shared_opportunities),
        "total_root_package_exposures": total_weak_reach,
        "top_5_packages_exposure_share": top5_share,
        "gini_over_weak_package_reach": gini_coefficient(all_weak_reaches),
    }

    # 8. GUAC-compatible relational summary
    guac_summary = {
        "ontology_version": "GUAC-v1-compatible",
        "package_purl_nodes": len(dataset["nodes"]),
        "is_dependency_edges": len(dataset["edges"]),
        "certify_scorecard_records": sum(1 for n in dataset["nodes"] if n["scorecard_status"] == "scored"),
        "certify_vuln_records": sum(n["osv_vuln_count"] for n in dataset["nodes"]),
    }

    q2_weak_definition_sweep = {
        "all_ecosystems_root_ge_5": _weak_definition_rows(dataset["roots"], nodes_by_purl, 5.0, max_depth=max_depth),
        "cargo_root_ge_5": _weak_definition_rows(
            [r for r in dataset["roots"] if r["ecosystem"] == "CARGO"],
            nodes_by_purl,
            5.0,
            max_depth=max_depth,
        ),
        "all_ecosystems_root_ge_7": _weak_definition_rows(dataset["roots"], nodes_by_purl, 7.0, max_depth=max_depth),
    }

    return {
        "schema_version": "0.3.0",
        "retrieved_at": dataset["retrieved_at"],
        "max_depth_filter": max_depth,
        "weekly_omitted_scorecard_checks": list(WEEKLY_OMITTED_CHECKS),
        "scorecard_heuristic_disclaimer": (
            "OpenSSF Scorecard checks are automated heuristics, not a security verdict on maintainers. "
            "Inconclusive (-1) checks indicate practice data could not be detected via GitHub APIs."
        ),
        "toolchain_and_coverage": toolchain_summary,
        "q1_check_failures_by_ecosystem": q1_checks,
        "q2_cutoff_sensitivity": q2_sensitivity,
        "q2_weak_definition_sweep": q2_weak_definition_sweep,
        "q2_depth_curve": q2_by_depth,
        "q2_cumulative_depth_curve": q2_cumulative_depth_curve,
        "q2_popularity_stratum_comparison": q2_by_stratum,
        "q2_tree_size_band_control": q2_by_tree_size,
        "q3_concentration": q3_concentration,
        "q3_shared_support_opportunities": shared_opportunities[:20],
        "guac_join_summary": guac_summary,
        "project_summaries": project_summaries,
    }


def export_csv_and_reports(dataset: dict[str, Any], analysis: dict[str, Any], out_dir: Path) -> None:
    """Write projects_summary.csv, nodes.csv, and analysis.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "analysis.json").write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    proj_rows = analysis["project_summaries"]
    if proj_rows:
        with (out_dir / "projects_summary.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(proj_rows[0].keys()))
            writer.writeheader()
            writer.writerows(proj_rows)

    node_fields = [
        "purl",
        "ecosystem",
        "package",
        "version",
        "repo_url",
        "repo_owner",
        "repo_mapping_source",
        "in_criticality_snapshot",
        "criticality_score_202507",
        "scorecard_status",
        "scorecard_aggregate",
        "osv_vuln_count",
    ]
    with (out_dir / "nodes.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=node_fields)
        writer.writeheader()
        for n in dataset["nodes"]:
            writer.writerow({k: n.get(k) for k in node_fields})


def export_maintainer_cards(
    dataset: dict[str, Any],
    analysis: dict[str, Any],
    cards_dir: Path,
    selected_project_ids: tuple[str, ...] = (
        "cargo:tokio@1.41.0",
        "pypi:requests@2.32.3",
        "npm:express@4.21.1",
    ),
) -> list[Path]:
    """Generate plain-English 1-minute 'What You Inherit' markdown cards for selected roots."""
    cards_dir.mkdir(parents=True, exist_ok=True)
    nodes_by_purl = {n["purl"]: n for n in dataset["nodes"]}
    summary_by_id = {ps["project_id"]: ps for ps in analysis["project_summaries"]}
    written: list[Path] = []

    for root in dataset["roots"]:
        pid = root["project_id"]
        if pid not in selected_project_ids:
            continue
        ps = summary_by_id[pid]
        eco = root["ecosystem"]
        dep_entries: list[dict[str, Any]] = []
        for n in root["nodes"]:
            d = int(n["depth"])
            if d == 0:
                continue
            full = nodes_by_purl[make_purl(n["ecosystem"], n["name"], n["version"])]
            dep_entries.append({"node": full, "depth": d})

        # Pick top 3 inherited dependencies that need attention (public OSV first, then lowest aggregate < 5)
        flagged = [
            e for e in dep_entries
            if e["node"]["osv_vuln_count"] > 0
            or (e["node"]["scorecard_aggregate"] is not None and e["node"]["scorecard_aggregate"] < 5.0)
        ]
        flagged.sort(
            key=lambda e: (
                -e["node"]["osv_vuln_count"],
                e["node"]["scorecard_aggregate"] if e["node"]["scorecard_aggregate"] is not None else 99.0,
                e["depth"],
                e["node"]["package"],
            )
        )
        top3 = flagged[:3]

        unk = ps["deps_unknown_count"]
        unk_verb = "has" if unk == 1 else "have"
        lines = [
            f"# What You Inherit: `{root['name']}@{root['version']}` ({eco})",
            "",
            f"- **Snapshot date:** `{root['retrieved_at']}` (pinned release `{root['version']}`)",
            f"- **Root OpenSSF Scorecard:** `{ps['scorecard_aggregate']}` (`{ps['scorecard_status']}`)",
            f"- **Runtime dependencies observed:** `{ps['total_deps']}` (`{ps['direct_deps']}` direct, `{ps['transitive_deps']}` transitive; dev-only edges excluded)",
            f"- **Dependencies scored by Scorecard:** `{ps['deps_scored_count']} / {ps['total_deps']}` (`{unk}` {unk_verb} no public Scorecard result yet)",
            f"- **Runtime dependencies with Scorecard `< 5.0`:** `{ps['deps_below_5_count']}`",
            f"- **Runtime dependencies with public OSV advisories:** `{ps['deps_with_osv_count']}`",
            "",
            "## Top Inherited Areas to Check (Runtime Tree Only)",
            "",
        ]
        if not top3:
            lines.append("No runtime dependencies in this snapshot scored below `5.0` or matched a public OSV advisory.")
        else:
            lines.append("| Package | Hops from Root | Scorecard | Public OSV IDs | Practical Next Step |")
            lines.append("| :--- | :---: | :---: | :--- | :--- |")
            for e in top3:
                nd = e["node"]
                checks = nd.get("scorecard_checks") or {}
                low_chks = [p for p in HIGH_LEVERAGE_PRACTICES if p in checks and 0 <= checks[p] < 5]
                if nd["osv_primary_ids"]:
                    step = f"Check if advisory applies to your usage and bump to a fixed release ({', '.join(nd['osv_primary_ids'])})"
                elif low_chks:
                    first_p = low_chks[0]
                    step = f"Upstream help opportunity ({first_p}): {PRACTICE_HELP_ACTIONS.get(first_p, 'review check')}"
                else:
                    step = "Review automated Scorecard check details before acting"
                osv_str = ", ".join(nd["osv_primary_ids"]) if nd["osv_primary_ids"] else "None"
                sc_str = str(nd["scorecard_aggregate"]) if nd["scorecard_aggregate"] is not None else nd["scorecard_status"]
                lines.append(f"| `{nd['package']}@{nd['version']}` | {e['depth']} | `{sc_str}` | {osv_str} | {step} |")

        lines.extend(
            [
                "",
                "## How to Read This Card",
                "",
                "- **Runtime only:** Development and test-only dependencies are excluded so you see packages shipped to downstream users.",
                "- **Heuristics, not blame:** OpenSSF Scorecard checks detect public GitHub configuration signals. A low score or `-1` (inconclusive) does not mean a maintainer is careless or that a package is insecure.",
                "- **Only public OSV advisories:** This card lists advisories already published in `osv.dev`.",
                "",
            ]
        )
        fname = cards_dir / f"{eco.lower()}_{root['name']}_{root['version']}.md"
        fname.write_text("\n".join(lines), encoding="utf-8")
        written.append(fname)

    return written


def export_one_page_visual_summary(
    cargo_audit: dict[str, Any],
    docs_dir: Path,
    analysis: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Generate a deterministic SVG comparison chart and 1-page plain-English SUMMARY.md."""
    charts_dir = docs_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)
    svg_path = charts_dir / "cargo_runtime_vs_depsdev.svg"
    summary_md_path = docs_dir / "SUMMARY.md"

    gt_rows = cargo_audit.get("ten_crate_ground_truth") or cargo_audit.get("eight_root_ground_truth") or []
    ok_gt = [r for r in gt_rows if r.get("depsdev_status") == "ok"]
    max_val = max((int(r["depsdev_transitive"] or 0) for r in ok_gt), default=80)
    scale_max = max(80, ((max_val + 9) // 10) * 10)

    width = 780
    left_label_w = 210
    bar_area_w = 470
    row_h = 56
    top_pad = 78
    bottom_pad = 44
    height = top_pad + len(ok_gt) * row_h + bottom_pad

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="deps.dev vs true runtime dependencies on Cargo crates">',
        '  <rect width="100%" height="100%" fill="#ffffff" rx="8"/>',
        '  <text x="24" y="30" font-family="system-ui, -apple-system, sans-serif" font-size="16" font-weight="700" fill="#111827">Cargo Dependency Counts: deps.dev Tree vs. True Runtime (cargo tree --edges normal)</text>',
        '  <rect x="24" y="46" width="14" height="14" fill="#d97706" rx="2"/>',
        '  <text x="44" y="58" font-family="system-ui, -apple-system, sans-serif" font-size="12" fill="#374151">deps.dev :dependencies (includes root dev &amp; optional edges)</text>',
        '  <rect x="420" y="46" width="14" height="14" fill="#059669" rx="2"/>',
        '  <text x="440" y="58" font-family="system-ui, -apple-system, sans-serif" font-size="12" fill="#374151">Runtime (cargo tree --edges normal, default features)</text>',
    ]

    for idx, row in enumerate(ok_gt):
        y = top_pad + idx * row_h
        dd_v = int(row["depsdev_transitive"] or 0)
        rt_v = int(
            row.get("cargo_tree_edges_normal_host")
            if row.get("cargo_tree_edges_normal_host") is not None
            else (row.get("cargo_metadata_normal") or 0)
        )
        dd_w = max(2, round((dd_v / scale_max) * bar_area_w)) if dd_v > 0 else 2
        rt_w = max(2, round((rt_v / scale_max) * bar_area_w)) if rt_v > 0 else 2

        svg_lines.extend(
            [
                f'  <line x1="24" y1="{y - 8}" x2="{width - 24}" y2="{y - 8}" stroke="#f3f4f6" stroke-width="1"/>',
                f'  <text x="24" y="{y + 16}" font-family="ui-monospace, SFMono-Regular, monospace" font-size="12.5" font-weight="600" fill="#111827">{row["crate"]}</text>',
                f'  <rect x="{left_label_w}" y="{y + 2}" width="{dd_w}" height="15" fill="#d97706" rx="3"/>',
                f'  <text x="{left_label_w + dd_w + 8}" y="{y + 14}" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="600" fill="#92400e">{dd_v}</text>',
                f'  <rect x="{left_label_w}" y="{y + 21}" width="{rt_w}" height="15" fill="#059669" rx="3"/>',
                f'  <text x="{left_label_w + rt_w + 8}" y="{y + 33}" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="600" fill="#065f46">{rt_v}</text>',
            ]
        )

    svg_lines.extend(
        [
            f'  <text x="24" y="{height - 14}" font-family="system-ui, -apple-system, sans-serif" font-size="11" fill="#6b7280">Source: data/cargo_audit_summary.json (checked 2026-12-07; 4 of 10 crates omitted here because deps.dev returned "no candidates found").</text>',
            "</svg>",
            "",
        ]
    )
    svg_path.write_text("\n".join(svg_lines), encoding="utf-8")

    md_lines = [
        "# One-Page Summary: Why Dependency Graph Provenance Changes Inherited Risk",
        "",
        "**Plain-English takeaway:** When we measure whether a well-scored open source project inherits risk from its dependencies, the answer depends heavily on **how the dependency tree is built**. Across **50 sampled Rust (`Cargo`) crates**, Google's `deps.dev` API failed with errors on **`24 / 50` (`48.0%`)** — and on the `26` crates where it returned a tree, it expanded test-only `[dev-dependencies]` on **`14 / 14` (`100.0%`)** of crates that declared them (median **`+15.5` extra packages**, max `66`).",
        "",
        "On our pilot roots where `deps.dev` returned a tree, switching from `deps.dev` to true runtime lockfiles flips public **OSV vulnerability exposure from `3 / 4` projects down to `0 / 4`** and reduces `< 5.0` OpenSSF Scorecard dependency hits **13x (`52` down to `4`)**.",
        "",
        "![Cargo deps.dev vs runtime dependency counts](./charts/cargo_runtime_vs_depsdev.svg)",
        "",
        "## 10-Crate Ground-Truth Comparison (`2026-12-07`)",
        "",
        "| Crate | `deps.dev` Tree | Drop Root Dev Edges | `cargo tree --edges normal` (Host) | `cargo metadata` (`normal`, All Targets) | `Cargo.lock` (`normal + build`) | `Syft v1.57.2` SBOM Libraries |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in gt_rows:
        dd_cell = str(r["depsdev_transitive"]) if r["depsdev_status"] == "ok" else f"`error` ({r['depsdev_error'].split(':')[0]})"
        drop_cell = str(r["depsdev_after_dropping_root_dev"]) if r["depsdev_after_dropping_root_dev"] is not None else "—"
        ct_cell = str(r.get("cargo_tree_edges_normal_host")) if r.get("cargo_tree_edges_normal_host") is not None else "—"
        cm_cell = str(r.get("cargo_metadata_normal")) if r.get("cargo_metadata_normal") is not None else "—"
        cl_cell = str(r.get("cargo_lock_deps")) if r.get("cargo_lock_deps") is not None else "—"
        sy_cell = str(r.get("syft_library_deps_excl_root")) if r.get("syft_library_deps_excl_root") is not None else "—"
        md_lines.append(f"| `{r['crate']}` | {dd_cell} | {drop_cell} | **{ct_cell}** | {cm_cell} | {cl_cell} | {sy_cell} |")

    md_lines.extend(
        [
            "",
            "**Where the tools differ (answering BEAR's Depth & Missing-Data questions):**",
            "- **`cargo tree --edges normal` vs. `cargo metadata`:** `cargo tree` filters to the current host OS/arch by default, whereas `cargo metadata` (without `--filter-platform`) and `Cargo.lock` include cross-platform target branches (e.g., Windows/WASI bindings).",
            "- **`Cargo.lock` vs. `Syft` CycloneDX SBOM:** Match **100% (`10/10`)** once Syft's `1` `type: \"file\"` lockfile entry is excluded; both capture `normal + build` (`+6` `build.rs` crates on `reqwest@0.12.5`, `+13` on `ring@0.17.14`).",
            "- **Fair reporting rule:** Never attribute test-only advisories or inconclusive (`-1`) Scorecard checks to maintainers as security failures. See [`REPORTING_PRINCIPLES.md`](./REPORTING_PRINCIPLES.md).",
        ]
    )

    sweep = (analysis or {}).get("q2_weak_definition_sweep") or {}
    all5 = (sweep.get("all_ecosystems_root_ge_5") or {}).get("definitions") or []
    cargo5 = {d["definition"]: d for d in ((sweep.get("cargo_root_ge_5") or {}).get("definitions") or [])}
    if all5:
        md_lines.extend(
            [
                "",
                "## Threshold Sweep With Explicit Missing-Data Bounds (`Scorecard >= 5.0`, Runtime Trees)",
                "",
                "Unlike analyses that silently count unscored dependencies as safe (optimistic floor only), we show both `[naive_floor, missing_data_ceiling]`. Note: using a higher `>= 7.0` cutoff drops all `8/8` Cargo roots (`tokio` `6.7`, `clap` `6.6`).",
                "",
                "| Weak Dependency Definition | Multi-Eco Floor (`n=13`, unknown=safe) | Multi-Eco Ceiling (unknown=unverified) | Cargo-Only Floor -> Ceiling (`n=5` roots `>= 5.0`) |",
                "| :--- | :---: | :---: | :---: |",
            ]
        )
        for row in all5:
            crow = cargo5.get(row["definition"], {})
            f_str = f"`{row['floor_roots_exposed']}/{row['roots_qualified']}` (`{row['floor_share']*100:.1f}%`)"
            c_str = f"`{row['ceiling_with_missing_roots']}/{row['roots_qualified']}` (`{row['ceiling_share']*100:.1f}%`)"
            if crow:
                cr_str = (
                    f"`{crow['floor_roots_exposed']}/{crow['roots_qualified']}` (`{crow['floor_share']*100:.0f}%`) -> "
                    f"`{crow['ceiling_with_missing_roots']}/{crow['roots_qualified']}` (`{crow['ceiling_share']*100:.0f}%`)"
                )
            else:
                cr_str = "—"
            md_lines.append(f"| `{row['definition']}` | {f_str} | {c_str} | {cr_str} |")

    md_lines.append("")
    summary_md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return svg_path, summary_md_path
