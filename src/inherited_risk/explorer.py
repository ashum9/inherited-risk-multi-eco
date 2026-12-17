"""Generate the zero-backend, offline-ready Fair Support Card & Threshold Explorer (HTML).

Built on the design-taste-frontend daylight design system:
- Dealt stone-blueprint palette (#dfdedb ground, #26251e ink, #2456d6 accent) + Host Grotesk & JetBrains Mono
- Centred product hero frame on lit sky ground, app-frame interactive workbench, counter-rolls dataset proof,
  GPU compositor scaleX threshold sweep bars, dependency search matrix, and spring swipe-to-dismiss Inspector Sheet
- Full reduced-motion, reduced-transparency, high-contrast, keyboard, and 320px-1440px responsive support
"""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path
import subprocess
from typing import Any

from .excalidraw_flowcharts import generate_excalidraw_flowcharts
from .models import make_purl

REPO_BASE_URL = "https://github.com/ashum9/inherited-risk-multi-eco"


def _git_short_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return "main"


def _load_top_leaking_crates(cargo_audit_csv: Path | None) -> list[dict[str, Any]]:
    """Read verified leaking Cargo crates from data/cargo_audit_50.csv (sorted by leaked nodes)."""
    if not cargo_audit_csv or not cargo_audit_csv.exists():
        return []
    leakers: list[dict[str, Any]] = []
    with cargo_audit_csv.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if row.get("leaks_dev_deps") != "True":
                continue
            extra = int(row.get("extra_nodes_from_dev_leak") or 0)
            dd_total = int(row.get("depsdev_transitive_count") or 0)
            after_drop = int(row.get("depsdev_after_dropping_root_dev_count") or 0)
            leakers.append(
                {
                    "crate": row["crate"],
                    "depsdev_total": dd_total,
                    "after_drop_dev": after_drop,
                    "extra_dev_nodes": extra,
                    "leaked_names": [
                        x for x in (row.get("leaked_direct_dev_names") or "").split(";") if x
                    ],
                }
            )
    leakers.sort(key=lambda x: (-x["extra_dev_nodes"], -x["depsdev_total"], x["crate"]))
    return leakers


def _build_explorer_payload(
    dataset: dict[str, Any],
    analysis: dict[str, Any],
    cargo_audit: dict[str, Any],
    sbom_audit: dict[str, Any] | None = None,
    cargo_audit_csv: Path | None = None,
    capacity_truth: dict[str, Any] | None = None,
    guac_live: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble compact, self-contained JSON payload embedded safely inside the static HTML."""
    nodes_by_purl = {n["purl"]: n for n in dataset["nodes"]}
    summary_by_id = {ps["project_id"]: ps for ps in analysis["project_summaries"]}
    delta_by_crate = {
        d["crate"]: d for d in (cargo_audit.get("roots_runtime_vs_depsdev_delta") or [])
    }
    gt_by_crate = {
        g["crate"]: g for g in (cargo_audit.get("ten_crate_ground_truth") or [])
    }

    slim_nodes: dict[str, dict[str, Any]] = {}
    for purl, n in nodes_by_purl.items():
        checks = n.get("scorecard_checks") or {}
        slim_nodes[purl] = {
            "purl": purl,
            "ecosystem": n["ecosystem"],
            "package": n["package"],
            "version": n["version"],
            "repo_url": n["repo_url"],
            "scorecard_status": n["scorecard_status"],
            "scorecard_aggregate": n["scorecard_aggregate"],
            "checks": {
                k: checks[k]
                for k in (
                    "Maintained",
                    "Code-Review",
                    "Branch-Protection",
                    "Pinned-Dependencies",
                    "SAST",
                    "Fuzzing",
                    "Security-Policy",
                    "Token-Permissions",
                    "Packaging",
                    "Signed-Releases",
                )
                if k in checks
            },
            "osv_vuln_count": n["osv_vuln_count"],
            "osv_primary_ids": n.get("osv_primary_ids") or [],
        }

    roots_payload: list[dict[str, Any]] = []
    for r in dataset["roots"]:
        pid = r["project_id"]
        ps = summary_by_id[pid]
        ckey = f"{r['name']}@{r['version']}"
        deps = []
        for dn in r["nodes"]:
            d = int(dn["depth"])
            if d == 0:
                continue
            dpurl = make_purl(dn["ecosystem"], dn["name"], dn["version"])
            deps.append({"purl": dpurl, "depth": d})

        roots_payload.append(
            {
                "project_id": pid,
                "ecosystem": r["ecosystem"],
                "name": r["name"],
                "version": r["version"],
                "root_purl": make_purl(r["ecosystem"], r["name"], r["version"]),
                "stratum": r["stratum"],
                "criticality_score_202507": ps.get("criticality_score_202507"),
                "depsdev_graph_status": r["depsdev_graph_status"],
                "depsdev_reported_deps": r.get("depsdev_reported_deps"),
                "dep_graph_source": r["dep_graph_source"],
                "syft_component_count": r.get("syft_component_count"),
                "cargo_delta": delta_by_crate.get(ckey),
                "cargo_gt": gt_by_crate.get(ckey),
                "deps": deps,
            }
        )

    sbom_headline = None
    if sbom_audit:
        sbom_headline = {
            "roots_with_sbom": sbom_audit.get("roots_with_sbom", 24),
            "canonical_indirect_edges_total": sbom_audit.get("canonical_indirect_edges_total", 594),
            "single_pass_natural_indirect_edges_total": sbom_audit.get("single_pass_natural_indirect_edges_total", 183),
            "single_pass_reversed_indirect_edges_total": sbom_audit.get("single_pass_reversed_indirect_edges_total", 131),
            "two_pass_order_invariant_all": sbom_audit.get("two_pass_order_invariant_all", True),
            "guac_shared_packages_ge_2_roots_count": sbom_audit.get("guac_shared_packages_ge_2_roots_count", 65),
        }

    capacity_payload = None
    if capacity_truth:
        repos = capacity_truth.get("repo_records") or []
        weak_repos = [r for r in repos if r.get("canonical_score") is not None and float(r["canonical_score"]) < 5.0]
        funnel = capacity_truth.get("vuln_meaning_funnel") or {}
        pkgs = capacity_truth.get("package_provenance") or []
        att_pkgs = [p for p in pkgs if int(p.get("verified_attestations") or 0) > 0]
        wf_repos = [r for r in repos if int(r.get("workflows") or 0) > 0]
        capacity_payload = {
            "snapshot_date": capacity_truth.get("snapshot_date", "2026-12-17"),
            "caf_window": capacity_truth.get("caf_window", ["2025-12-01", "2026-11-30"]),
            "total_repos": len(repos),
            "weak_repos": len(weak_repos),
            "weak_caf_le1": sum(1 for r in weak_repos if int(r["caf"]) <= 1),
            "weak_caf_3plus": sum(1 for r in weak_repos if int(r["caf"]) >= 3),
            "with_workflows": len(wf_repos),
            "fully_pinned": sum(1 for r in wf_repos if int(r["fully_pinned"]) == 1),
            "all_three_verifiable": sum(
                1 for r in repos if int(r["fully_pinned"]) and int(r["sigstore_sign"]) and int(r["provenance"])
            ),
            "pull_request_target": sum(1 for r in repos if int(r["pull_request_target"]) == 1),
            "case_404_recovered": sum(1 for r in repos if int(r["case_404_recovered"]) == 1),
            "uppercase_repos": sum(1 for r in repos if int(r["has_uppercase"]) == 1),
            "threshold_5_flips": sum(1 for r in repos if int(r["threshold_5_flip"]) == 1),
            "attested_pkgs": len(att_pkgs),
            "attested_sr_miss": sum(1 for p in att_pkgs if p.get("live_signed_releases") in (-1, 0, None)),
            "osv_total": int(funnel.get("unique_osv_advisories") or 0),
            "cves_mapped": int(funnel.get("unique_cves_mapped") or 0),
            "go_vulns_total": int(funnel.get("go_osv_dep_vulns_total") or 0),
            "go_vulns_reachable": int(funnel.get("go_osv_dep_vulns_reachable") or 0),
            "epss_ge_0_10": int(funnel.get("advisories_epss_ge_0_10") or 0),
            "cisa_kev": int(funnel.get("advisories_in_cisa_kev") or 0),
            "repos": [
                {
                    "slug": r["canonical_slug"],
                    "score": r.get("canonical_score"),
                    "dd": r.get("depsdev_score"),
                    "caf": int(r["caf"]),
                    "commits": int(r["human_commits"]),
                    "arch": int(r["is_archived"]),
                    "quad": r["support_quadrant"],
                    "pin": int(r["fully_pinned"]),
                    "c404": int(r["case_404_recovered"]),
                    "flip": int(r["threshold_5_flip"]),
                }
                for r in sorted(
                    repos,
                    key=lambda x: (
                        0 if (x.get("canonical_score") is not None and float(x["canonical_score"]) < 5.0) else 1,
                        float(x["canonical_score"]) if x.get("canonical_score") is not None else 99.0,
                        int(x["caf"]),
                        x["canonical_slug"].lower(),
                    ),
                )
            ],
        }

    return {
        "retrieved_at": dataset["retrieved_at"],
        "audit_date": cargo_audit.get("audit_date", "2026-12-07"),
        "repo_url": REPO_BASE_URL,
        "git_commit": _git_short_commit(),
        "roots": roots_payload,
        "nodes": slim_nodes,
        "weak_sweep": analysis.get("q2_weak_definition_sweep") or {},
        "cargo_audit_headline": {
            "sample_size": cargo_audit.get("sample_size", 50),
            "depsdev_error_count": cargo_audit.get("depsdev_error_count", 24),
            "depsdev_ok_count": cargo_audit.get("depsdev_ok_count", 26),
            "leaking_crates_count": cargo_audit.get("leaking_crates_count", 14),
            "ok_crates_declaring_dev_only_deps": cargo_audit.get("ok_crates_declaring_dev_only_deps", 14),
            "total_extra_nodes_across_leaking": cargo_audit.get("total_extra_nodes_across_leaking", 380),
        },
        "cargo_leaking_crates": _load_top_leaking_crates(cargo_audit_csv),
        "cargo_pilot_deltas": cargo_audit.get("roots_runtime_vs_depsdev_delta") or [],
        "sbom_audit_headline": sbom_headline,
        "capacity_audit": capacity_payload,
        "guac_live": guac_live,
    }


def generate_explorer_html(
    dataset: dict[str, Any],
    analysis: dict[str, Any],
    cargo_audit: dict[str, Any],
    out_paths: tuple[Path, ...],
    *,
    sbom_audit: dict[str, Any] | None = None,
    cargo_audit_csv: Path | None = None,
    capacity_truth: dict[str, Any] | None = None,
    guac_live: dict[str, Any] | None = None,
) -> list[Path]:
    """Write a zero-backend interactive HTML explorer to one or more output paths."""
    payload = _build_explorer_payload(
        dataset,
        analysis,
        cargo_audit,
        sbom_audit=sbom_audit,
        cargo_audit_csv=cargo_audit_csv,
        capacity_truth=capacity_truth,
        guac_live=guac_live,
    )
    if out_paths:
        payload["excalidraw_flows"] = generate_excalidraw_flowcharts(
            out_paths[0].parent / "excalidraw"
        )
    embedded_json = json.dumps(payload, separators=(",", ":")).replace("<", "\\u003c")
    repo_url = html.escape(payload["repo_url"])
    git_commit = html.escape(payload["git_commit"])
    retrieved_at = html.escape(payload["retrieved_at"])

    page_title = "BEAR Inherited Risk | Fair Support Card & Threshold Explorer"
    doc = f"""<!doctype html>
<html lang="en" data-type="software" data-radius="soft" data-ground="sky" data-buttons="tonal" data-motion>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="color-scheme" content="light">
  <title>{html.escape(page_title)}</title>
  <meta name="description" content="Explore Scorecard thresholds, lockfile runtime graphs, and maintainer support cards across 24 Cargo, PyPI, and npm dependency trees.">
  <meta property="og:type" content="website">
  <meta property="og:title" content="BEAR Explorer: Open Source Dependency Security Workbench">
  <meta property="og:description" content="Scrub Scorecard cutoffs across 24 pinned Cargo, PyPI, and npm roots and inspect verified runtime edges offline.">
  <meta property="og:image" content="charts/cargo_resolver_impact.png">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="icon" href="assets/icons/github.svg" type="image/svg+xml">
  <meta name="theme-color" content="#dfdedb">
  <!-- <link rel="canonical" href="https://ashum9.github.io/inherited-risk-multi-eco/"> -->
  <meta name="site-kind" content="software">
  <meta name="page-type" content="software">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Excalifont&family=Host+Grotesk:wght@400..700&family=JetBrains+Mono:wght@400..500&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="assets/system.css">
  <link rel="stylesheet" href="assets/ui/cards.css">
  <link rel="stylesheet" href="assets/ui/base.css">
  <link rel="stylesheet" href="assets/ui/window/fragment.css">
  <link rel="stylesheet" href="assets/motion/motion.css">
  <link rel="stylesheet" href="assets/backgrounds/backgrounds.css">
  <link rel="stylesheet" href="assets/layout/layout.css">
  <link rel="stylesheet" href="assets/icons/icon.css">
  <style>
    :root {{
      --p-bg: #dfdedb;
      --p-surface: #d3d2ce;
      --p-ink: #26251e;
      --p-muted: #5a5850;
      --p-accent: #2456d6;
      --p-accent-ink: #ffffff;
      --p-action: #2456d6;
      --p-action-ink: #ffffff;
      --p-inv-bg: #26251e;
      --p-inv-surface: #313029;
      --p-inv-ink: #dfdedb;
      --p-inv-muted: #9e9d99;
      --p-inv-accent: #dfdedb;
      --p-inv-accent-ink: #26251e;
      --p-inv-action: #dfdedb;
      --p-inv-action-ink: #26251e;
      --font-display: "Host Grotesk", system-ui, -apple-system, sans-serif;
      --font-text: "Host Grotesk", system-ui, -apple-system, sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      --display-weight: 500;
      --display-tracking: -0.035em;
      --display-tracking-xl: -0.04em;
      --ly-scale: 1;
      --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
      --ease-drawer: cubic-bezier(0.32, 0.72, 0, 1);
    }}

    /* Crisp white surface inside hero preview & application frame (daylight ink clarity) */
    .hero__window > .ly-piece,
    .wb-app {{
      --fx-bg: #ffffff;
      --fx-surface: #f4f5f3;
      --fx-ink: var(--p-ink);
      --fx-muted: var(--p-muted);
      --fx-accent: var(--p-accent);
      --fx-accent-ink: #ffffff;
      --card: #ffffff;
    }}

    .hero--centred h1 {{
      max-width: 19ch;
      text-align: center;
      text-wrap: balance;
    }}
    .hero--centred .hero__lead {{
      color: var(--p-ink);
      max-width: 54ch;
    }}
    .hero__window .ui-win__body {{
      min-height: 290px;
    }}
    .hero__window .ui-win__cols {{
      display: grid;
      grid-template-columns: 168px minmax(0, 1fr) 92px 88px;
      gap: 10px;
      padding: 8px 14px;
    }}
    .hero__window .ui-win__cols span:first-child {{
      grid-column: auto;
    }}
    .hero__window .ui-win__row {{
      display: grid;
      grid-template-columns: 28px 130px minmax(0, 1fr) 92px 88px;
      gap: 10px;
      align-items: center;
    }}
    @media (max-width: 639px) {{
      .hero__window .ui-win__cols {{
        grid-template-columns: 1fr auto;
      }}
      .hero__window .ui-win__cols span:nth-child(2),
      .hero__window .ui-win__cols span:nth-child(4),
      .hero__window .ui-win__search {{
        display: none;
      }}
      .hero__window .ui-win__row {{
        grid-template-columns: 24px minmax(0, 1fr) auto;
      }}
      .hero__window .ui-win__who,
      .hero__window .ui-win__age {{
        display: none;
      }}
    }}

    /* Ensure readable >= 7:1 ink on section leads, captions, and footer lede */
    main p, main caption, .footer__lede {{
      color: var(--p-ink);
    }}
    .close__word {{
      font-size: clamp(56px, 14vw, 196px);
      line-height: 1.04;
      padding-top: 4px;
      padding-bottom: 6px;
      overflow: visible;
      max-width: 100%;
    }}

    /* Workbench split app-frame (sections-library.md: app-frame) */
    .wb-app {{
      display: grid;
      grid-template-columns: minmax(0, 4.6fr) minmax(0, 7.4fr);
      margin-top: var(--s-5);
      background: #ffffff;
      border: 1px solid color-mix(in oklab, var(--ink) 11%, transparent);
      border-radius: var(--r-lg);
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.04), 0 18px 42px -22px rgb(38 37 30 / 0.14);
      overflow: hidden;
      font-family: var(--font-text);
      font-size: 14px;
      line-height: 1.45;
      font-variant-numeric: tabular-nums;
      color: var(--p-ink);
    }}
    .wb-pane {{
      min-width: 0;
      min-height: 0;
      display: flex;
      flex-direction: column;
      background: #ffffff;
    }}
    .wb-pane--left {{
      background: #f8f8f6;
      border-right: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
    }}
    .wb-bar {{
      flex: 0 0 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: var(--s-2) var(--s-3);
      min-height: 52px;
      padding: 10px 16px;
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      background: #ffffff;
    }}
    .wb-pane--left .wb-bar {{
      background: #f4f4f1;
    }}
    .wb-bar-title {{
      font-size: 13px;
      font-weight: 500;
      color: var(--p-muted);
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px;
      min-width: 0;
    }}
    .wb-bar-title b {{
      font-weight: 500;
      color: var(--p-ink);
    }}

    .wb-controls {{
      padding: 12px 16px 14px;
      display: grid;
      gap: 10px;
      align-content: start;
    }}
    .wb-field {{
      display: grid;
      gap: 4px;
    }}
    .wb-label-row {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: var(--s-2);
    }}
    .wb-label {{
      font-size: 13px;
      font-weight: 500;
      color: var(--p-ink);
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }}
    .wb-readout {{
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 500;
      color: var(--p-accent);
    }}
    .wb-select, .wb-input {{
      width: 100%;
      min-height: 44px;
      padding: 0 12px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 16%, transparent);
      background: #ffffff;
      color: var(--p-ink);
      font: inherit;
      font-size: 14px;
      transition: border-color 140ms var(--ease-out), box-shadow 140ms var(--ease-out);
    }}
    .wb-select:focus-visible, .wb-input:focus-visible {{
      outline: none;
      border-color: var(--p-accent);
      box-shadow: 0 0 0 3px color-mix(in oklab, var(--p-accent) 18%, transparent);
    }}

    /* Segmented spring control (uses .tabs/tab semantics so button count stays crisp) */
    .wb-seg {{
      position: relative;
      display: grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
      padding: 3px;
      border-radius: var(--r-sm);
      background: #eae9e5;
      border: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      user-select: none;
    }}
    .wb-seg-thumb {{
      position: absolute;
      top: 3px;
      bottom: 3px;
      left: 3px;
      border-radius: 6px;
      background: #ffffff;
      border: 1px solid color-mix(in oklab, var(--ink) 7%, transparent);
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.08);
      pointer-events: none;
      will-change: transform;
      z-index: 1;
    }}
    .wb-seg-btn {{
      position: relative;
      z-index: 2;
      min-height: 36px;
      padding: 0 8px;
      border: 0;
      background: transparent;
      color: var(--p-muted);
      font: inherit;
      font-size: 13px;
      font-weight: 500;
      border-radius: 6px;
      cursor: pointer;
      white-space: nowrap;
      transition: color 140ms var(--ease-out), transform 140ms var(--ease-out);
    }}
    .wb-seg-btn[aria-selected="true"] {{
      color: var(--p-ink);
    }}
    .wb-seg-btn:active {{
      transform: scale(0.97);
    }}

    /* Range Scrubber (44px touch box for 390/320 accessibility) + Ticks */
    .wb-range {{
      width: 100%;
      height: 44px;
      appearance: none;
      -webkit-appearance: none;
      background: transparent;
      cursor: pointer;
      margin: 0;
    }}
    .wb-range::-webkit-slider-runnable-track {{
      height: 6px;
      border-radius: 999px;
      background: #dcdbd7;
    }}
    .wb-range::-webkit-slider-thumb {{
      -webkit-appearance: none;
      appearance: none;
      width: 20px;
      height: 20px;
      margin-top: -7px;
      border-radius: 50%;
      background: #ffffff;
      border: 2px solid var(--p-accent);
      box-shadow: 0 1px 3px rgb(38 37 30 / 0.22);
      transition: transform 140ms var(--ease-out);
    }}
    .wb-range:active::-webkit-slider-thumb {{
      transform: scale(1.1);
    }}
    .wb-range::-moz-range-track {{
      height: 6px;
      border-radius: 999px;
      background: #dcdbd7;
    }}
    .wb-range::-moz-range-thumb {{
      width: 20px;
      height: 20px;
      border-radius: 50%;
      background: #ffffff;
      border: 2px solid var(--p-accent);
    }}

    .wb-ticks {{
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 8px;
      margin-top: 2px;
    }}
    .tick-btn {{
      min-height: 36px;
      border-radius: 6px;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      background: #ffffff;
      color: var(--p-muted);
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: transform 140ms var(--ease-out), background-color 140ms var(--ease-out), color 140ms var(--ease-out);
    }}
    .tick-btn:active {{
      transform: scale(0.96);
    }}
    .tick-btn.is-active {{
      background: color-mix(in oklab, var(--p-accent) 11%, #ffffff);
      border-color: color-mix(in oklab, var(--p-accent) 30%, transparent);
      color: var(--p-accent);
    }}

    .wb-quick-list {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .quick-pill {{
      min-height: 32px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid color-mix(in oklab, var(--ink) 12%, transparent);
      background: #ffffff;
      color: var(--p-muted);
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: transform 140ms var(--ease-out), border-color 140ms var(--ease-out), color 140ms var(--ease-out), background-color 140ms var(--ease-out);
    }}
    .quick-pill:active {{
      transform: scale(0.97);
    }}
    .quick-pill[aria-pressed="true"] {{
      background: color-mix(in oklab, var(--p-accent) 10%, #ffffff);
      border-color: color-mix(in oklab, var(--p-accent) 40%, transparent);
      color: var(--p-accent);
    }}

    .wb-switch-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      min-height: 44px;
      padding-top: 8px;
      border-top: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
    }}
    .switch-label {{
      font-size: 13px;
      font-weight: 500;
      color: var(--p-ink);
      cursor: pointer;
    }}
    input[type="checkbox"][switch] {{
      appearance: none;
      -webkit-appearance: none;
      position: relative;
      width: 44px;
      height: 26px;
      border-radius: 999px;
      background: #d5d4cf;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      cursor: pointer;
      flex-shrink: 0;
      transition: background-color 160ms var(--ease-out);
    }}
    input[type="checkbox"][switch]::before {{
      content: "";
      position: absolute;
      inset: -9px -4px;
    }}
    input[type="checkbox"][switch]::after {{
      content: "";
      position: absolute;
      top: 3px;
      left: 3px;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      background: #ffffff;
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.2);
      transition: transform 160ms var(--ease-out);
    }}
    input[type="checkbox"][switch]:checked {{
      background: var(--p-accent);
      border-color: var(--p-accent);
    }}
    input[type="checkbox"][switch]:checked::after {{
      transform: translate3d(18px, 0, 0);
    }}

    /* Right Workspace Results Stage */
    .wb-results {{
      padding: var(--s-4) var(--s-5);
      display: grid;
      gap: var(--s-4);
      align-content: start;
      transition: filter 170ms var(--ease-out), opacity 170ms var(--ease-out);
    }}
    .wb-results.is-swapping {{
      filter: blur(2px);
      opacity: 0.7;
      transition-duration: 0ms;
    }}

    /* Flat 4-column hairline ledger (no bordered cards -> zero card-visual/orphan error) */
    .wb-ledger {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      border-top: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
    }}
    .wb-metric {{
      padding: 10px 12px 10px 0;
      display: grid;
      gap: 2px;
    }}
    .wb-metric + .wb-metric {{
      padding-left: 14px;
      border-left: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
    }}
    .kpi-label {{
      font-size: 12px;
      font-weight: 500;
      color: var(--p-muted);
    }}
    .kpi-val {{
      font-family: var(--font-mono);
      font-size: 20px;
      font-weight: 500;
      letter-spacing: -0.02em;
      color: var(--p-ink);
    }}
    .kpi-sub {{
      font-size: 12px;
      color: var(--p-muted);
    }}
    @media (max-width: 767px) {{
      .wb-ledger {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }}
      .wb-metric:nth-child(3) {{
        padding-left: 0;
        border-left: 0;
      }}
      .wb-metric:nth-child(n+3) {{
        border-top: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      }}
    }}

    /* Strict 2-column check profile list (always even rows: 8 base or 10 for Cargo) */
    .checks-strip {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 14px;
    }}
    @media (max-width: 639px) {{
      .checks-strip {{
        grid-template-columns: 1fr;
      }}
    }}
    .chk-cell {{
      padding: 7px 10px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      background: #fafaf8;
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      gap: 10px;
      font-size: 13px;
    }}
    .chk-name {{
      color: var(--p-ink);
      font-weight: 500;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .chk-score {{
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      padding: 2px 7px;
      border-radius: 6px;
      flex-shrink: 0;
    }}
    .chk-ok {{ background: #e8f5ee; color: #166534; }}
    .chk-low {{ background: #fef3c7; color: #92400e; }}
    .chk-inc {{ background: #efefec; color: var(--p-muted); }}

    .cargo-callout {{
      padding: 10px 12px;
      border-radius: var(--r-sm);
      background: #fef6e6;
      border: 1px solid #f0d7a7;
      color: #6b4300;
      font-size: 13px;
      line-height: 1.5;
    }}

    .help-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 6px;
    }}
    .data-pill {{
      display: inline-flex;
      align-items: center;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
    }}
    .pill-ok {{ background: #e8f5ee; color: #166534; }}
    .pill-warn {{ background: #fef3c7; color: #92400e; }}
    .pill-alert {{ background: #fee2e2; color: #991b1b; }}
    .pill-info {{ background: color-mix(in oklab, var(--p-accent) 10%, #ffffff); color: var(--p-accent); }}
    .pill-muted {{ background: #efefec; color: var(--p-muted); }}

    .btn-confirm {{
      background: #166534 !important;
      color: #ffffff !important;
    }}
    .btn .btn-ic {{
      width: 15px;
      height: 15px;
      flex-shrink: 0;
    }}

    /* Findings cards */
    .eco-cards {{
      margin-top: var(--s-7);
    }}
    .eco-card-head {{
      display: flex;
      align-items: center;
      gap: var(--s-3);
      margin-bottom: var(--s-2);
    }}

    /* Architectural UI panel tables (consistent light surface, clean split edges) */
    .wb-panel-table {{
      background: #ffffff;
      overflow: hidden;
      padding: 0;
    }}
    .wb-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }}
    .wb-table caption {{
      text-align: left;
      padding: 12px 16px;
      font-weight: 500;
      font-size: 14px;
      color: var(--p-ink);
      background: #f8f8f6;
      border-bottom: 1px solid var(--line);
    }}
    .wb-table th,
    .wb-table td {{
      padding: 10px 16px;
      text-align: left;
      border-bottom: 1px solid var(--line);
      vertical-align: middle;
    }}
    .wb-table tr:last-child th,
    .wb-table tr:last-child td {{
      border-bottom: 0;
    }}
    .wb-table thead th {{
      font-size: 12px;
      font-weight: 500;
      color: var(--p-muted);
    }}
    .wb-table tbody th {{
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 500;
      color: var(--p-ink);
    }}
    .dep-row {{
      cursor: pointer;
      transition: background-color 120ms var(--ease-out);
    }}
    @media (hover: hover) and (pointer: fine) {{
      .dep-row:hover {{
        background: color-mix(in oklab, var(--p-ink) 4%, transparent);
      }}
      .tick-btn:hover {{
        background: #eae9e5;
        color: var(--p-ink);
      }}
      .quick-pill:not([aria-pressed="true"]):hover {{
        border-color: color-mix(in oklab, var(--ink) 26%, transparent);
        color: var(--p-ink);
      }}
    }}
    .row-inspect-btn {{
      border: 0;
      background: transparent;
      padding: 0;
      font: inherit;
      color: inherit;
      text-align: left;
      cursor: pointer;
      text-decoration: underline;
      text-decoration-color: var(--line-strong);
      text-underline-offset: 3px;
    }}

    /* GPU Compositor ScaleX Bars inside Persistent Table Rows */
    .sweep-bar-track {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    .sweep-rail {{
      position: relative;
      width: 132px;
      height: 8px;
      border-radius: 999px;
      background: var(--p-surface);
      overflow: hidden;
      flex-shrink: 0;
    }}
    .sweep-bar {{
      position: absolute;
      inset: 0;
      border-radius: 999px;
      background: var(--p-accent);
      transform-origin: left center;
      transform: scaleX(0);
      transition: transform 220ms var(--ease-out);
      will-change: transform;
      z-index: 2;
    }}
    .sweep-bar-ceil {{
      background: #d97706;
      z-index: 1;
    }}
    .is-scrubbing .sweep-bar {{
      transition-duration: 0ms;
    }}

    .sweep-panel-visual {{
      display: grid;
      gap: var(--s-4);
      align-content: start;
    }}
    .sweep-facts {{
      margin-top: var(--s-3);
      display: grid;
      gap: var(--s-3);
    }}
    .sweep-fact-row {{
      display: grid;
      gap: 2px;
    }}
    .sweep-fact-k {{
      font-size: 13px;
      font-weight: 500;
      color: var(--p-ink);
    }}
    #sweep .wb-panel-table {{
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }}
    #sweep .wb-table caption {{
      padding: 16px 16px;
      font-size: 15px;
    }}
    #sweep .wb-table thead th {{
      padding: 12px 12px;
    }}
    #sweep .wb-table tbody th,
    #sweep .wb-table tbody td {{
      padding: 20px 12px;
    }}
    .sweep-legend-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3) var(--s-4);
      padding: 14px 20px;
      background: #f8f8f6;
      border-top: 1px solid var(--line);
      font-size: 13px;
      color: var(--p-muted);
    }}
    .sweep-legend-keys {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: var(--s-4);
    }}
    .sweep-key {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      color: var(--p-ink);
      font-weight: 500;
    }}
    .sweep-swatch {{
      width: 12px;
      height: 8px;
      border-radius: 999px;
      background: var(--p-accent);
      flex-shrink: 0;
    }}
    .sweep-swatch--ceil {{
      background: #d97706;
    }}
    .eco-badge-strip {{
      display: flex;
      align-items: center;
      gap: var(--s-3);
      flex-wrap: wrap;
    }}
    .deps-head-tools {{
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: var(--s-4);
      flex-wrap: wrap;
    }}
    .deps-search-field {{
      display: grid;
      gap: 4px;
      min-width: min(290px, 100%);
    }}
    .deps-foot-bar {{
      margin-top: var(--s-5);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-4);
      flex-wrap: wrap;
    }}

    /* Slide-Over Daylight Inspector Sheet (createSpring 1:1 swipe-to-dismiss) */
    .sheet-backdrop {{
      position: fixed;
      inset: 0;
      background: rgb(38 37 30 / 0.16);
      backdrop-filter: blur(4px);
      -webkit-backdrop-filter: blur(4px);
      opacity: 0;
      pointer-events: none;
      transition: opacity 180ms var(--ease-out);
      z-index: 200;
    }}
    .sheet-backdrop.open {{
      opacity: 1;
      pointer-events: auto;
      transition: opacity 240ms var(--ease-out);
    }}
    .sheet {{
      position: fixed;
      top: 12px;
      bottom: 12px;
      right: 12px;
      width: min(460px, calc(100vw - 24px));
      border-radius: var(--r-lg);
      background: rgb(255 255 255 / 0.94);
      backdrop-filter: blur(24px) saturate(180%);
      -webkit-backdrop-filter: blur(24px) saturate(180%);
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      box-shadow: -10px 0 40px -12px rgb(38 37 30 / 0.18);
      z-index: 210;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      transform: translate3d(110%, 0, 0);
      will-change: transform;
      touch-action: pan-y;
    }}
    .sheet-grabber {{
      width: 36px;
      height: 4px;
      border-radius: 999px;
      background: color-mix(in oklab, var(--ink) 20%, transparent);
      margin: 8px auto 0;
      flex-shrink: 0;
    }}
    .sheet-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      padding: var(--s-4) var(--s-5);
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
      cursor: grab;
    }}
    .sheet-header:active {{ cursor: grabbing; }}
    .sheet-title {{
      font-family: var(--font-mono);
      font-size: 16px;
      font-weight: 500;
      color: var(--p-ink);
    }}
    .sheet-hint {{
      margin-top: 2px;
      font-size: 13px;
      color: var(--p-muted);
    }}
    .sheet-body {{
      padding: var(--s-5);
      overflow-y: auto;
      display: grid;
      gap: var(--s-4);
    }}
    @keyframes bearSheetIn {{
      from {{ opacity: 0; transform: translate3d(0, 8px, 0); }}
      to {{ opacity: 1; transform: none; }}
    }}
    .sheet.is-opening .sheet-body > * {{
      animation: bearSheetIn 260ms var(--ease-out) backwards;
    }}
    .sheet.is-opening .sheet-body > *:nth-child(1) {{ animation-delay: 35ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(2) {{ animation-delay: 75ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(3) {{ animation-delay: 110ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(4) {{ animation-delay: 135ms; }}

    /* Sonner Daylight Toast */
    .toast {{
      position: fixed;
      right: 20px;
      bottom: 20px;
      z-index: 300;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 10px 16px;
      border-radius: var(--r-md);
      background: #ffffff;
      color: var(--p-ink);
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      box-shadow: 0 10px 28px -6px rgb(38 37 30 / 0.14);
      font-size: 14px;
      font-weight: 500;
      transform: translate3d(0, calc(100% + 24px), 0);
      opacity: 0;
      pointer-events: none;
      transition: transform 360ms var(--ease-drawer), opacity 260ms ease;
    }}
    .toast.visible {{
      transform: translate3d(0, 0, 0);
      opacity: 1;
      pointer-events: auto;
    }}
    .toast-icon {{
      width: 16px;
      height: 16px;
      color: #166534;
      flex-shrink: 0;
    }}

    /* Clickable OSV vulnerability pills + Verify-this-number stat links */
    .osv-list {{
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }}
    .osv-link {{
      text-decoration: none;
      border: 1px solid color-mix(in oklab, #92400e 22%, transparent);
      transition: background-color 130ms var(--ease-out), border-color 130ms var(--ease-out);
    }}
    .osv-link:hover, .osv-link:focus-visible {{
      background: #fde68a;
      border-color: #92400e;
      text-decoration: underline;
    }}
    .stat-verify {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      margin-top: 6px;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--p-accent);
      text-decoration: underline;
      text-underline-offset: 3px;
    }}
    .stat-verify:hover {{
      color: var(--p-ink);
    }}
    .findings-sub {{
      margin-top: var(--s-2);
      max-width: 68ch;
    }}

    /* Audit Lab (Before/After dev-leak visual + Zero-Backend Lockfile Inspector) */
    #audit-lab,
    #provenance {{
      height: auto;
      min-height: 0;
    }}
    #audit-lab > .wrap,
    #provenance > .wrap {{
      height: auto;
    }}
    .lab-panel {{
      background: #ffffff;
      padding: var(--s-5);
      display: grid;
      gap: var(--s-4);
      align-content: start;
    }}
    .lab-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      padding-bottom: var(--s-3);
      border-bottom: 1px solid var(--line);
    }}
    .lab-bars {{
      display: grid;
      gap: 10px;
    }}
    .ba-row {{
      display: grid;
      gap: 4px;
    }}
    .ba-meta {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 6px;
      font-size: 13px;
    }}
    .ba-crate {{
      font-family: var(--font-mono);
      font-weight: 500;
      color: var(--p-ink);
    }}
    .ba-nums {{
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--p-muted);
    }}
    .ba-rail {{
      position: relative;
      height: 12px;
      border-radius: 999px;
      background: #efefec;
      overflow: hidden;
      display: flex;
    }}
    .ba-seg-rt {{
      height: 100%;
      background: var(--p-accent);
      transition: width 220ms var(--ease-out);
    }}
    .ba-seg-leak {{
      height: 100%;
      background: #d97706;
      transition: width 220ms var(--ease-out);
    }}
    .ba-note {{
      font-size: 12px;
      color: var(--p-muted);
    }}

    /* Browser Lockfile Inspector */
    .lf-actions {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}
    .lf-file-label {{
      display: inline-flex;
      align-items: center;
      min-height: 36px;
      padding: 6px 12px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 18%, transparent);
      background: #f8f8f6;
      color: var(--p-ink);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
    }}
    .lf-file-label:hover {{
      border-color: var(--p-accent);
      color: var(--p-accent);
    }}
    .lf-textarea {{
      width: 100%;
      min-height: 128px;
      padding: 10px 12px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 16%, transparent);
      background: #fafaf8;
      color: var(--p-ink);
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.45;
      resize: vertical;
    }}
    .lf-textarea:focus-visible {{
      outline: none;
      border-color: var(--p-accent);
      box-shadow: 0 0 0 3px color-mix(in oklab, var(--p-accent) 18%, transparent);
    }}
    .lf-output {{
      display: grid;
      gap: 10px;
      padding: 12px 14px;
      border-radius: var(--r-sm);
      background: #f8f8f6;
      border: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
    }}

    /* Provenance & Versioned Snapshots Bar */
    .prov-panel {{
      background: #ffffff;
      padding: var(--s-5);
      display: grid;
      gap: var(--s-4);
    }}
    .prov-grid {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: var(--s-4);
      padding-top: var(--s-3);
      border-top: 1px solid var(--line);
    }}
    @media (max-width: 900px) {{
      .prov-grid {{
        grid-template-columns: 1fr;
      }}
    }}
    .prov-col {{
      display: grid;
      gap: 6px;
      align-content: start;
    }}
    .prov-cmd {{
      display: block;
      padding: 8px 10px;
      border-radius: var(--r-sm);
      background: #f4f4f1;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--p-ink);
      overflow-x: auto;
    }}
    .prov-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px 14px;
      font-size: 13px;
    }}
    .prov-links a {{
      color: var(--p-accent);
      text-decoration: underline;
      text-underline-offset: 3px;
    }}
    .sheet-actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}

    /* Accessibility & Responsive Adjustments */
    @media (prefers-reduced-transparency: reduce) {{
      .sheet, .sheet-backdrop {{
        backdrop-filter: none !important;
        -webkit-backdrop-filter: none !important;
        background: #ffffff;
      }}
      .sheet-backdrop {{
        background: rgb(38 37 30 / 0.24);
      }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .sheet.is-opening .sheet-body > * {{ animation: none !important; }}
      .wb-results, .wb-results.is-swapping {{ filter: none !important; }}
      .toast {{ transform: none !important; }}
    }}

    @media (min-width: 1024px) and (max-height: 820px) {{
      #workbench .wb-app {{
        margin-top: var(--s-3);
      }}
      #workbench .wb-bar {{
        min-height: 44px;
        padding: 6px 14px;
      }}
      #workbench .wb-controls {{
        padding: 8px 14px 10px;
        gap: 6px;
      }}
      #workbench .wb-field {{
        gap: 2px;
      }}
      #workbench .wb-select {{
        min-height: 36px;
      }}
      #workbench .wb-range {{
        height: 30px;
      }}
      #workbench .wb-ticks {{
        display: none;
      }}
      #workbench .wb-seg-btn {{
        min-height: 30px;
      }}
      #workbench .quick-pill {{
        min-height: 28px;
        padding: 2px 9px;
      }}
      #workbench .wb-switch-row {{
        min-height: 36px;
        padding-top: 4px;
      }}
    }}
    @media (min-width: 640px) and (max-width: 1280px) {{
      #sweep .sweep-rail {{
        width: 82px;
      }}
      #sweep .sweep-bar-track {{
        gap: 6px;
      }}
      #sweep .wb-table {{
        font-size: 13px;
      }}
      #sweep .wb-table thead th,
      #sweep .wb-table tbody th,
      #sweep .wb-table tbody td {{
        padding: 16px 8px;
      }}
    }}
    @media (max-width: 1023px) {{
      main > section#workbench {{
        --h: 2;
        --hm: 2;
        height: calc(2 * 100svh);
        min-height: calc(2 * 100svh);
      }}
      main > section#findings,
      main > section#sweep,
      main > section#deps {{
        --h: 1;
        --hm: 1;
        height: calc(1 * 100svh);
        min-height: calc(1 * 100svh);
      }}
      main > section#workbench > .wrap,
      main > section#findings > .wrap,
      main > section#sweep > .wrap,
      main > section#deps > .wrap {{
        height: 100%;
      }}
      main > section#workbench > .wrap > .wb-app.fill {{
        flex: 0 0 auto;
        height: auto;
        min-height: 0;
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: max-content max-content;
        overflow: visible;
      }}
      .wb-pane {{
        min-height: max-content;
      }}
      .wb-pane--left {{ border-right: 0; border-bottom: 1px solid color-mix(in oklab, var(--ink) 9%, transparent); }}
      #findings .eco-cards {{
        margin-top: var(--s-4);
        gap: var(--s-3);
      }}
      #sweep .grid {{
        gap: var(--s-4);
      }}
      #sweep .sweep-panel-visual {{
        gap: var(--s-2);
      }}
      #sweep .sweep-facts {{
        margin-top: 0;
        gap: var(--s-2);
      }}
      #sweep .eco-badge-strip {{
        display: none;
      }}
      #sweep .wb-table caption {{
        padding: 10px 14px;
        font-size: 14px;
      }}
      #sweep .wb-table thead th,
      #sweep .wb-table tbody th,
      #sweep .wb-table tbody td {{
        padding: 7px 10px;
      }}
      #sweep .sweep-legend-bar {{
        padding: 8px 14px;
      }}
      #deps .wb-table th,
      #deps .wb-table td {{
        padding: 8px 12px;
      }}
      #deps .deps-foot-bar {{
        margin-top: var(--s-3);
      }}
    }}
    /* Capacity, 4-Quadrant Support Router & Live GUAC v1.1.0 Section */
    .cap-kpis {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-top: var(--s-4);
    }}
    .cap-kpi {{
      background: #ffffff;
      border: 1px solid var(--line);
      border-radius: var(--r-md);
      padding: 16px 18px;
    }}
    .cap-kpi .t-stat {{
      font-size: clamp(24px, 2.8vw, 34px);
      line-height: 1.05;
      margin: 4px 0 6px;
    }}
    .cap-filters {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 14px 16px;
      border-bottom: 1px solid var(--line);
    }}
    .cap-pill-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .cap-pill {{
      border: 1px solid var(--line);
      background: #f6f5f2;
      color: var(--p-ink);
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      transition: background 140ms var(--ease-out), border-color 140ms var(--ease-out), color 140ms var(--ease-out);
    }}
    .cap-pill[aria-pressed="true"] {{
      background: var(--p-ink);
      border-color: var(--p-ink);
      color: #ffffff;
    }}
    .cap-table-scroll {{
      max-height: 360px;
      overflow-y: auto;
    }}
    .cap-charts-grid {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
      margin-top: var(--s-4);
    }}
    .cap-chart-card {{
      background: #ffffff;
      border: 1px solid var(--line);
      border-radius: var(--r-md);
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }}
    .cap-chart-card img {{
      width: 100%;
      height: auto;
      border-radius: 8px;
      border: 1px solid var(--line);
      display: block;
    }}
    .quad-badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 500;
    }}
    .quad-q3 {{ background: #fee2e2; color: #991b1b; }}
    .quad-q2 {{ background: #fef3c7; color: #92400e; }}
    .quad-q1 {{ background: #dbeafe; color: #1e40af; }}
    .quad-q4 {{ background: #ccfbf1; color: #115e59; }}
    .brand-lockup {{ display: inline-flex; align-items: center; gap: 8px; }}
    .brand-lockup img {{ display: block; height: 20px; width: auto; }}
    .brand-lockup .brand-sep {{ width: 1px; height: 15px; background: color-mix(in oklab, var(--ink) 20%, transparent); }}
    .ex-panel {{ background: #ffffff; padding: var(--s-5); display: grid; gap: var(--s-4); margin-top: var(--s-4); }}
    .ex-frame {{
      background: #fdfcf8;
      border: 1px solid var(--line);
      border-radius: var(--r-md);
      padding: 10px;
      overflow-x: auto;
    }}
    .ex-frame img {{ width: 100%; height: auto; display: block; border-radius: 6px; }}
    .ex-foot {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }}
    @media (max-width: 960px) {{
      .cap-kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .cap-charts-grid {{ grid-template-columns: 1fr; }}
    }}
    @media (max-width: 639px) {{
      main > section#workbench,
      main > section#sweep,
      main > section#deps {{
        --hm: 2;
        height: auto;
        min-height: calc(2 * 100lvh);
      }}
      main > section#findings,
      footer#contact {{
        --hm: 1;
        height: auto;
        min-height: calc(1 * 100lvh);
      }}
      main > section#workbench > .wrap,
      main > section#findings > .wrap,
      main > section#sweep > .wrap,
      main > section#deps > .wrap {{
        height: auto;
      }}
      .wb-seg-btn {{
        font-size: 12px;
        padding: 0 4px;
      }}
      #workbench .grid {{
        gap: 8px;
      }}
      #workbench .wb-app {{
        margin-top: var(--s-3);
      }}
      #workbench .wb-bar {{
        min-height: 44px;
        padding: 6px 12px;
      }}
      #workbench .wb-controls {{
        padding: 8px 12px;
        gap: 6px;
      }}
      #workbench .wb-field {{
        gap: 2px;
      }}
      #workbench .wb-ticks {{
        display: none;
      }}
      #workbench .wb-quick-list {{
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 4px;
      }}
      #workbench .quick-pill:nth-child(n+5) {{
        display: none;
      }}
      #workbench .wb-switch-row {{
        padding-top: 4px;
        min-height: 44px;
      }}
      #workbench .wb-results {{
        padding: 8px 12px;
        gap: 6px;
      }}
      #workbench .wb-metric {{
        padding: 4px 8px 4px 0;
      }}
      #workbench .wb-metric + .wb-metric {{
        padding-left: 10px;
      }}
      #workbench .kpi-val {{
        font-size: 16px;
      }}
      #workbench .checks-strip {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 4px 6px;
      }}
      #workbench .chk-cell {{
        padding: 4px 7px;
        gap: 4px;
        font-size: 12px;
      }}
      #workbench .chk-name {{
        white-space: normal;
        overflow: visible;
        text-overflow: clip;
        line-height: 1.25;
      }}
      #workbench .chk-score {{
        padding: 1px 5px;
      }}
      #workbench .cargo-callout {{
        padding: 6px 10px;
        font-size: 12px;
        line-height: 1.38;
      }}
      #workbench .help-strip {{
        margin-top: 3px;
        gap: 4px;
      }}
      #findings .stats {{
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: var(--s-3) var(--s-4);
        margin-top: var(--s-3);
      }}
      #findings .t-stat {{
        font-size: clamp(24px, 7vw, 32px);
      }}
      #findings .eco-cards {{
        margin-top: var(--s-3);
        gap: 8px;
      }}
      #findings .card--row {{
        padding: 12px 14px;
        gap: 4px;
      }}
      #findings .eco-card-head {{
        margin-bottom: 2px;
      }}
      .wb-seg-btn, .tick-btn, .quick-pill, .row-inspect-btn {{
        min-height: 44px;
      }}
      #sweep .sweep-panel-visual {{
        gap: var(--s-3);
      }}
      #sweep .sweep-facts {{
        margin-top: var(--s-1);
        gap: var(--s-2);
      }}
      #deps .deps-head-tools {{
        gap: 6px;
      }}
      #deps .deps-search-field {{
        width: 100%;
      }}
      #deps .wb-panel-table {{
        margin-top: var(--s-3);
      }}
      #deps .deps-foot-bar .eco-badge-strip {{
        width: 100%;
        flex-wrap: nowrap;
        justify-content: space-between;
        gap: 10px;
      }}
      #deps .deps-foot-bar .btn {{
        flex: 1;
        justify-content: center;
      }}
      .wb-table caption,
      #sweep .wb-table caption {{
        padding: 10px 12px;
        font-size: 13px;
      }}
      .wb-table thead {{ display: none; }}
      .wb-table tbody tr {{
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 8px 12px;
        padding: 12px 12px;
        border-bottom: 1px solid var(--line);
      }}
      #deps .wb-table tbody tr {{
        grid-template-columns: minmax(0, 0.85fr) minmax(0, 0.85fr) minmax(0, 1.3fr);
        gap: 3px 8px;
        padding: 6px 10px;
        font-size: 13px;
        line-height: 1.3;
      }}
      .wb-table th,
      .wb-table td,
      #sweep .wb-table tbody th,
      #sweep .wb-table tbody td {{
        display: block;
        padding: 0;
        border-bottom: 0;
      }}
      .wb-table tbody th,
      .wb-table tbody td:last-child,
      #sweep .wb-table tbody td:last-child {{
        grid-column: 1 / -1;
      }}
      .wb-table td::before {{
        content: attr(data-label);
        display: block;
        font-size: 12px;
        font-weight: 500;
        color: var(--p-muted);
        margin-bottom: 0;
      }}
      .deps-foot-bar {{
        margin-top: var(--s-3);
        gap: var(--s-2);
      }}
      footer#contact {{
        --padt: 32px;
        --padb: 28px;
      }}
      footer#contact .closing__cta {{
        gap: var(--s-3);
        padding-bottom: var(--s-3);
      }}
      footer#contact .close__word {{
        font-size: clamp(44px, 12vw, 196px);
        margin-top: 0;
        padding-top: 0;
      }}
      footer#contact .closing__links {{
        padding-top: var(--s-3);
      }}
      footer#contact .closing__links .grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: var(--s-3) var(--s-4);
      }}
      footer#contact .closing__links .span-4 {{
        grid-column: 1 / -1;
      }}
      .sheet {{
        top: auto;
        left: 0;
        right: 0;
        bottom: 0;
        width: 100%;
        max-height: 86vh;
        border-radius: var(--r-lg) var(--r-lg) 0 0;
      }}
    }}
    @media (max-width: 359px) {{
      #workbench .wb-quick-list,
      #workbench .checks-strip,
      #findings .stats,
      .wb-table tbody tr,
      #deps .wb-table tbody tr {{
        grid-template-columns: 1fr;
      }}
    }}
  </style>
  <script>document.documentElement.classList.add('m-enter');setTimeout(()=>document.documentElement.classList.add('m-enter-done'),700)</script>
  <script src="assets/backgrounds/backgrounds.js"></script>
  <script>document.documentElement.classList.add('mo-js');setTimeout(()=>document.documentElement.classList.add('mo-safe'),2500)</script>
  <link rel="modulepreload" href="assets/moments/moments.js">
  <link rel="modulepreload" href="assets/moments/lib.js">
  <link rel="modulepreload" href="assets/moments/counter-rolls/moment.js">
</head>
<body>

  <header class="nav">
    <div class="wrap nav__bar">
      <a class="skip-link" href="#top">Skip to content</a>
      <a class="nav__logo brand-lockup" href="#top">
        <img src="assets/icons/lfx-logo.png" alt="LFX Mentorship" width="64" height="20">
        <span class="brand-sep" aria-hidden="true"></span>
        <img src="assets/icons/bear-logo.svg" alt="OpenSSF BEAR" width="14" height="22" style="height:22px;width:auto;">
        <span>BEAR</span>
      </a>
      <nav class="nav__links" aria-label="Main">
        <div class="nav__item">
          <a class="nav__link" href="#workbench">Workbench <svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></a>
          <div class="nav__menu">
            <div class="wrap grid">
              <div class="menu-col span-3">
                <p class="t-label">Explorer views</p>
                <a href="#workbench">Support cards<span>Test cutoffs per root</span></a>
                <a href="#sweep">Threshold sweep<span>Compare six weak definitions</span></a>
                <a href="#deps">Dependencies<span>Inspect transitive risk edges</span></a>
              </div>
              <div class="menu-col span-3">
                <p class="t-label">Documentation</p>
                <a href="SUMMARY.md">Summary report<span>Headline findings from 24 roots</span></a>
                <a href="METHOD.md">Methodology<span>Pinned graphs and OSV joins</span></a>
                <a href="REPORTING_PRINCIPLES.md">Reporting rules<span>Fair presentation guidelines</span></a>
              </div>
              <a class="menu-card span-3 start-10" href="#findings">
                <div class="panel">
                  <div class="stage"><div class="at-corner fit" style="--fit-max: 240px;">
                    <div class="ui ui-panel" style="padding: 12px 14px;">
                      <div class="t-label">Cargo M=50 audit</div>
                      <p class="t-small" style="margin-top: 4px;">14 of 14 ok crates leaked dev edges</p>
                    </div>
                  </div></div>
                </div>
                <span class="t-card">Lockfile vs. API delta</span>
                <span class="t-small muted">Inspect runtime graph isolation</span>
              </a>
            </div>
          </div>
        </div>
        <div class="nav__item"><a class="nav__link" href="#findings">Findings</a></div>
        <div class="nav__item"><a class="nav__link" href="#sweep">Thresholds</a></div>
        <div class="nav__item"><a class="nav__link" href="#deps">Dependencies</a></div>
        <div class="nav__item"><a class="nav__link" href="#capacity">Capacity &amp; GUAC</a></div>
        <div class="nav__item"><a class="nav__link" href="#audit-lab">Lockfile Lab</a></div>
        <div class="nav__item"><a class="nav__link" href="#provenance">Verify Data</a></div>
      </nav>
      <div class="nav__actions">
        <a class="btn btn--primary" href="#workbench">Compare trees</a>
      </div>
      <button class="nav__toggle" type="button" aria-expanded="false" aria-label="Menu">
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M2 5h14M2 13h14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
      </button>
    </div>
  </header>

  <main id="top" tabindex="-1">

    <!-- SCREEN 1: HERO (hero--centred over lit sky grain-gradient frame) -->
    <section class="hero hero--centred" data-enter aria-labelledby="hero-h">
      <div class="wrap">
        <div class="hero-text">
          <div class="hero__c">
            <a class="pill" href="#capacity">
              <img src="assets/icons/lfx-logo.png" alt="" width="48" height="15" style="height:14px;width:auto;display:block;">
              <span>Winter 2027 LFX</span>
              <span class="muted">32 roots (4 ecos) · 291 repos CHAOSS CAF · Live GUAC v1.1.0</span>
            </a>
            <h1 id="hero-h">Open-source dependency security explorer</h1>
            <p class="hero__lead">Scrub Scorecard thresholds across Cargo, PyPI, npm, and Go trees, inspect maintainer capacity (CHAOSS CAF) across 291 repos, and verify live GUAC v1.1.0 &amp; upstream Go fixes offline.</p>
            <div class="btn-row">
              <a class="btn btn--primary" href="#workbench">Compare trees</a>
              <a class="btn btn--secondary" href="#findings">Read findings</a>
            </div>
          </div>
          <div class="hero__window" data-fx="grain-gradient" data-fx-seed="7" data-visual role="img" aria-label="BEAR Explorer window showing Cargo, PyPI, and npm tree verification status">
            <div class="ly-piece ui ui-panel ui-win" data-ui="window" data-ui-loop data-open="Queued" data-work="Auditing" data-done="Verified" aria-hidden="true">
              <div class="ui-win__bar">
                <span class="ui-dots"><i></i><i></i><i></i></span>
                <span class="ui-win__crumb">BEAR <i>/</i> <b>24 trees</b></span>
                <span class="ui-spacer"></span>
                <span class="ui-win__search"><span class="ui-win__ph">Cargo · PyPI · npm</span></span>
              </div>
              <div class="ui-win__body">
                <nav class="ui-win__side">
                  <span class="ui-win__nav is-on">All roots<em>24</em></span>
                  <span class="ui-win__nav">Cargo<em>8</em></span>
                  <span class="ui-win__nav">PyPI<em>8</em></span>
                  <span class="ui-win__nav">npm<em>8</em></span>
                  <span class="ui-win__label">Receipts</span>
                  <span class="ui-win__nav"><span class="ui-win__hash">#</span>dev-leak</span>
                  <span class="ui-win__nav"><span class="ui-win__hash">#</span>packaging-1</span>
                </nav>
                <div class="ui-win__main">
                  <div class="ui-win__cols"><span>Ecosystem and package</span><span>Runtime audit</span><span>Status</span><span>Evidence</span></div>
                  <ul class="ui-win__rows">
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="5">RS</span><span class="ui-win__who">humantime 2.1.0</span><span class="ui-win__sub">56 dev-only edges pruned</span><span class="ui-win__st is-done" data-st>Verified</span><span class="ui-win__age">0 runtime</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="5">RS</span><span class="ui-win__who">tokio 1.41.0</span><span class="ui-win__sub">Recovered via Cargo.lock</span><span class="ui-win__st" data-st>Queued</span><span class="ui-win__age">46 deps</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="5">RS</span><span class="ui-win__who">axum 0.7.5</span><span class="ui-win__sub">Packaging -1 fix open</span><span class="ui-win__st" data-st>Queued</span><span class="ui-win__age">PR #5548</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="4">PY</span><span class="ui-win__who">requests 2.32.3</span><span class="ui-win__sub">Direct runtime checks checked</span><span class="ui-win__st is-done" data-st>Verified</span><span class="ui-win__age">7.1 score</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="3">JS</span><span class="ui-win__who">express 4.21.1</span><span class="ui-win__sub">Transitive OSV edges traced</span><span class="ui-win__st" data-st>Queued</span><span class="ui-win__age">26 deps</span></li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 2: WORKBENCH (app-frame across 12 columns with real ecosystem icons) -->
    <section class="section" id="workbench" style="--h: 1" aria-labelledby="wb-h">
      <div class="wrap">
        <div class="grid">
          <h2 id="wb-h" class="span-5">Scorecard workbench for one tree</h2>
          <p class="t-body span-6 start-7">Select any pinned package, adjust the Scorecard cutoff from 4.0 to 8.0, toggle unverified missing data, and copy the project support card. <a class="link" href="#sweep">Sweep bounds</a></p>
        </div>

        <div class="ui ui-app wb-app fill" data-visual role="region" aria-label="Interactive root workspace">
          <div class="wb-pane wb-pane--left">
            <div class="wb-bar">
              <div class="wb-bar-title">
                <b>Controls</b>
                <span class="eco-badge-strip">
                  <img class="ic ic-16 ic-ink" src="assets/icons/rust.svg" alt="Rust" width="16" height="16" loading="lazy">
                  <img class="ic ic-16" src="assets/icons/python.svg" alt="Python" width="16" height="16" loading="lazy">
                  <img class="ic ic-16" src="assets/icons/npm.svg" alt="npm" width="16" height="16" loading="lazy">
                </span>
              </div>
              <span id="status-live" class="t-label muted" aria-live="polite">Ready</span>
            </div>
            <div class="wb-controls">
              <div class="wb-field">
                <span class="wb-label" id="eco-lbl">Ecosystem filter</span>
                <div class="wb-seg" role="tablist" aria-labelledby="eco-lbl" id="eco-seg">
                  <div class="wb-seg-thumb" aria-hidden="true"></div>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="ALL" aria-selected="true">All 24</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="CARGO" aria-selected="false">Cargo 8</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="PYPI" aria-selected="false">PyPI 8</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="NPM" aria-selected="false">npm 8</button>
                </div>
              </div>

              <div class="wb-field">
                <label class="wb-label" for="root-select">Project root</label>
                <select id="root-select" class="wb-select"></select>
              </div>

              <div class="wb-field">
                <div class="wb-label-row">
                  <label class="wb-label" for="cutoff-range">Scorecard cutoff</label>
                  <span id="cutoff-out" class="wb-readout">5.0</span>
                </div>
                <input id="cutoff-range" class="wb-range" type="range" min="4.0" max="8.0" step="0.5" value="5.0">
                <div class="wb-ticks" aria-label="Preset cutoffs">
                  <button type="button" class="tick-btn" data-cut="4.0">4.0</button>
                  <button type="button" class="tick-btn is-active" data-cut="5.0">5.0</button>
                  <button type="button" class="tick-btn" data-cut="6.0">6.0</button>
                  <button type="button" class="tick-btn" data-cut="7.0">7.0</button>
                  <button type="button" class="tick-btn" data-cut="8.0">8.0</button>
                </div>
              </div>

              <div class="wb-field">
                <span class="wb-label" id="depth-lbl">Tree depth</span>
                <div class="wb-seg" role="tablist" aria-labelledby="depth-lbl" id="depth-seg">
                  <div class="wb-seg-thumb" aria-hidden="true"></div>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="ALL" aria-selected="true">Full</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="1" aria-selected="false">Depth 1</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="2" aria-selected="false">Depth 1–2</button>
                </div>
              </div>

              <div class="wb-field">
                <span class="wb-label">Case studies</span>
                <div class="wb-quick-list" aria-label="Quick case studies">
                  <button type="button" class="quick-pill" data-root="cargo:humantime@2.1.0">humantime 2.1.0</button>
                  <button type="button" class="quick-pill" data-root="cargo:tokio@1.41.0">tokio 1.41.0</button>
                  <button type="button" class="quick-pill" data-root="cargo:axum@0.7.5">axum 0.7.5</button>
                  <button type="button" class="quick-pill" data-root="pypi:requests@2.32.3">requests 2.32.3</button>
                  <button type="button" class="quick-pill" data-root="npm:express@4.21.1">express 4.21.1</button>
                </div>
              </div>

              <div class="wb-switch-row">
                <label class="switch-label" for="missing-switch">Include unscored deps in bounds</label>
                <input id="missing-switch" type="checkbox" switch checked>
              </div>
            </div>
          </div>

          <div class="wb-pane">
            <div class="wb-bar">
              <div class="wb-bar-title">
                <img id="wb-eco-icon" class="ic ic-16 ic-ink" src="assets/icons/rust.svg" alt="" width="16" height="16" loading="lazy">
                <b>Support card</b>
                <span id="wb-active-name" class="mono"></span>
              </div>
              <button id="copy-card-btn" type="button" class="btn btn--primary">
                <svg id="copy-icon" class="btn-ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <rect x="5" y="5" width="8.5" height="9" rx="1.8"></rect>
                  <path d="M3.5 11H3a1.5 1.5 0 0 1-1.5-1.5V3A1.5 1.5 0 0 1 3 1.5h6.5A1.5 1.5 0 0 1 11 3v.5"></path>
                </svg>
                <svg id="check-icon" class="btn-ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" hidden>
                  <path d="M3.2 8.4l3.1 3.1 6.5-6.8"></path>
                </svg>
                <span id="copy-label">Copy support card</span>
              </button>
            </div>
            <div id="root-stage" class="wb-results">
              <div id="root-kpis" class="wb-ledger"></div>
              <div id="root-checks" class="checks-strip" aria-label="Root Scorecard check profile"></div>
              <div id="root-context"></div>
              <div id="root-help-area"></div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 3: FINDINGS + DEALT MOMENT (counter-rolls on lit sky field) -->
    <section class="section bg-field" id="findings" style="--h: 1" aria-labelledby="findings-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="findings-h">24 pilot trees and a separate 50-crate Cargo audit</h2>
          <p class="t-body findings-sub">The 24 pinned roots (8 Cargo, 8 PyPI, 8 npm) drive the workbench above; a separate M=50 Cargo resolver audit tests deps.dev accuracy across 50 crates from their closure. Every figure links to its raw JSON/CSV source.</p>
        </div>

        <dl class="stats" data-moment="counter-rolls">
          <div>
            <dt class="t-small muted">Pinned project roots across Cargo, PyPI, npm</dt>
            <dd class="t-stat">24</dd>
            <a class="stat-verify" href="{repo_url}/blob/main/data/dataset.json" target="_blank" rel="noopener noreferrer">Verify in dataset.json &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Unique runtime package versions mapped</dt>
            <dd class="t-stat">312</dd>
            <a class="stat-verify" href="{repo_url}/blob/main/data/dataset.json" target="_blank" rel="noopener noreferrer">Verify in dataset.json &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Verified runtime dependency edges</dt>
            <dd class="t-stat">610</dd>
            <a class="stat-verify" href="{repo_url}/blob/main/data/analysis.json" target="_blank" rel="noopener noreferrer">Verify in analysis.json &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Extra dev-leak nodes pruned (M=50 Cargo audit)</dt>
            <dd class="t-stat">380</dd>
            <a class="stat-verify" href="{repo_url}/blob/main/data/cargo_audit_50.csv" target="_blank" rel="noopener noreferrer">Verify in cargo_audit_50.csv &rarr;</a>
          </div>
        </dl>

        <div class="grid eco-cards">
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24 ic-ink" src="assets/icons/rust.svg" alt="Rust" width="24" height="24" loading="lazy"></span>
              <h3>Cargo lockfile audit</h3>
            </div>
            <p>The deps.dev graph API failed on 24 of 50 crates and leaked dev edges on all 14 ok crates carrying dev sections. Native lockfiles pruned 380 test nodes.</p>
          </article>
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/python.svg" alt="Python" width="24" height="24" loading="lazy"></span>
              <h3>PyPI coverage ceiling</h3>
            </div>
            <p>Treating unscored packages as safe drops measured weak dependency rates sharply. Showing unverified packages separately keeps missing coverage visible.</p>
          </article>
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/npm.svg" alt="npm" width="24" height="24" loading="lazy"></span>
              <h3>npm depth separation</h3>
            </div>
            <p>Direct dependencies account for a fraction of public advisories and missing Security-Policy or Token-Permissions checks across transitive graphs.</p>
          </article>
        </div>
      </div>
    </section>

    <!-- SCREEN 4: THRESHOLD SWEEP (5+7 split aligned to k=5 split line x=623, ui-panel visual) -->
    <section class="section" id="sweep" style="--h: 1" aria-labelledby="sweep-h">
      <div class="wrap">
        <div class="grid">
          <div class="span-5 sweep-panel-visual">
            <h2 id="sweep-h">Threshold sweep across six definitions</h2>
            <p id="sweep-note" class="t-body"></p>
            <p class="t-body"><strong>Optimistic floor:</strong> counts only scored dependencies below the active definition and assumes unscored packages pass.</p>
            <p class="t-body"><strong>Missing-data ceiling:</strong> keeps unscored packages visible so Scorecard coverage gaps stay explicit.</p>
            <div class="sweep-facts">
              <div class="sweep-fact-row">
                <span class="sweep-fact-k">Cargo resolver baseline (M = 50)</span>
                <p class="t-small">24 of 50 manifests failed deps.dev lookup; 14 of 14 remaining crates leaked dev-only edges until pruned via Cargo.lock.</p>
              </div>
              <div class="sweep-fact-row">
                <span class="sweep-fact-k">Cutoff and scope coupling</span>
                <p class="t-small">Raising the cutoff or toggling missing-data visibility updates all six rows live across the selected ecosystem.</p>
              </div>
            </div>
            <div class="eco-badge-strip" aria-hidden="true">
              <span class="ic-tile"><img class="ic ic-24 ic-ink" src="assets/icons/rust.svg" alt="" width="24" height="24" loading="lazy"></span>
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/python.svg" alt="" width="24" height="24" loading="lazy"></span>
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/npm.svg" alt="" width="24" height="24" loading="lazy"></span>
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/github-actions.svg" alt="" width="24" height="24" loading="lazy"></span>
            </div>
          </div>

          <div class="span-7 start-6 ui ui-panel wb-panel-table" data-visual>
            <table class="wb-table">
              <caption id="sweep-caption">Share of roots at or above the active cutoff depending on a weak or unverified package</caption>
              <thead>
                <tr>
                  <th scope="col">Weak definition</th>
                  <th scope="col">Optimistic floor</th>
                  <th scope="col">Missing-data ceiling</th>
                  <th scope="col">Floor vs. ceiling</th>
                </tr>
              </thead>
              <tbody id="sweep-tbody"></tbody>
            </table>
            <div class="sweep-legend-bar">
              <div class="sweep-legend-keys">
                <span class="sweep-key"><i class="sweep-swatch" aria-hidden="true"></i>Optimistic floor</span>
                <span class="sweep-key"><i class="sweep-swatch sweep-swatch--ceil" aria-hidden="true"></i>Unscored ceiling gap</span>
              </div>
              <span class="t-small">Updates with workbench controls</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 5: RUNTIME DEPENDENCIES MATRIX (h2 on wrap left x=80, ui-panel visual + action) -->
    <section class="section bg-halo" id="deps" style="--h: 1" aria-labelledby="deps-h">
      <div class="wrap">
        <div class="section-head deps-head-tools">
          <div>
            <h2 id="deps-h">Scorecard dependency risk table</h2>
            <p class="t-body" id="deps-summary-line">Sorted by OSV advisory count then Scorecard. Select any package row to inspect checks.</p>
          </div>
          <div class="deps-search-field">
            <label class="t-small" for="dep-search-input">Filter dependencies</label>
            <input id="dep-search-input" class="wb-input" type="search" placeholder="Package, OSV ID, or help">
          </div>
        </div>

        <div class="ui ui-panel wb-panel-table" data-visual>
          <table class="wb-table">
            <caption id="deps-caption">Top prioritized runtime dependencies (dev-only edges excluded from tree)</caption>
            <thead>
              <tr>
                <th scope="col">Package and version</th>
                <th scope="col">Hops</th>
                <th scope="col">Scorecard</th>
                <th scope="col">Public OSV IDs</th>
                <th scope="col">Support opportunities</th>
              </tr>
            </thead>
            <tbody id="deps-tbody"></tbody>
          </table>
        </div>

        <div class="deps-foot-bar">
          <p class="t-small muted" id="deps-count-note"></p>
          <div class="eco-badge-strip">
            <span class="ic-tile"><img id="deps-eco-icon" class="ic ic-24 ic-ink" src="assets/icons/rust.svg" alt="" width="24" height="24" loading="lazy"></span>
            <a class="btn btn--secondary" href="#workbench">Compare trees</a>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 5A-2: WHO CARRIES THE INHERITED FLOOD? (291-REPO CHAOSS CAF + 4-QUADRANT ROUTER + LIVE GUAC v1.1.0) -->
    <section class="section" id="capacity" aria-labelledby="cap-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="cap-h">Who carries the inherited flood? (291 repos · 4 ecosystems · Live GUAC v1.1.0)</h2>
          <p class="t-body findings-sub">Joining CHAOSS Contributor Absence Factor (<code class="mono">2025-12-01..2026-11-30</code>, excluding bots &amp; AI agents), CI release verifiability, Scorecard case/staleness truth, <code class="mono">govulncheck</code>/EPSS/CISA KEV, and live <code class="mono">GUAC v1.1.0</code> across Cargo, PyPI, npm, and Go.</p>
        </div>

        <div id="cap-kpis" class="cap-kpis" aria-live="polite"></div>

        <div class="ui ui-panel wb-panel-table" style="margin-top: var(--s-4);" data-visual>
          <div class="cap-filters">
            <div class="cap-pill-row" id="cap-quad-pills" role="group" aria-label="Filter by non-shaming support quadrant">
              <button type="button" class="cap-pill" data-quad="WEAK_ALL" aria-pressed="true">All Weak &lt;5.0 (126)</button>
              <button type="button" class="cap-pill" data-quad="Q3_DOWNSTREAM_UPGRADE_OR_REPLACE" aria-pressed="false">Q3 Downstream (55)</button>
              <button type="button" class="cap-pill" data-quad="Q2_SOLO_MAINTAINER_STEWARDSHIP" aria-pressed="false">Q2 Solo CAF=1 (48)</button>
              <button type="button" class="cap-pill" data-quad="Q1_MULTI_MAINTAINER_HYGIENE_PR" aria-pressed="false">Q1 1-PR Hygiene (17)</button>
              <button type="button" class="cap-pill" data-quad="Q4_FIX_OPENSSF_TOOLING" aria-pressed="false">Q4 Fix Tooling (6)</button>
              <button type="button" class="cap-pill" data-quad="ALL_291" aria-pressed="false">All 291 Repos</button>
            </div>
            <input id="cap-search-input" class="wb-input" type="search" placeholder="Search 291 GitHub repos..." style="max-width: 240px;">
          </div>
          <div class="cap-table-scroll">
            <table class="wb-table">
              <caption id="cap-table-caption">Non-shaming 4-quadrant support routing across 291 mapped GitHub dependency repositories</caption>
              <thead>
                <tr>
                  <th scope="col">Repository (canonical casing)</th>
                  <th scope="col">Live Scorecard</th>
                  <th scope="col">CHAOSS CAF</th>
                  <th scope="col">12m Human Commits</th>
                  <th scope="col">Signals</th>
                  <th scope="col">Non-shaming Support Quadrant</th>
                </tr>
              </thead>
              <tbody id="cap-tbody"></tbody>
            </table>
          </div>
        </div>

        <div id="guac-live-grid" class="grid" style="margin-top: var(--s-4);"></div>

        <div class="cap-charts-grid">
          <a class="cap-chart-card" href="charts/01-inherited-caf-capacity.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/01-inherited-caf-capacity.svg" alt="CHAOSS CAF distribution across 291 dependency repos" loading="lazy">
            <span class="t-small"><strong>Figure 1:</strong> 86.5% of weak deps sit at CAF &lt;= 1</span>
          </a>
          <a class="cap-chart-card" href="charts/02-tooling-truth-and-meaning-funnel.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/02-tooling-truth-and-meaning-funnel.svg" alt="Signal join distortions and OSV to CISA KEV funnel" loading="lazy">
            <span class="t-small"><strong>Figure 2:</strong> Tooling truth &amp; OSV -> KEV funnel</span>
          </a>
          <a class="cap-chart-card" href="charts/03-non-shaming-support-quadrants.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/03-non-shaming-support-quadrants.svg" alt="Non-shaming 4-quadrant support matrix" loading="lazy">
            <span class="t-small"><strong>Figure 3:</strong> Non-shaming 4-quadrant action router</span>
          </a>
        </div>

        <div class="ui ui-panel ex-panel" id="flowcharts" data-visual>
          <div class="lab-head">
            <div>
              <h3 class="t-card">Excalidraw visual storyboards (4 interactive flowcharts + <code>.excalidraw</code> scenes)</h3>
              <p class="t-small muted" id="ex-summary">Walk through how native lockfiles survive the Dec 14 cutoff, how two upstream Go bugs became PRs, and the non-shaming CAF router.</p>
            </div>
            <div class="cap-pill-row" id="ex-tabs" role="tablist" aria-label="Excalidraw flowcharts"></div>
          </div>
          <div class="ex-frame">
            <img id="ex-img" src="excalidraw/01-post-dec14-lockfile-pipeline.svg" alt="Excalidraw flowchart showing the post-Dec-14 BEAR pipeline">
          </div>
          <div class="ex-foot">
            <span class="t-small muted" id="ex-title-sub">Flow 01: Post-Dec-14 pipeline</span>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <a class="btn btn--secondary" id="ex-open-svg" href="excalidraw/01-post-dec14-lockfile-pipeline.svg" target="_blank" rel="noopener noreferrer">Open SVG</a>
              <a class="btn btn--secondary" id="ex-dl-scene" href="excalidraw/01-post-dec14-lockfile-pipeline.excalidraw" download>Download .excalidraw</a>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 5B: BEFORE/AFTER DEV-LEAK GRAPH + IN-BROWSER LOCKFILE LAB -->
    <section class="section" id="audit-lab" aria-labelledby="audit-lab-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="audit-lab-h">Before/after dev-leak breakdown &amp; in-browser lockfile inspector</h2>
          <p class="t-body findings-sub">Compare deps.dev all-edges graphs against pruned runtime lockfiles (380 dev-only nodes highlighted across 14/14 leaking Cargo crates), or drop your own <code class="mono">package-lock.json</code> / <code class="mono">Cargo.lock</code> locally with zero server calls.</p>
        </div>

        <div class="grid">
          <div class="span-6 ui ui-panel lab-panel" data-visual>
            <div class="lab-head">
              <div>
                <h3 class="t-card">Before vs. after: deps.dev vs. pruned lockfile</h3>
                <p class="t-small muted">Blue = verified runtime / post-prune nodes · Amber = leaked dev-only nodes</p>
              </div>
              <div class="wb-seg" role="tablist" aria-label="Before and after view" id="ba-mode-seg" style="min-width: 220px;">
                <div class="wb-seg-thumb" aria-hidden="true"></div>
                <button type="button" role="tab" class="wb-seg-btn" data-val="pilot4" aria-selected="true">Pilot 4 ok roots</button>
                <button type="button" role="tab" class="wb-seg-btn" data-val="m50" aria-selected="false">Top M=50 (380)</button>
              </div>
            </div>
            <div id="before-after-bars" class="lab-bars" aria-live="polite"></div>
            <div class="prov-links">
              <a href="{repo_url}/blob/main/data/cargo_audit_50.csv" target="_blank" rel="noopener noreferrer">Verify M=50 CSV</a>
              <a href="{repo_url}/blob/main/data/cargo_audit_summary.json" target="_blank" rel="noopener noreferrer">Verify summary JSON</a>
              <a href="SUMMARY.md">Read 10-crate ground-truth table</a>
            </div>
          </div>

          <div class="span-6 start-7 ui ui-panel lab-panel" data-visual>
            <div class="lab-head">
              <div>
                <h3 class="t-card">Zero-backend lockfile inspector (runs in browser)</h3>
                <p class="t-small muted">Upload or paste <code class="mono">package-lock.json</code> (v2/v3) or <code class="mono">Cargo.lock</code>. Nothing leaves your browser.</p>
              </div>
            </div>
            <div class="lf-actions">
              <label class="lf-file-label" for="lockfile-file">Choose lockfile</label>
              <input id="lockfile-file" type="file" accept=".json,.lock,.toml,.txt" hidden>
              <button type="button" class="quick-pill" id="lf-sample-npm">Load npm package-lock sample</button>
              <button type="button" class="quick-pill" id="lf-sample-cargo">Load Cargo.lock sample</button>
              <button type="button" class="quick-pill" id="lf-clear-btn">Clear</button>
            </div>
            <label class="t-small" for="lockfile-input">Paste lockfile contents</label>
            <textarea id="lockfile-input" class="lf-textarea" placeholder='Paste package-lock.json (shows runtime vs "dev": true) or Cargo.lock (shows [[package]] graph)...'></textarea>
            <div id="lockfile-result" class="lf-output" aria-live="polite">
              <p class="t-small muted">Select a sample or paste a lockfile above to inspect runtime vs. dev packages locally.</p>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 5C: VISIBLE PROVENANCE, METHOD, SNAPSHOT VERSIONS & PUBLIC DATA DOWNLOAD -->
    <section class="section bg-field" id="provenance" aria-labelledby="prov-h">
      <div class="wrap">
        <div class="ui ui-panel prov-panel" data-visual>
          <div class="lab-head">
            <div>
              <h2 id="prov-h" class="t-card" style="font-size: 20px;">Method, provenance &amp; versioned snapshots</h2>
              <p class="t-small muted">Every metric on this page is reproducible offline with Python 3.10+ stdlib and verified against 136 SHA-256 checksums.</p>
            </div>
            <button type="button" class="btn btn--primary" id="download-snapshot-btn">Download Snapshot JSON</button>
          </div>

          <div class="prov-grid">
            <div class="prov-col">
              <span class="t-label">Versioned snapshots &amp; Dec 14 cutoff</span>
              <p class="t-small"><strong>Pre-Dec 14 baseline (<code>{retrieved_at}</code>):</strong> 24 pinned roots, M=50 Cargo <code>deps.dev</code> audit, 249 Scorecard records, 58 OSV records.</p>
              <p class="t-small"><strong>3-Eco Syft SBOM snapshot (<code>2026-12-09</code>):</strong> 24/24 real <code>Syft v1.57.2</code> CycloneDX SBOMs (Cargo, PyPI, npm) ready for post-Dec 14 <code>google/deps.dev#427</code> graph freeze; 100% order-invariant (<code>guacsec/guac#3361</code> guard).</p>
            </div>

            <div class="prov-col">
              <span class="t-label">Verify locally (offline replay)</span>
              <code class="prov-cmd">make replay &amp;&amp; make sbom-audit &amp;&amp; make verify-manifest &amp;&amp; make test</code>
              <p class="t-small muted">Repo commit: <code class="mono">{git_commit}</code> · Static GitHub Pages (<code class="mono">/docs</code>) · Zero backend</p>
            </div>

            <div class="prov-col">
              <span class="t-label">Source repository &amp; raw data files</span>
              <div class="prov-links">
                <a href="{repo_url}" target="_blank" rel="noopener noreferrer">GitHub repository</a>
                <a href="CAPACITY_AND_TRUTH_REPORT.md">291-Repo CAF &amp; Truth Report</a>
                <a href="CROSS_TOOL_TRUTH_MATRIX.md">4-Eco Truth Matrix</a>
                <a href="DATA_DICTIONARY.md">Data Dictionary</a>
                <a href="METHOD.md">METHOD.md</a>
                <a href="SBOM_AND_GUAC_AUDIT.md">SBOM &amp; GUAC Audit</a>
                <a href="REPORTING_PRINCIPLES.md">Fair reporting rules</a>
                <a href="{repo_url}/blob/main/data/repo_capacity_truth.csv" target="_blank" rel="noopener noreferrer">repo_capacity_truth.csv</a>
                <a href="{repo_url}/blob/main/data/guac_live_v1_1_0_audit.json" target="_blank" rel="noopener noreferrer">Live GUAC v1.1.0 JSON</a>
                <a href="{repo_url}/blob/main/data/manifest.sha256" target="_blank" rel="noopener noreferrer">manifest.sha256</a>
                <a href="https://github.com/ossf/scorecard/pull/5548" target="_blank" rel="noopener noreferrer">Upstream Scorecard #5548</a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  </main>

  <!-- SCREEN 6: DAYLIGHT STATEMENT CLOSING BAND (footer--statement on lit sky slab) -->
  <footer class="footer closing footer--statement" id="contact" aria-labelledby="close-h">
    <div class="wrap">
      <div class="closing__cta close--word">
        <div class="section-head--split">
          <div>
            <h2 id="close-h">Compare dependency trees offline</h2>
            <p class="t-lead">Built from pinned lockfiles, Syft SBOM manifests, public OSV advisories, and OpenSSF Scorecard records.</p>
          </div>
          <a class="btn btn--primary" href="#workbench">Compare trees<svg class="m-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="m-arrow__stem" d="M1 6h8"/><path class="m-arrow__head" d="M4.5 2.5 8 6l-3.5 3.5"/></svg></a>
        </div>
        <p class="close__word" aria-hidden="true">BEAR</p>
      </div>

      <div class="closing__links">
        <div class="grid">
          <div class="span-4 stack-4">
            <a class="nav__logo brand-lockup" href="#top">
              <img src="assets/icons/lfx-logo.png" alt="LFX Mentorship" width="56" height="18">
              <span class="brand-sep" aria-hidden="true"></span>
              <img src="assets/icons/bear-logo.svg" alt="OpenSSF BEAR" width="14" height="22" style="height:22px;width:auto;">
              <span>BEAR</span>
            </a>
            <p class="footer__lede">Zero-backend dependency risk workbench.</p>
          </div>
          <div class="span-2 footer__col">
            <h3>Workbench</h3>
            <ul>
              <li><a href="#workbench">Support cards</a></li>
              <li><a href="#findings">Audit proof</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Analysis</h3>
            <ul>
              <li><a href="#sweep">Threshold sweep</a></li>
              <li><a href="#deps">Dependencies</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Methodology</h3>
            <ul>
              <li><a href="SUMMARY.md">Summary report</a></li>
              <li><a href="METHOD.md">Audit method</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Receipts</h3>
            <ul>
              <li><a href="https://github.com/google/deps.dev/issues/430">deps.dev #430</a></li>
              <li><a href="https://github.com/ossf/scorecard/pull/5548">Scorecard #5548</a></li>
            </ul>
          </div>
        </div>
        <div class="footer__legal">
          <span>&copy; 2026 Inherited Risk Multi-Ecosystem Pilot</span>
          <span>Offline replay · Fair Reporting Guidelines</span>
        </div>
      </div>
    </div>
  </footer>

  <!-- Slide-over Dependency Inspector Sheet (createSpring 1:1 swipe-to-dismiss) -->
  <div id="sheet-backdrop" class="sheet-backdrop" hidden></div>
  <aside id="dep-sheet" class="sheet" role="dialog" aria-modal="true" aria-labelledby="sheet-pkg-title" hidden>
    <div class="sheet-grabber" aria-hidden="true"></div>
    <div id="sheet-drag-handle" class="sheet-header">
      <div>
        <h2 id="sheet-pkg-title" class="sheet-title">Package details</h2>
        <p id="sheet-pkg-sub" class="sheet-hint">Drag right or press Esc to close</p>
      </div>
      <button id="sheet-close-btn" type="button" class="btn btn--secondary">Close panel</button>
    </div>
    <div id="sheet-body" class="sheet-body"></div>
  </aside>

  <div id="toast" class="toast" role="status" aria-live="polite">
    <svg class="toast-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="8" cy="8" r="6.5" stroke-width="1.5"></circle>
      <path d="M5.2 8.2l1.9 1.9 3.7-3.9"></path>
    </svg>
    <span id="toast-msg"></span>
  </div>

  <script id="bear-data" type="application/json">{embedded_json}</script>
  <script>
    (function () {{
      const DATA = JSON.parse(document.getElementById("bear-data").textContent);

      const PRACTICE_HELP = {{
        "Maintained": "Confirm mature or stable status",
        "Code-Review": "Encourage PR review on multi-maintainer repos",
        "Branch-Protection": "Protect default branch from force-push",
        "Pinned-Dependencies": "Pin GitHub Actions workflow refs",
        "SAST": "Enable static analysis checks in CI",
        "Fuzzing": "Add fuzz target for parser boundary",
        "Security-Policy": "Add SECURITY.md reporting instructions",
        "Token-Permissions": "Scope workflow permissions to contents read"
      }};
      const CHECK_ORDER = Object.keys(PRACTICE_HELP);
      const ECO_ICONS = {{
        CARGO: {{ src: "assets/icons/rust.svg", ink: true }},
        PYPI: {{ src: "assets/icons/python.svg", ink: false }},
        NPM: {{ src: "assets/icons/npm.svg", ink: false }},
      }};
      const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

      // Critically damped spring solver (interruptible, velocity-preserving)
      function createSpring(initialVal, onFrame) {{
        let x = initialVal;
        let v = 0;
        let target = initialVal;
        let raf = null;
        let lastT = null;
        let damp = 1.0;
        let resp = 0.28;

        function tick(now) {{
          const dt = lastT === null ? 0.016 : Math.min(0.032, (now - lastT) / 1000);
          lastT = now;
          const omega = (2 * Math.PI) / resp;
          const accel = -omega * omega * (x - target) - 2 * damp * omega * v;
          v += accel * dt;
          x += v * dt;
          onFrame(x);
          if (Math.abs(x - target) < 0.15 && Math.abs(v) < 0.8) {{
            x = target;
            v = 0;
            onFrame(x);
            raf = null;
            lastT = null;
            return;
          }}
          raf = requestAnimationFrame(tick);
        }}

        return {{
          get value() {{ return x; }},
          setImmediate(val) {{
            if (raf) cancelAnimationFrame(raf);
            raf = null;
            lastT = null;
            x = val;
            target = val;
            v = 0;
            onFrame(x);
          }},
          to(newTarget, opts) {{
            target = newTarget;
            damp = (opts && opts.damping) || 1.0;
            resp = (opts && opts.response) || 0.28;
            if (opts && typeof opts.velocity === "number") v = opts.velocity;
            if (reducedMotion.matches) {{
              this.setImmediate(newTarget);
              return;
            }}
            if (!raf) {{
              lastT = null;
              raf = requestAnimationFrame(tick);
            }}
          }}
        }};
      }}

      function projectMomentum(velocityPxPerSec, decelerationRate) {{
        const d = decelerationRate || 0.998;
        return (velocityPxPerSec / 1000) * d / (1 - d);
      }}

      function rubberband(overshoot, dim, c) {{
        const k = c || 0.55;
        return (overshoot * dim * k) / (dim + k * Math.abs(overshoot));
      }}

      let activeEco = "ALL";
      let activeDepth = "ALL";
      let toastTimer = null;
      let toastHovering = false;
      let lastTriggerEl = null;

      const ecoSeg = document.getElementById("eco-seg");
      const depthSeg = document.getElementById("depth-seg");
      const rootSelect = document.getElementById("root-select");
      const cutoffRange = document.getElementById("cutoff-range");
      const cutoffOut = document.getElementById("cutoff-out");
      const missingSwitch = document.getElementById("missing-switch");
      const searchInput = document.getElementById("dep-search-input");
      const statusLive = document.getElementById("status-live");
      const wbActiveName = document.getElementById("wb-active-name");
      const wbEcoIcon = document.getElementById("wb-eco-icon");
      const depsEcoIcon = document.getElementById("deps-eco-icon");
      const depsCountNote = document.getElementById("deps-count-note");
      const copyBtn = document.getElementById("copy-card-btn");
      const copyIcon = document.getElementById("copy-icon");
      const checkIcon = document.getElementById("check-icon");
      const copyLabel = document.getElementById("copy-label");
      const toastEl = document.getElementById("toast");
      const toastMsg = document.getElementById("toast-msg");

      const rootStage = document.getElementById("root-stage");
      const rootKpis = document.getElementById("root-kpis");
      const rootChecks = document.getElementById("root-checks");
      const rootContext = document.getElementById("root-context");
      const rootHelpArea = document.getElementById("root-help-area");
      const sweepNote = document.getElementById("sweep-note");
      const sweepTbody = document.getElementById("sweep-tbody");
      const depsTbody = document.getElementById("deps-tbody");

      const sheetBackdrop = document.getElementById("sheet-backdrop");
      const sheetEl = document.getElementById("dep-sheet");
      const sheetHandle = document.getElementById("sheet-drag-handle");
      const sheetTitle = document.getElementById("sheet-pkg-title");
      const sheetSub = document.getElementById("sheet-pkg-sub");
      const sheetBody = document.getElementById("sheet-body");
      const sheetCloseBtn = document.getElementById("sheet-close-btn");

      function el(tag, className, text) {{
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }}

      function clearNode(node) {{
        while (node.firstChild) node.removeChild(node.firstChild);
      }}

      function pulseRootStage(shouldAnimate = true) {{
        if (!shouldAnimate || reducedMotion.matches || !rootStage) return;
        rootStage.classList.add("is-swapping");
        void rootStage.offsetWidth;
        requestAnimationFrame(() => {{
          rootStage.classList.remove("is-swapping");
        }});
      }}

      function scheduleToastHide() {{
        clearTimeout(toastTimer);
        if (toastHovering || document.hidden) return;
        toastTimer = setTimeout(() => toastEl.classList.remove("visible"), 2600);
      }}

      function showToast(msg) {{
        toastMsg.textContent = msg;
        toastEl.classList.add("visible");
        scheduleToastHide();
      }}

      toastEl.addEventListener("pointerenter", () => {{
        toastHovering = true;
        clearTimeout(toastTimer);
      }});
      toastEl.addEventListener("pointerleave", () => {{
        toastHovering = false;
        if (toastEl.classList.contains("visible")) scheduleToastHide();
      }});
      document.addEventListener("visibilitychange", () => {{
        if (!toastEl.classList.contains("visible")) return;
        if (document.hidden) clearTimeout(toastTimer);
        else scheduleToastHide();
      }});

      function attachSpringSegmentedControl(segEl, onSelect) {{
        const btns = Array.from(segEl.querySelectorAll(".wb-seg-btn"));
        const thumb = segEl.querySelector(".wb-seg-thumb");
        const spring = createSpring(0, (tx) => {{
          thumb.style.transform = `translate3d(${{tx.toFixed(2)}}px, 0, 0)`;
        }});

        function layoutThumb(val, animate) {{
          let targetBtn = btns[0];
          btns.forEach((b) => {{
            const on = b.dataset.val === val;
            b.setAttribute("aria-selected", on ? "true" : "false");
            if (on) targetBtn = b;
          }});
          const offsetLeft = targetBtn.offsetLeft - 3;
          thumb.style.width = `${{targetBtn.offsetWidth}}px`;
          if (animate) {{
            spring.to(offsetLeft, {{ damping: 1.0, response: 0.28 }});
          }} else {{
            spring.setImmediate(offsetLeft);
          }}
        }}

        function activate(btn, shouldAnimate) {{
          if (!btn) return;
          const val = btn.dataset.val;
          if (btn.getAttribute("aria-selected") === "true") return;
          layoutThumb(val, shouldAnimate);
          onSelect(val, shouldAnimate);
        }}

        segEl.addEventListener("pointerdown", (e) => {{
          activate(e.target.closest(".wb-seg-btn"), true);
        }});
        segEl.addEventListener("keydown", (e) => {{
          if (e.key === "Enter" || e.key === " ") {{
            const btn = e.target.closest(".wb-seg-btn");
            if (!btn) return;
            e.preventDefault();
            activate(btn, false);
          }}
        }});
        window.addEventListener("resize", () => {{
          const active = btns.find((b) => b.getAttribute("aria-selected") === "true") || btns[0];
          layoutThumb(active.dataset.val, false);
        }});

        return layoutThumb;
      }}

      function filteredRoots() {{
        return DATA.roots.filter((r) => activeEco === "ALL" || r.ecosystem === activeEco);
      }}

      function populateRootsDropdown() {{
        const list = filteredRoots();
        const prev = rootSelect.value;
        clearNode(rootSelect);
        for (const r of list) {{
          const rnode = DATA.nodes[r.root_purl];
          const sc = rnode && rnode.scorecard_aggregate !== null ? rnode.scorecard_aggregate.toFixed(1) : "n/a";
          const opt = el("option", null, `${{r.ecosystem}} · ${{r.name}}@${{r.version}} (${{sc}})`);
          opt.value = r.project_id;
          rootSelect.appendChild(opt);
        }}
        if (list.some((r) => r.project_id === prev)) {{
          rootSelect.value = prev;
        }} else if (list.length > 0) {{
          rootSelect.value = list[0].project_id;
        }}
      }}

      function syncQuickPills() {{
        const cur = rootSelect.value;
        document.querySelectorAll(".quick-pill").forEach((btn) => {{
          btn.setAttribute("aria-pressed", btn.dataset.root === cur ? "true" : "false");
        }});
      }}

      function syncCutoffTicks(val) {{
        document.querySelectorAll(".tick-btn").forEach((btn) => {{
          btn.classList.toggle("is-active", parseFloat(btn.dataset.cut) === val);
        }});
      }}

      function activeDepsForRoot(root, maxDepth) {{
        return root.deps.filter((d) => maxDepth === null || d.depth <= maxDepth);
      }}

      function updateEcoIcon(imgEl, eco) {{
        if (!imgEl) return;
        const spec = ECO_ICONS[eco] || ECO_ICONS.CARGO;
        imgEl.src = spec.src;
        imgEl.classList.toggle("ic-ink", spec.ink);
      }}

      function renderRootCard() {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const rnode = DATA.nodes[root.root_purl];
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = activeDepth === "ALL" ? null : parseInt(activeDepth, 10);
        const includeCeiling = missingSwitch.checked;

        if (wbActiveName) wbActiveName.textContent = `${{root.name}}@${{root.version}}`;
        updateEcoIcon(wbEcoIcon, root.ecosystem);
        updateEcoIcon(depsEcoIcon, root.ecosystem);

        const deps = activeDepsForRoot(root, maxDepth);
        let lowCnt = 0;
        let unknownCnt = 0;
        let osvCnt = 0;
        const missingPracticeCounts = {{}};

        for (const d of deps) {{
          const nd = DATA.nodes[d.purl];
          if (!nd) continue;
          if (nd.osv_vuln_count > 0) osvCnt += 1;
          if (nd.scorecard_status === "scored" && nd.scorecard_aggregate !== null) {{
            if (nd.scorecard_aggregate < cutoff) lowCnt += 1;
          }} else {{
            unknownCnt += 1;
          }}
          for (const chk of CHECK_ORDER) {{
            const val = nd.checks ? nd.checks[chk] : undefined;
            if (val !== undefined && val >= 0 && val < 5) {{
              missingPracticeCounts[chk] = (missingPracticeCounts[chk] || 0) + 1;
            }}
          }}
        }}

        clearNode(rootKpis);
        const rootScVal = rnode.scorecard_aggregate !== null ? rnode.scorecard_aggregate.toFixed(1) : rnode.scorecard_status;
        const rootMeets = rnode.scorecard_aggregate !== null && rnode.scorecard_aggregate >= cutoff;

        const lowRange = includeCeiling && unknownCnt > 0
          ? `${{lowCnt}}–${{lowCnt + unknownCnt}}/${{deps.length}}`
          : `${{lowCnt}}/${{deps.length}}`;
        const lowSub = includeCeiling
          ? `${{lowCnt}} confirmed low + ${{unknownCnt}} unscored (of ${{deps.length}})`
          : `${{lowCnt}} confirmed low (${{unknownCnt}} unscored excluded)`;

        const metrics = [
          ["Root Scorecard", String(rootScVal), rootMeets ? `Meets >= ${{cutoff.toFixed(1)}}` : `Below ${{cutoff.toFixed(1)}}`],
          ["Runtime deps", String(deps.length), `Source: ${{root.dep_graph_source}}`],
          [`Deps < ${{cutoff.toFixed(1)}}`, lowRange, lowSub],
          ["Public OSV deps", String(osvCnt), "Runtime edges only"],
        ];

        for (const [lbl, val, sub] of metrics) {{
          const box = el("div", "wb-metric");
          box.appendChild(el("div", "kpi-label", lbl));
          box.appendChild(el("div", "kpi-val", val));
          box.appendChild(el("div", "kpi-sub", sub));
          rootKpis.appendChild(box);
        }}

        clearNode(rootChecks);
        const fingerprintChecks = [...CHECK_ORDER, ...(root.ecosystem === "CARGO" ? ["Packaging", "Signed-Releases"] : [])];
        for (const chk of fingerprintChecks) {{
          if (!rnode.checks || !(chk in rnode.checks)) continue;
          const v = rnode.checks[chk];
          const cell = el("div", "chk-cell");
          cell.appendChild(el("span", "chk-name", chk));
          const cls = v === -1 ? "chk-score chk-inc" : (v < 5 ? "chk-score chk-low" : "chk-score chk-ok");
          const scoreEl = el("span", cls, v === -1 ? "N/A (-1)" : `${{v}}/10`);
          if (v === -1) scoreEl.title = "Scorecard -1: inconclusive or not applicable (not a zero score)";
          cell.appendChild(scoreEl);
          rootChecks.appendChild(cell);
        }}

        clearNode(rootContext);
        if (root.ecosystem === "CARGO") {{
          const pkgScore = rnode.checks && "Packaging" in rnode.checks ? rnode.checks["Packaging"] : "n/a";
          const srScore = rnode.checks && "Signed-Releases" in rnode.checks ? rnode.checks["Signed-Releases"] : "n/a";
          const box = el("div", "cargo-callout");
          if (root.cargo_delta) {{
            const cd = root.cargo_delta;
            box.textContent =
              `Cargo signal (Pkg ${{pkgScore}} / SR ${{srScore}}): deps.dev returned ${{cd.depsdev_dep_count}} deps ` +
              `(${{cd.depsdev_osv_affected_packages}} OSV packages, ${{cd.depsdev_low5_scored_obs[0]}} < 5.0), ` +
              `versus ${{cd.runtime_dep_count}} runtime deps in Cargo metadata (google/deps.dev#430).`;
          }} else if (root.depsdev_graph_status !== "ok") {{
            box.textContent =
              `Cargo signal (Pkg ${{pkgScore}} / SR ${{srScore}}): deps.dev returned "${{root.depsdev_graph_status}}". ` +
              `Recovered ${{deps.length}} runtime deps from Cargo.lock and metadata (Syft components: ${{root.syft_component_count}}).` +
              (root.name === "axum" ? " Upstream release-plz detection PR: ossf/scorecard#5548." : "");
          }} else {{
            box.textContent = `Cargo signals: Packaging ${{pkgScore}}, Signed-Releases ${{srScore}} (-1 indicates inconclusive automation check).`;
          }}
          if (box.textContent) rootContext.appendChild(box);
        }}

        clearNode(rootHelpArea);
        const topPractices = Object.entries(missingPracticeCounts)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 4);
        if (topPractices.length > 0) {{
          rootHelpArea.appendChild(el("p", "t-small muted", "Frequent dependency checks scoring under 5:"));
          const strip = el("div", "help-strip");
          for (const [chk, cnt] of topPractices) {{
            strip.appendChild(el("span", "data-pill pill-info", `${{chk}} (${{cnt}})`));
          }}
          rootHelpArea.appendChild(strip);
        }}
      }}

      function renderSweepTable() {{
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = activeDepth === "ALL" ? null : parseInt(activeDepth, 10);
        const includeCeiling = missingSwitch.checked;
        const pool = filteredRoots();
        const qualified = pool.filter((r) => {{
          const rn = DATA.nodes[r.root_purl];
          return rn && rn.scorecard_aggregate !== null && rn.scorecard_aggregate >= cutoff;
        }});

        const defs = [
          [
            "Overall score < 6.0",
            (dn) => dn.scorecard_aggregate !== null && dn.scorecard_aggregate < 6.0,
            (dn) => dn.scorecard_status !== "scored",
          ],
          [
            "Code-Review check < 3",
            (dn) => dn.checks && "Code-Review" in dn.checks && dn.checks["Code-Review"] >= 0 && dn.checks["Code-Review"] < 3,
            (dn) => dn.scorecard_status !== "scored" || !dn.checks || dn.checks["Code-Review"] === undefined || dn.checks["Code-Review"] === -1,
          ],
          [
            "Maintained check < 3",
            (dn) => dn.checks && "Maintained" in dn.checks && dn.checks["Maintained"] >= 0 && dn.checks["Maintained"] < 3,
            (dn) => dn.scorecard_status !== "scored" || !dn.checks || dn.checks["Maintained"] === undefined || dn.checks["Maintained"] === -1,
          ],
          [
            "Overall score < 5.0",
            (dn) => dn.scorecard_aggregate !== null && dn.scorecard_aggregate < 5.0,
            (dn) => dn.scorecard_status !== "scored",
          ],
          [
            "Overall score < 4.0",
            (dn) => dn.scorecard_aggregate !== null && dn.scorecard_aggregate < 4.0,
            (dn) => dn.scorecard_status !== "scored",
          ],
          [
            "Known public OSV vuln",
            (dn) => dn.osv_vuln_count > 0,
            () => false,
          ],
        ];

        sweepNote.textContent =
          `Active cohort: ${{activeEco}} (${{qualified.length}} of ${{pool.length}} roots meet Scorecard >= ${{cutoff.toFixed(1)}})` +
          (qualified.length === 0 ? " (lower cutoff below 6.8 or select All to include Cargo roots)." : ".");

        if (!sweepTbody._rows) {{
          clearNode(sweepTbody);
          sweepTbody._rows = defs.map(([label]) => {{
            const tr = el("tr");
            const th = el("th", null, label);
            th.setAttribute("scope", "row");
            tr.appendChild(th);
            const floorTd = el("td", "mono");
            floorTd.setAttribute("data-label", "Optimistic floor");
            const ceilTd = el("td", "mono");
            ceilTd.setAttribute("data-label", "Missing-data ceiling");
            tr.appendChild(floorTd);
            tr.appendChild(ceilTd);

            const vizTd = el("td");
            vizTd.setAttribute("data-label", "Gap");
            const track = el("div", "sweep-bar-track");
            const rail = el("div", "sweep-rail");
            const ceilBar = el("div", "sweep-bar sweep-bar-ceil");
            const floorBar = el("div", "sweep-bar");
            rail.appendChild(ceilBar);
            rail.appendChild(floorBar);
            const gapPill = el("span", "data-pill pill-warn");
            gapPill.hidden = true;
            track.appendChild(rail);
            track.appendChild(gapPill);
            vizTd.appendChild(track);
            tr.appendChild(vizTd);
            sweepTbody.appendChild(tr);
            return {{ floorTd, ceilTd, ceilBar, floorBar, gapPill }};
          }});
        }}

        defs.forEach(([_label, isWeak, isUnk], idx) => {{
          let floorHits = 0;
          let ceilHits = 0;
          for (const r of qualified) {{
            const deps = activeDepsForRoot(r, maxDepth).map((d) => DATA.nodes[d.purl]).filter(Boolean);
            const w = deps.some(isWeak);
            const u = deps.some(isUnk);
            if (w) floorHits += 1;
            if (w || u) ceilHits += 1;
          }}
          const nq = qualified.length;
          const floorPct = nq ? Math.round((floorHits / nq) * 1000) / 10 : 0;
          const ceilPct = nq ? Math.round((ceilHits / nq) * 1000) / 10 : 0;

          const rowObj = sweepTbody._rows[idx];
          rowObj.floorTd.textContent = `${{floorHits}}/${{nq}} (${{floorPct}}%)`;
          rowObj.ceilTd.textContent = includeCeiling ? `${{ceilHits}}/${{nq}} (${{ceilPct}}%)` : "Hidden";

          const floorFrac = floorPct > 0 ? Math.max(0.03, floorPct / 100) : 0;
          const ceilFrac = includeCeiling && ceilPct > floorPct
            ? Math.min(1, Math.max(floorFrac + 0.03, ceilPct / 100))
            : floorFrac;

          rowObj.floorBar.style.transform = `scaleX(${{floorFrac.toFixed(4)}})`;
          rowObj.ceilBar.style.transform = `scaleX(${{ceilFrac.toFixed(4)}})`;
          if (includeCeiling && ceilPct > floorPct) {{
            rowObj.gapPill.textContent = `+${{(ceilPct - floorPct).toFixed(1)}}pp`;
            rowObj.gapPill.hidden = false;
          }} else {{
            rowObj.gapPill.hidden = true;
          }}
        }});
      }}

      const sheetWidth = () => Math.max(320, sheetEl.getBoundingClientRect().width || 460);
      const sheetSpring = createSpring(600, (tx) => {{
        sheetEl.style.transform = `translate3d(${{tx.toFixed(2)}}px, 0, 0)`;
      }});
      let isSheetOpen = false;

      function openInspector(node, hopDepth, triggerEl) {{
        lastTriggerEl = triggerEl || document.activeElement;
        sheetTitle.textContent = `${{node.package}}@${{node.version}}`;
        sheetSub.textContent = `${{node.ecosystem}} · Depth ${{hopDepth}} · ${{node.repo_url || "No GitHub repo mapped"}}`;

        clearNode(sheetBody);

        const summaryRow = el("div", "wb-ledger");
        const k1 = el("div", "wb-metric");
        k1.appendChild(el("div", "kpi-label", "Scorecard"));
        k1.appendChild(el("div", "kpi-val", node.scorecard_aggregate !== null ? node.scorecard_aggregate.toFixed(1) : node.scorecard_status));
        k1.appendChild(el("div", "kpi-sub", node.scorecard_status === "scored" ? "Weekly GitHub scan" : "Treat as unverified"));
        summaryRow.appendChild(k1);

        const k2 = el("div", "wb-metric");
        k2.appendChild(el("div", "kpi-label", "Public OSV IDs"));
        k2.appendChild(el("div", "kpi-val", String(node.osv_vuln_count)));
        if (node.osv_primary_ids.length) {{
          const osvWrap = el("div", "osv-list");
          for (const vid of node.osv_primary_ids) {{
            const a = el("a", "data-pill pill-warn osv-link", vid);
            a.href = `https://osv.dev/vulnerability/${{encodeURIComponent(vid)}}`;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            a.title = `Verify ${{vid}} on osv.dev`;
            osvWrap.appendChild(a);
          }}
          k2.appendChild(osvWrap);
        }} else {{
          k2.appendChild(el("div", "kpi-sub", "None in osv.dev"));
        }}
        summaryRow.appendChild(k2);
        sheetBody.appendChild(summaryRow);

        const checksWrap = el("div");
        const chTitle = el("h3", "t-card", "Per-check scores (N/A (-1) = inconclusive / not applicable)");
        chTitle.style.marginBottom = "8px";
        checksWrap.appendChild(chTitle);
        const grid = el("div", "checks-strip");
        for (const [k, v] of Object.entries(node.checks || {{}})) {{
          const cell = el("div", "chk-cell");
          cell.appendChild(el("span", "chk-name", k));
          const cls = v === -1 ? "chk-score chk-inc" : (v < 5 ? "chk-score chk-low" : "chk-score chk-ok");
          const scoreEl = el("span", cls, v === -1 ? "N/A (-1)" : `${{v}}/10`);
          if (v === -1) scoreEl.title = "Scorecard -1: inconclusive or not applicable (not a zero score)";
          cell.appendChild(scoreEl);
          grid.appendChild(cell);
        }}
        if (grid.childElementCount === 0) {{
          checksWrap.appendChild(el("p", "t-small muted", "No per-check scores recorded in snapshot."));
        }} else {{
          checksWrap.appendChild(grid);
        }}
        sheetBody.appendChild(checksWrap);

        const helpBox = el("div");
        const hTitle = el("h3", "t-card", "Support opportunities");
        hTitle.style.marginBottom = "6px";
        helpBox.appendChild(hTitle);
        const lowChks = CHECK_ORDER.filter((c) => node.checks && c in node.checks && node.checks[c] >= 0 && node.checks[c] < 5);
        if (lowChks.length === 0) {{
          helpBox.appendChild(el("p", "t-small muted", node.scorecard_status === "scored" ? "All tracked CI and policy checks scored 5 or higher." : "Package needs Scorecard scan or repo mapping before attributing gaps."));
        }} else {{
          const list = el("ul");
          list.style.paddingLeft = "18px";
          list.style.listStyle = "disc";
          list.style.display = "grid";
          list.style.gap = "6px";
          list.style.fontSize = "14px";
          for (const c of lowChks) {{
            list.appendChild(el("li", null, `${{c}} (${{node.checks[c]}}/10): ${{PRACTICE_HELP[c]}}`));
          }}
          helpBox.appendChild(list);
        }}
        sheetBody.appendChild(helpBox);

        if (node.repo_url) {{
          const issueTitle = `Community security hygiene support (${{node.package}}@${{node.version}})`;
          const gapBullets = lowChks.length
            ? lowChks.map((c) => `- **${{c}}** (${{node.checks[c]}}/10): ${{PRACTICE_HELP[c]}}`).join("\\n")
            : "- No tracked CI/policy check scored below 5/10 in this snapshot.";
          const issueBody = [
            `Hi maintainers! While mapping runtime dependency hygiene for OpenSSF BEAR (${{node.ecosystem}} snapshot \\`${{DATA.retrieved_at}}\\`), we noticed a few low-friction CI/policy checks where community contributors could help with a scoped PR:`,
            "",
            gapBullets,
            "",
            "**Context & fair reporting note:**",
            `- Package: \\`${{node.package}}@${{node.version}}\\` (Scorecard aggregate: \\`${{node.scorecard_aggregate ?? node.scorecard_status}}\\`)`,
            `- Public OSV IDs in snapshot: ${{node.osv_primary_ids.length ? node.osv_primary_ids.map((id) => `https://osv.dev/vulnerability/${{id}}`).join(", ") : "None"}}`,
            `- Methodology & offline replay: ${{DATA.repo_url}}`,
            "- OpenSSF Scorecard checks are automated GitHub heuristics (`-1` means inconclusive/N/A), not a security verdict on maintainers. Please let us know if any of these checks do not apply to your workflow or if a small PR would be welcome!"
          ].join("\\n");

          const actionRow = el("div", "sheet-actions");
          const issueLink = el("a", "btn btn--primary", "Draft support issue");
          issueLink.href = `https://${{node.repo_url}}/issues/new?title=${{encodeURIComponent(issueTitle)}}&body=${{encodeURIComponent(issueBody)}}`;
          issueLink.target = "_blank";
          issueLink.rel = "noopener noreferrer";
          actionRow.appendChild(issueLink);

          const copyIssueBtn = el("button", "btn btn--secondary", "Copy issue markdown");
          copyIssueBtn.type = "button";
          copyIssueBtn.addEventListener("click", async () => {{
            try {{
              await navigator.clipboard.writeText(`# ${{issueTitle}}\\n\\n${{issueBody}}`);
              showToast(`Copied issue template for ${{node.package}}`);
            }} catch (_err) {{
              showToast("Clipboard unavailable; use Draft support issue link");
            }}
          }});
          actionRow.appendChild(copyIssueBtn);

          const repoLink = el("a", "btn btn--secondary", "Open repo");
          repoLink.href = `https://${{node.repo_url}}`;
          repoLink.target = "_blank";
          repoLink.rel = "noopener noreferrer";
          actionRow.appendChild(repoLink);
          sheetBody.appendChild(actionRow);
        }}

        isSheetOpen = true;
        sheetEl.classList.remove("is-opening");
        sheetBackdrop.removeAttribute("hidden");
        sheetEl.removeAttribute("hidden");
        void sheetEl.offsetWidth;
        if (!reducedMotion.matches) sheetEl.classList.add("is-opening");
        sheetSpring.setImmediate(sheetWidth() + 36);
        requestAnimationFrame(() => {{
          sheetBackdrop.classList.add("open");
          sheetSpring.to(0, {{ damping: 1.0, response: 0.34 }});
          sheetCloseBtn.focus();
        }});
      }}

      function closeInspector(releaseVel) {{
        if (!isSheetOpen) return;
        isSheetOpen = false;
        sheetBackdrop.classList.remove("open");
        sheetEl.classList.remove("is-opening");
        const offscreenX = sheetWidth() + 36;
        sheetSpring.to(offscreenX, {{
          damping: 0.85,
          response: 0.3,
          velocity: releaseVel || 0
        }});
        setTimeout(() => {{
          if (!isSheetOpen) {{
            sheetBackdrop.setAttribute("hidden", "");
            sheetEl.setAttribute("hidden", "");
            if (lastTriggerEl && typeof lastTriggerEl.focus === "function") lastTriggerEl.focus();
          }}
        }}, reducedMotion.matches ? 20 : 320);
      }}

      let dragPointerId = null;
      let dragStartX = 0;
      let dragStartOffset = 0;
      let dragActive = false;
      const moveHistory = [];

      sheetHandle.addEventListener("pointerdown", (e) => {{
        if (e.target.closest("button")) return;
        dragPointerId = e.pointerId;
        sheetHandle.setPointerCapture(dragPointerId);
        dragStartX = e.clientX;
        dragStartOffset = sheetSpring.value;
        dragActive = true;
        moveHistory.length = 0;
        moveHistory.push({{ x: e.clientX, t: performance.now() }});
      }});

      sheetHandle.addEventListener("pointermove", (e) => {{
        if (!dragActive || e.pointerId !== dragPointerId) return;
        const dx = e.clientX - dragStartX;
        const raw = dragStartOffset + dx;
        const dim = sheetWidth();
        const clamped = raw < 0 ? -rubberband(-raw, dim, 0.35) : raw;
        sheetSpring.setImmediate(clamped);
        moveHistory.push({{ x: e.clientX, t: performance.now() }});
        if (moveHistory.length > 6) moveHistory.shift();
      }});

      function endSheetDrag(e) {{
        if (!dragActive || e.pointerId !== dragPointerId) return;
        dragActive = false;
        let vel = 0;
        if (moveHistory.length >= 2) {{
          const first = moveHistory[0];
          const last = moveHistory[moveHistory.length - 1];
          const dt = Math.max(1, last.t - first.t);
          vel = ((last.x - first.x) / dt) * 1000;
        }}
        const projected = sheetSpring.value + projectMomentum(vel, 0.996);
        if (projected > sheetWidth() * 0.36) {{
          closeInspector(Math.max(0, vel));
        }} else {{
          sheetSpring.to(0, {{ damping: 0.85, response: 0.32, velocity: vel }});
        }}
        dragPointerId = null;
      }}
      sheetHandle.addEventListener("pointerup", endSheetDrag);
      sheetHandle.addEventListener("pointercancel", endSheetDrag);
      sheetBackdrop.addEventListener("click", () => closeInspector(0));
      sheetCloseBtn.addEventListener("click", () => closeInspector(0));

      function renderDepsTable() {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = activeDepth === "ALL" ? null : parseInt(activeDepth, 10);
        const q = searchInput.value.trim().toLowerCase();

        const rows = activeDepsForRoot(root, maxDepth)
          .map((d) => ({{ dep: d, node: DATA.nodes[d.purl] }}))
          .filter((item) => item.node);

        rows.sort((a, b) => {{
          const oa = a.node.osv_vuln_count, ob = b.node.osv_vuln_count;
          if (oa !== ob) return ob - oa;
          const sa = a.node.scorecard_aggregate === null ? 99 : a.node.scorecard_aggregate;
          const sb = b.node.scorecard_aggregate === null ? 99 : b.node.scorecard_aggregate;
          if (sa !== sb) return sa - sb;
          return a.dep.depth - b.dep.depth || a.node.package.localeCompare(b.node.package);
        }});

        const matched = [];
        for (const {{ dep, node }} of rows) {{
          const missingChecks = CHECK_ORDER.filter(
            (c) => node.checks && c in node.checks && node.checks[c] >= 0 && node.checks[c] < 5
          );
          const helpText = missingChecks.length > 0
            ? missingChecks.slice(0, 2).map((c) => `${{c}}: ${{PRACTICE_HELP[c]}}`).join(" · ")
            : (node.scorecard_status === "scored" ? "No CI or policy gap (<5) flagged" : "Needs Scorecard scan");

          const haystack = `${{node.package}} ${{node.version}} ${{node.scorecard_status}} ${{node.osv_primary_ids.join(" ")}} ${{helpText}}`.toLowerCase();
          if (q && !haystack.includes(q)) continue;
          matched.push({{ dep, node, helpText }});
        }}

        const DISPLAY_CAP = 5;
        const visible = matched.slice(0, DISPLAY_CAP);
        clearNode(depsTbody);

        for (const {{ dep, node, helpText }} of visible) {{
          const tr = el("tr", "dep-row");
          const pkgTh = el("th");
          pkgTh.setAttribute("scope", "row");
          const rowBtn = el("button", "row-inspect-btn", `${{node.package}}@${{node.version}}`);
          rowBtn.type = "button";
          pkgTh.appendChild(rowBtn);
          tr.appendChild(pkgTh);

          const depthTd = el("td", "mono", `Depth ${{dep.depth}}`);
          depthTd.setAttribute("data-label", "Hops");
          tr.appendChild(depthTd);

          const scTd = el("td");
          scTd.setAttribute("data-label", "Scorecard");
          if (node.scorecard_status === "scored" && node.scorecard_aggregate !== null) {{
            const cls = node.scorecard_aggregate < cutoff ? "data-pill pill-alert" : "data-pill pill-ok";
            scTd.appendChild(el("span", cls, node.scorecard_aggregate.toFixed(1)));
          }} else {{
            scTd.appendChild(el("span", "data-pill pill-muted", `Unknown (${{node.scorecard_status}})`));
          }}
          tr.appendChild(scTd);

          const osvTd = el("td");
          osvTd.setAttribute("data-label", "Public OSV IDs");
          if (node.osv_vuln_count > 0) {{
            const list = el("div", "osv-list");
            const shown = node.osv_primary_ids.slice(0, 3);
            for (const vid of shown) {{
              const a = el("a", "data-pill pill-warn osv-link", vid);
              a.href = `https://osv.dev/vulnerability/${{encodeURIComponent(vid)}}`;
              a.target = "_blank";
              a.rel = "noopener noreferrer";
              a.title = `Verify ${{vid}} on osv.dev`;
              a.addEventListener("click", (ev) => ev.stopPropagation());
              list.appendChild(a);
            }}
            if (node.osv_primary_ids.length > 3) {{
              list.appendChild(el("span", "data-pill pill-muted", `+${{node.osv_primary_ids.length - 3}} more`));
            }}
            osvTd.appendChild(list);
          }} else {{
            osvTd.textContent = "None";
          }}
          tr.appendChild(osvTd);

          const helpTd = el("td", null, helpText);
          helpTd.setAttribute("data-label", "Support opportunities");
          tr.appendChild(helpTd);

          tr.addEventListener("click", (e) => {{
            if (e.target.closest("a")) return;
            const trigger = e.target.closest("button") || rowBtn;
            openInspector(node, dep.depth, trigger);
          }});
          depsTbody.appendChild(tr);
        }}

        if (visible.length === 0) {{
          const tr = el("tr");
          const td = el("td", null, "No runtime dependencies match this filter (humantime and dotenvy carry zero runtime edges).");
          td.colSpan = 5;
          tr.appendChild(td);
          depsTbody.appendChild(tr);
        }}

        if (depsCountNote) {{
          depsCountNote.textContent = matched.length > DISPLAY_CAP
            ? `Showing top ${{visible.length}} of ${{matched.length}} runtime packages by OSV advisory and lowest Scorecard.`
            : `Showing ${{visible.length}} of ${{rows.length}} runtime packages for ${{root.name}}@${{root.version}}.`;
        }}
      }}

      function refreshAll() {{
        const cutoff = parseFloat(cutoffRange.value);
        cutoffOut.textContent = cutoff.toFixed(1);
        syncCutoffTicks(cutoff);
        syncQuickPills();
        renderRootCard();
        renderSweepTable();
        renderDepsTable();
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value);
        statusLive.textContent = root ? `${{root.ecosystem}} · ${{cutoff.toFixed(1)}}` : "";
      }}

      const syncEcoThumb = attachSpringSegmentedControl(ecoSeg, (val, shouldAnimate) => {{
        activeEco = val;
        if (!shouldAnimate) document.body.classList.add("is-scrubbing");
        populateRootsDropdown();
        pulseRootStage(shouldAnimate);
        refreshAll();
        if (!shouldAnimate) {{
          void sweepTbody.offsetWidth;
          document.body.classList.remove("is-scrubbing");
        }}
      }});

      const syncDepthThumb = attachSpringSegmentedControl(depthSeg, (val, shouldAnimate) => {{
        activeDepth = val;
        if (!shouldAnimate) document.body.classList.add("is-scrubbing");
        pulseRootStage(shouldAnimate);
        refreshAll();
        if (!shouldAnimate) {{
          void sweepTbody.offsetWidth;
          document.body.classList.remove("is-scrubbing");
        }}
      }});

      document.querySelectorAll(".quick-pill").forEach((btn) => {{
        const pick = (shouldAnimate) => {{
          const targetId = btn.dataset.root;
          const targetRoot = DATA.roots.find((r) => r.project_id === targetId);
          if (!targetRoot) return;
          if (!shouldAnimate) document.body.classList.add("is-scrubbing");
          if (activeEco !== "ALL" && activeEco !== targetRoot.ecosystem) {{
            activeEco = "ALL";
            syncEcoThumb("ALL", shouldAnimate);
            populateRootsDropdown();
          }}
          if (rootSelect.value !== targetId) {{
            rootSelect.value = targetId;
            pulseRootStage(shouldAnimate);
            refreshAll();
          }}
          if (!shouldAnimate) {{
            void sweepTbody.offsetWidth;
            document.body.classList.remove("is-scrubbing");
          }}
        }};
        btn.addEventListener("pointerdown", () => pick(true));
        btn.addEventListener("keydown", (e) => {{
          if (e.key === "Enter" || e.key === " ") {{
            e.preventDefault();
            pick(false);
          }}
        }});
      }});

      document.querySelectorAll(".tick-btn").forEach((btn) => {{
        const snap = (shouldAnimate) => {{
          if (cutoffRange.value !== btn.dataset.cut) {{
            if (!shouldAnimate) document.body.classList.add("is-scrubbing");
            cutoffRange.value = btn.dataset.cut;
            refreshAll();
            if (!shouldAnimate) {{
              void sweepTbody.offsetWidth;
              document.body.classList.remove("is-scrubbing");
            }}
          }}
        }};
        btn.addEventListener("pointerdown", () => snap(true));
        btn.addEventListener("keydown", (e) => {{
          if (e.key === "Enter" || e.key === " ") {{
            e.preventDefault();
            snap(false);
          }}
        }});
      }});

      document.addEventListener("keydown", (e) => {{
        if (e.key === "Escape" && isSheetOpen) {{
          closeInspector(0);
        }}
      }});

      let copyResetTimer = null;
      copyBtn.addEventListener("click", async () => {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const rnode = DATA.nodes[root.root_purl];
        const maxDepth = activeDepth === "ALL" ? null : parseInt(activeDepth, 10);
        const deps = activeDepsForRoot(root, maxDepth).map((d) => ({{ dep: d, node: DATA.nodes[d.purl] }}));
        const scored = deps.filter((x) => x.node.scorecard_status === "scored").length;
        const osv = deps.filter((x) => x.node.osv_vuln_count > 0);
        const md = [
          `# What You Inherit: \\`${{root.name}}@${{root.version}}\\` (${{root.ecosystem}})`,
          `- Snapshot: \\`${{DATA.retrieved_at}}\\` | Root Scorecard: \\`${{rnode.scorecard_aggregate}}\\``,
          `- Runtime deps (${{root.dep_graph_source}}): \\`${{deps.length}}\\` (\\`${{scored}}/${{deps.length}}\\` scored)`,
          `- Public OSV advisories in runtime tree: \\`${{osv.length}}\\``,
          `- Note: Automated Scorecard signals only; -1 is inconclusive and dev edges are excluded.`
        ].join("\\n");
        try {{
          await navigator.clipboard.writeText(md);
          copyBtn.classList.add("btn-confirm");
          if (copyIcon) copyIcon.setAttribute("hidden", "");
          if (checkIcon) checkIcon.removeAttribute("hidden");
          if (copyLabel) copyLabel.textContent = "Copied card";
          clearTimeout(copyResetTimer);
          copyResetTimer = setTimeout(() => {{
            copyBtn.classList.remove("btn-confirm");
            if (checkIcon) checkIcon.setAttribute("hidden", "");
            if (copyIcon) copyIcon.removeAttribute("hidden");
            if (copyLabel) copyLabel.textContent = "Copy support card";
          }}, 1800);
          showToast(`Copied support card for ${{root.name}}@${{root.version}}`);
        }} catch (_err) {{
          showToast("Clipboard unavailable; inspect sample cards in docs/sample_cards/");
        }}
      }});

      cutoffRange.addEventListener("pointerdown", () => document.body.classList.add("is-scrubbing"));
      window.addEventListener("pointerup", () => document.body.classList.remove("is-scrubbing"));
      window.addEventListener("pointercancel", () => document.body.classList.remove("is-scrubbing"));
      cutoffRange.addEventListener("keydown", (e) => {{
        if (e.key === "ArrowLeft" || e.key === "ArrowRight" || e.key === "ArrowUp" || e.key === "ArrowDown") {{
          document.body.classList.add("is-scrubbing");
        }}
      }});
      cutoffRange.addEventListener("keyup", () => document.body.classList.remove("is-scrubbing"));
      cutoffRange.addEventListener("blur", () => document.body.classList.remove("is-scrubbing"));

      rootSelect.addEventListener("change", () => {{
        pulseRootStage(true);
        refreshAll();
      }});
      cutoffRange.addEventListener("input", refreshAll);
      missingSwitch.addEventListener("change", refreshAll);
      searchInput.addEventListener("input", renderDepsTable);

      populateRootsDropdown();
      syncEcoThumb(activeEco, false);
      syncDepthThumb(activeDepth, false);
      refreshAll();

      // --- Before / After deps.dev vs Pruned Lockfile Visual (Feature #3) ---
      const baBars = document.getElementById("before-after-bars");
      const baSeg = document.getElementById("ba-mode-seg");
      let activeBaMode = "pilot4";

      function renderBeforeAfter() {{
        if (!baBars) return;
        clearNode(baBars);
        const items = activeBaMode === "pilot4"
          ? (DATA.cargo_pilot_deltas || []).map((d) => ({{
              crate: d.crate,
              before: d.depsdev_dep_count,
              after: d.runtime_dep_count,
              pruned: Math.max(0, d.depsdev_dep_count - d.runtime_dep_count),
              note: d.depsdev_osv_affected_packages > 0
                ? `OSV exposure flips ${{d.depsdev_osv_affected_packages}} affected pkg(s) -> 0 in runtime tree`
                : "Zero dev-only OSV distortion on this root"
            }}))
          : (DATA.cargo_leaking_crates || []).slice(0, 8).map((c) => ({{
              crate: c.crate,
              before: c.depsdev_total,
              after: c.after_drop_dev,
              pruned: c.extra_dev_nodes,
              note: c.leaked_names.length
                ? `Leaked direct dev deps: ${{c.leaked_names.slice(0, 4).join(", ")}}`
                : "Dev edges pruned"
            }}));

        const maxTotal = Math.max(1, ...items.map((it) => it.before));
        for (const it of items) {{
          const row = el("div", "ba-row");
          const meta = el("div", "ba-meta");
          meta.appendChild(el("span", "ba-crate", it.crate));
          meta.appendChild(el("span", "ba-nums", `deps.dev ${{it.before}} -> runtime ${{it.after}} (-${{it.pruned}} pruned)`));
          row.appendChild(meta);

          const rail = el("div", "ba-rail");
          const rtPct = (it.after / maxTotal) * 100;
          const leakPct = (it.pruned / maxTotal) * 100;
          const rtSeg = el("div", "ba-seg-rt");
          rtSeg.style.width = `${{rtPct.toFixed(1)}}%`;
          const lkSeg = el("div", "ba-seg-leak");
          lkSeg.style.width = `${{leakPct.toFixed(1)}}%`;
          rail.appendChild(rtSeg);
          rail.appendChild(lkSeg);
          row.appendChild(rail);
          row.appendChild(el("span", "ba-note", it.note));
          baBars.appendChild(row);
        }}
      }}

      if (baSeg) {{
        const syncBaThumb = attachSpringSegmentedControl(baSeg, (val) => {{
          activeBaMode = val;
          renderBeforeAfter();
        }});
        syncBaThumb(activeBaMode, false);
      }}
      renderBeforeAfter();

      // --- Zero-Backend In-Browser Lockfile Inspector (Feature #2) ---
      const lfInput = document.getElementById("lockfile-input");
      const lfFile = document.getElementById("lockfile-file");
      const lfResult = document.getElementById("lockfile-result");
      const lfSampleNpm = document.getElementById("lf-sample-npm");
      const lfSampleCargo = document.getElementById("lf-sample-cargo");
      const lfClearBtn = document.getElementById("lf-clear-btn");

      function parseLockfileText(raw) {{
        const txt = (raw || "").trim();
        if (!txt) return null;
        if (txt.startsWith("{{")) {{
          try {{
            const obj = JSON.parse(txt);
            if (obj && typeof obj === "object" && obj.packages) {{
              let runtime = 0;
              let devOnly = 0;
              let optionalOnly = 0;
              const devSamples = [];
              for (const [k, info] of Object.entries(obj.packages)) {{
                if (!k) continue;
                const pkgName = k.split("node_modules/").pop() || k;
                if (info && info.dev) {{
                  devOnly += 1;
                  if (devSamples.length < 8) devSamples.push(`${{pkgName}}@${{info.version || "?"}}`);
                }} else if (info && info.optional) {{
                  optionalOnly += 1;
                }} else {{
                  runtime += 1;
                }}
              }}
              return {{
                kind: "npm package-lock.json",
                total: runtime + devOnly + optionalOnly,
                runtime,
                devOnly,
                optionalOnly,
                samples: devSamples,
                note: devOnly > 0
                  ? `Excluded ${{devOnly}} dev-only packages tagged "dev": true (naive scans would inflate this tree by ${{Math.round((devOnly / Math.max(1, runtime)) * 100)}}%).`
                  : "No dev-only packages detected in this package-lock.json (already clean runtime-only tree)."
              }};
            }}
          }} catch (_err) {{
            return {{ error: "Invalid JSON: expected a valid npm package-lock.json (lockfileVersion 2 or 3)." }};
          }}
        }}
        if (txt.includes("[[package]]")) {{
          const blocks = txt.split(/\\[\\[package\\]\\]/).slice(1);
          const names = [];
          let edgeCount = 0;
          const versionsByName = {{}};
          for (const b of blocks) {{
            const nm = (b.match(/^\\s*name\\s*=\\s*"([^"]+)"/m) || [])[1];
            const vr = (b.match(/^\\s*version\\s*=\\s*"([^"]+)"/m) || [])[1] || "?";
            if (!nm) continue;
            names.push(`${{nm}}@${{vr}}`);
            versionsByName[nm] = (versionsByName[nm] || 0) + 1;
            const depMatch = b.match(/dependencies\\s*=\\s*\\[([\\s\\S]*?)\\]/);
            if (depMatch) {{
              const depLines = depMatch[1].match(/"[^"]+"/g);
              if (depLines) edgeCount += depLines.length;
            }}
          }}
          const multiVer = Object.entries(versionsByName).filter(([, c]) => c > 1).map(([n, c]) => `${{n}} (x${{c}})`);
          return {{
            kind: "Cargo.lock",
            total: names.length,
            edges: edgeCount,
            multiVer,
            samples: names.slice(0, 8),
            note: "Honesty note (Finding B): Cargo.lock resolves normal + build crates but does not tag dev vs. normal dependency kinds. Pair with cargo metadata --format-version 1 to isolate strict runtime edges."
          }};
        }}
        return {{ error: "Unrecognized format: paste an npm package-lock.json (v2/v3) or Cargo.lock." }};
      }}

      function renderLockfileResult() {{
        if (!lfResult || !lfInput) return;
        clearNode(lfResult);
        const res = parseLockfileText(lfInput.value);
        if (!res) {{
          lfResult.appendChild(el("p", "t-small muted", "Select a sample or paste a lockfile above to inspect runtime vs. dev packages locally."));
          return;
        }}
        if (res.error) {{
          lfResult.appendChild(el("p", "t-small", res.error));
          return;
        }}
        const ledger = el("div", "wb-ledger");
        const cells = res.kind === "Cargo.lock"
          ? [
              ["Format", "Cargo.lock", "TOML lockfile"],
              ["Total crates", String(res.total), "Incl. root & build"],
              ["Declared edges", String(res.edges), "Graph links"],
              ["Multi-version", String(res.multiVer.length), res.multiVer.slice(0, 2).join(", ") || "None"]
            ]
          : [
              ["Format", "package-lock", "npm v2/v3"],
              ["Runtime pkgs", String(res.runtime), "Shipped to users"],
              ["Dev-only pruned", String(res.devOnly), 'Tagged "dev": true'],
              ["Optional pkgs", String(res.optionalOnly), "Platform/optional"]
            ];
        for (const [l, v, s] of cells) {{
          const m = el("div", "wb-metric");
          m.appendChild(el("div", "kpi-label", l));
          m.appendChild(el("div", "kpi-val", v));
          m.appendChild(el("div", "kpi-sub", s));
          ledger.appendChild(m);
        }}
        lfResult.appendChild(ledger);
        lfResult.appendChild(el("p", "t-small", res.note));
        if (res.samples && res.samples.length) {{
          const strip = el("div", "help-strip");
          for (const s of res.samples) {{
            strip.appendChild(el("span", "data-pill pill-info", s));
          }}
          lfResult.appendChild(strip);
        }}
      }}

      if (lfInput) lfInput.addEventListener("input", renderLockfileResult);
      if (lfFile) {{
        lfFile.addEventListener("change", async (e) => {{
          const file = e.target.files && e.target.files[0];
          if (!file) return;
          lfInput.value = await file.text();
          renderLockfileResult();
          showToast(`Parsed ${{file.name}} locally in browser`);
        }});
      }}
      if (lfSampleNpm) {{
        lfSampleNpm.addEventListener("click", () => {{
          lfInput.value = JSON.stringify({{
            name: "demo-app",
            lockfileVersion: 3,
            packages: {{
              "": {{ name: "demo-app", version: "1.0.0" }},
              "node_modules/express": {{ version: "4.21.1" }},
              "node_modules/qs": {{ version: "6.13.0" }},
              "node_modules/body-parser": {{ version: "1.20.3" }},
              "node_modules/accepts": {{ version: "1.3.9" }},
              "node_modules/jest": {{ version: "29.7.0", dev: true }},
              "node_modules/eslint": {{ version: "9.12.0", dev: true }},
              "node_modules/supertest": {{ version: "7.0.0", dev: true }},
              "node_modules/fsevents": {{ version: "2.3.3", optional: true }}
            }}
          }}, null, 2);
          renderLockfileResult();
          showToast("Loaded sample package-lock.json");
        }});
      }}
      if (lfSampleCargo) {{
        lfSampleCargo.addEventListener("click", () => {{
          lfInput.value = [
            'version = 4',
            '',
            '[[package]]',
            'name = "tokio"',
            'version = "1.41.0"',
            'dependencies = ["backtrace", "pin-project-lite"]',
            '',
            '[[package]]',
            'name = "backtrace"',
            'version = "0.3.77"',
            'dependencies = ["addr2line", "cfg-if", "libc", "miniz_oxide", "object", "rustc-demangle", "windows-link"]',
            '',
            '[[package]]',
            'name = "pin-project-lite"',
            'version = "0.2.19"',
            '',
            '[[package]]',
            'name = "libc"',
            'version = "0.2.191"'
          ].join("\\n");
          renderLockfileResult();
          showToast("Loaded sample Cargo.lock snippet (tokio@1.41.0)");
        }});
      }}
      if (lfClearBtn) {{
        lfClearBtn.addEventListener("click", () => {{
          lfInput.value = "";
          renderLockfileResult();
        }});
      }}

      // --- 291-Repo CHAOSS CAF, 4-Quadrant Support Router & Live GUAC v1.1.0 ---
      const capSec = document.getElementById("capacity");
      if (capSec && DATA.capacity_audit) {{
        const ca = DATA.capacity_audit;
        const kpiBox = document.getElementById("cap-kpis");
        if (kpiBox) {{
          const wkPct = (100 * ca.weak_caf_le1 / Math.max(ca.weak_repos, 1)).toFixed(1);
          const kevPct = (100 * ca.cisa_kev / Math.max(ca.osv_total, 1)).toFixed(1);
          const goPct = (100 * ca.go_vulns_reachable / Math.max(ca.go_vulns_total, 1)).toFixed(1);
          const kpis = [
            ["Weak deps at CAF <= 1", `${{wkPct}}%`, `${{ca.weak_caf_le1}}/${{ca.weak_repos}} weak (<5.0) repos; only ${{ca.weak_caf_3plus}} have CAF >= 3`],
            ["CI all-3 verifiable", `${{ca.all_three_verifiable}} / ${{ca.total_repos}}`, `${{ca.fully_pinned}}/${{ca.with_workflows}} SHA-pinned · ${{ca.pull_request_target}} pull_request_target`],
            ["deps.dev staleness flips", `${{ca.threshold_5_flips}}`, `98d median lag · ${{ca.case_404_recovered}}/${{ca.uppercase_repos}} case-404 recovered · ${{ca.attested_sr_miss}}/${{ca.attested_pkgs}} attested SR miss`],
            ["OSV -> CISA KEV funnel", `${{ca.cisa_kev}} / ${{ca.osv_total}}`, `${{kevPct}}% KEV · ${{ca.epss_ge_0_10}} EPSS>=0.1 · Go reachable ${{ca.go_vulns_reachable}}/${{ca.go_vulns_total}} (${{goPct}}%)`],
          ];
          for (const [lbl, val, sub] of kpis) {{
            const c = el("div", "cap-kpi");
            c.appendChild(el("div", "t-label muted", lbl));
            c.appendChild(el("div", "t-stat", val));
            c.appendChild(el("div", "t-small muted", sub));
            kpiBox.appendChild(c);
          }}
        }}

        const QUAD_META = {{
          Q3_DOWNSTREAM_UPGRADE_OR_REPLACE: ["Q3 · Downstream Upgrade", "quad-q3"],
          Q2_SOLO_MAINTAINER_STEWARDSHIP: ["Q2 · Solo Stewardship", "quad-q2"],
          Q1_MULTI_MAINTAINER_HYGIENE_PR: ["Q1 · 1-PR Hygiene", "quad-q1"],
          Q4_FIX_OPENSSF_TOOLING: ["Q4 · Fix OpenSSF Tooling", "quad-q4"],
        }};
        let activeQuad = "WEAK_ALL";
        const capTbody = document.getElementById("cap-tbody");
        const capSearch = document.getElementById("cap-search-input");
        const capCaption = document.getElementById("cap-table-caption");

        function renderCapTable() {{
          if (!capTbody) return;
          const q = (capSearch && capSearch.value || "").trim().toLowerCase();
          const filtered = ca.repos.filter((r) => {{
            if (activeQuad === "WEAK_ALL") {{
              if (r.score === null || r.score >= 5.0) return false;
            }} else if (activeQuad !== "ALL_291") {{
              if (r.quad !== activeQuad || r.score === null || r.score >= 5.0) return false;
            }}
            if (q && !r.slug.toLowerCase().includes(q) && !r.quad.toLowerCase().includes(q)) return false;
            return true;
          }});
          capTbody.textContent = "";
          if (capCaption) {{
            capCaption.textContent = `Showing ${{filtered.length}} of ${{ca.total_repos}} audited GitHub dependency repositories (CAF window ${{ca.caf_window[0]}}..${{ca.caf_window[1]}})`;
          }}
          for (const r of filtered.slice(0, 80)) {{
            const tr = document.createElement("tr");
            const th = document.createElement("th");
            th.scope = "row";
            const a = document.createElement("a");
            a.href = `https://github.com/${{r.slug}}`;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            a.className = "mono";
            a.textContent = r.slug;
            th.appendChild(a);
            tr.appendChild(th);

            const tdSc = el("td", "mono", r.score === null ? "unscored" : r.score.toFixed(1));
            tdSc.dataset.label = "Live Scorecard";
            tr.appendChild(tdSc);

            const tdCaf = el("td", "mono", r.arch ? `${{r.caf}} (archived)` : String(r.caf));
            tdCaf.dataset.label = "CHAOSS CAF";
            tr.appendChild(tdCaf);

            const tdCom = el("td", "mono", String(r.commits));
            tdCom.dataset.label = "12m Human Commits";
            tr.appendChild(tdCom);

            const sigs = [];
            if (r.c404) sigs.push("case-404");
            if (r.flip) sigs.push(`flip:${{r.dd}}->${{r.score}}`);
            if (r.pin) sigs.push("SHA-pinned");
            const tdSig = el("td", "t-small mono", sigs.join(" · ") || "none");
            tdSig.dataset.label = "Signals";
            tr.appendChild(tdSig);

            const tdQ = document.createElement("td");
            tdQ.dataset.label = "Support Quadrant";
            const [qlbl, qcls] = QUAD_META[r.quad] || [r.quad, ""];
            tdQ.appendChild(el("span", `quad-badge ${{qcls}}`, qlbl));
            tr.appendChild(tdQ);
            capTbody.appendChild(tr);
          }}
        }}

        document.querySelectorAll("#cap-quad-pills .cap-pill").forEach((btn) => {{
          btn.addEventListener("click", () => {{
            activeQuad = btn.dataset.quad || "WEAK_ALL";
            document.querySelectorAll("#cap-quad-pills .cap-pill").forEach((b) => {{
              b.setAttribute("aria-pressed", b === btn ? "true" : "false");
            }});
            renderCapTable();
          }});
        }});
        if (capSearch) capSearch.addEventListener("input", renderCapTable);
        renderCapTable();

        const guacGrid = document.getElementById("guac-live-grid");
        if (guacGrid) {{
          const g = DATA.guac_live;
          const card1 = el("div", "span-6 ui ui-panel lab-panel");
          card1.appendChild(el("h3", "t-card", g ? `Live GUAC ${{g.guac_version || "v1.1.0"}} execution (32 SBOMs · 4 ecosystems)` : "GUAC v1.1.0 & CycloneDX order-invariance proof"));
          if (g && g.graphql_counts) {{
            const gc = g.graphql_counts;
            card1.appendChild(el("p", "t-small", `Ran live guacgql + guacone (keyvalue in-memory) across all ${{g.sboms_total_ingested_attempt}} real Syft SBOMs (Cargo, PyPI, npm, Go). CycloneDX 1.7 rejected (${{g.cdx_1_7_rejection_test.has_sbom_nodes_created_from_1_7}} HasSBOM); CycloneDX 1.6 pinning ingested ${{gc.has_sbom_total}} HasSBOM, ${{gc.is_dependency_total}} IsDependency edges, ${{gc.has_source_at_total}} HasSourceAt, ${{gc.certify_scorecard_total}} CertifyScorecard, and ${{gc.certify_vuln_edges_with_osv}} CertifyVuln records.`));
          }} else {{
            card1.appendChild(el("p", "t-small", "Two-pass adjacency-indexed CycloneDX parser recovers 594/594 indirect edges identically in forward and reversed order across Cargo, PyPI, and npm."));
          }}
          guacGrid.appendChild(card1);

          const card2 = el("div", "span-6 start-7 ui ui-panel lab-panel");
          card2.appendChild(el("h3", "t-card", "Two upstream Go PRs across core BEAR tools"));
          card2.appendChild(el("p", "t-small", "1) ossf/scorecard#5548 (22/22 CI green): fixes Rust release-plz Packaging: -1 detection (axum, libc, hashbrown). 2) anchore/syft#5706 (fix/package-lock-scoped-relationships): fixes npm package-lock.json v2/v3 ancestor node_modules scoping, eliminating phantom direct edges on express@5.1.0 (28->27), fastify@5.3.2 (16->15), and express@4.21.1 (32->31)."));
          guacGrid.appendChild(card2);
        }}
      }} else if (capSec) {{
        capSec.hidden = true;
      }}

      // --- Excalidraw Visual Storyboards Switcher ---
      const exFlows = DATA.excalidraw_flows || [];
      const exTabsEl = document.getElementById("ex-tabs");
      const exImgEl = document.getElementById("ex-img");
      const exSummaryEl = document.getElementById("ex-summary");
      const exSubEl = document.getElementById("ex-title-sub");
      const exOpenSvg = document.getElementById("ex-open-svg");
      const exDlScene = document.getElementById("ex-dl-scene");
      if (exTabsEl && exImgEl) {{
        const pickEx = (idx) => {{
          const item = exFlows[idx];
          if (!item) return;
          exImgEl.src = item.svg;
          exImgEl.alt = item.title;
          if (exSummaryEl) exSummaryEl.textContent = item.summary;
          if (exSubEl) exSubEl.textContent = item.title;
          if (exOpenSvg) exOpenSvg.href = item.svg;
          if (exDlScene) exDlScene.href = item.excalidraw;
          exTabsEl.querySelectorAll("button").forEach((b, i) => b.setAttribute("aria-pressed", i === idx ? "true" : "false"));
        }};
        exFlows.forEach((item, idx) => {{
          const b = el("button", "cap-pill", item.id.slice(0, 2) + ". " + item.title.split("·")[1].trim().slice(0, 24));
          b.type = "button";
          b.setAttribute("aria-pressed", idx === 0 ? "true" : "false");
          b.addEventListener("click", () => pickEx(idx));
          exTabsEl.appendChild(b);
        }});
        if (exFlows.length) pickEx(0);
      }}

      // --- Download Public Snapshot JSON (Feature #5) ---
      const dlSnapBtn = document.getElementById("download-snapshot-btn");
      if (dlSnapBtn) {{
        dlSnapBtn.addEventListener("click", () => {{
          const blob = new Blob([JSON.stringify(DATA, null, 2) + "\\n"], {{ type: "application/json" }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `bear-inherited-risk-snapshot-${{DATA.audit_date || "2026-12-07"}}.json`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          showToast("Downloaded snapshot JSON");
        }});
      }}
    }})();
  </script>
  <script type="module" src="assets/system.js"></script>
  <script type="module" src="assets/motion/motion.js"></script>
  <script type="module" src="assets/layout/layout.js"></script>
</body>
</html>
"""
    written: list[Path] = []
    for p in out_paths:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(doc, encoding="utf-8")
        written.append(p)
    return written
