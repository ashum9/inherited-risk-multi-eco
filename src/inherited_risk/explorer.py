"""Generate the zero-backend, offline-ready Fair Support Card & Threshold Explorer (HTML).

Design-engineered with:
- Emil Kowalski interaction craft: clip-path segmented controls, custom ease-out curves
  (cubic-bezier(0.23, 1, 0.32, 1)), scale(0.97) press feedback, origin-aware info popover,
  tabular numerals, Sonner-inspired confirmation toast, and reduced-motion/hover media guards.
- Modern Web Guidance accessibility: semantic landmarks, skip link, explicit labels,
  <input type="checkbox" switch>, @container responsive tables, and safe textContent DOM writes.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import make_purl


def _build_explorer_payload(
    dataset: dict[str, Any],
    analysis: dict[str, Any],
    cargo_audit: dict[str, Any],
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

    return {
        "retrieved_at": dataset["retrieved_at"],
        "audit_date": cargo_audit.get("audit_date", "2026-12-07"),
        "roots": roots_payload,
        "nodes": slim_nodes,
        "weak_sweep": analysis.get("q2_weak_definition_sweep") or {},
        "cargo_audit_headline": {
            "sample_size": cargo_audit.get("sample_size", 50),
            "depsdev_error_count": cargo_audit.get("depsdev_error_count", 24),
            "depsdev_ok_count": cargo_audit.get("depsdev_ok_count", 26),
            "leaking_crates_count": cargo_audit.get("leaking_crates_count", 14),
            "ok_crates_declaring_dev_only_deps": cargo_audit.get("ok_crates_declaring_dev_only_deps", 14),
        },
    }


def generate_explorer_html(
    dataset: dict[str, Any],
    analysis: dict[str, Any],
    cargo_audit: dict[str, Any],
    out_paths: tuple[Path, ...],
) -> list[Path]:
    """Write a zero-backend interactive HTML explorer to one or more output paths."""
    payload = _build_explorer_payload(dataset, analysis, cargo_audit)
    embedded_json = json.dumps(payload, separators=(",", ":")).replace("<", "\\u003c")

    page_title = "BEAR Inherited Risk — Fair Support Card & Threshold Explorer"
    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(page_title)}</title>
  <style>
    :root {{
      --bg: #fafafa;
      --surface: #ffffff;
      --surface-subtle: #f4f4f5;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --text: #09090b;
      --text-secondary: #52525b;
      --text-muted: #71717a;
      --accent: #0f766e;
      --accent-ink: #115e59;
      --accent-soft: #f0fdfa;
      --warn-bg: #fffbeb;
      --warn-border: #fde68a;
      --warn-ink: #92400e;
      --alert-bg: #fef2f2;
      --alert-border: #fecaca;
      --alert-ink: #991b1b;
      --ok-bg: #f0fdf4;
      --ok-border: #bbf7d0;
      --ok-ink: #166534;
      --info-bg: #f0f9ff;
      --info-border: #bae6fd;
      --info-ink: #075985;
      --focus: #c2410c;
      --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
      --ease-in-out: cubic-bezier(0.77, 0, 0.175, 1);
      --shadow-card: 0 1px 2px rgb(9 9 11 / 0.04), 0 8px 24px -16px rgb(9 9 11 / 0.12);
      --radius: 12px;
      --radius-sm: 8px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}

    *, *::before, *::after {{ box-sizing: border-box; }}

    body {{
      margin: 0;
      font-family: var(--sans);
      color: var(--text);
      background:
        radial-gradient(1200px 420px at 50% -120px, rgb(15 118 110 / 0.06), transparent 70%),
        var(--bg);
      line-height: 1.5;
      font-variant-numeric: tabular-nums;
      -webkit-font-smoothing: antialiased;
    }}

    .skip-link {{
      position: absolute;
      inset-block-start: -100px;
      inset-inline-start: 16px;
      background: var(--text);
      color: #fff;
      padding: 10px 14px;
      border-radius: var(--radius-sm);
      z-index: 200;
      text-decoration: none;
      font-weight: 600;
    }}
    .skip-link:focus {{
      inset-block-start: 12px;
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}

    :where(a, button, select, input):focus-visible {{
      outline: 2.5px solid var(--focus);
      outline-offset: 2px;
    }}

    .container {{
      max-inline-size: 1160px;
      margin-inline: auto;
      padding-inline: 20px;
    }}

    /* Header */
    header.site-header {{
      background: rgb(255 255 255 / 0.85);
      backdrop-filter: blur(10px);
      border-block-end: 1px solid var(--border);
      padding-block: 18px;
    }}

    .header-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
    }}

    .eyebrow-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-block-end: 8px;
    }}

    .status-chip {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 10px;
      border-radius: 999px;
      background: var(--accent-soft);
      border: 1px solid #99f6e4;
      color: var(--accent-ink);
      font-size: 0.78rem;
      font-weight: 600;
      letter-spacing: 0.01em;
    }}

    .status-dot {{
      inline-size: 7px;
      block-size: 7px;
      border-radius: 50%;
      background: var(--accent);
    }}

    h1 {{
      margin: 0 0 6px;
      font-size: clamp(1.45rem, 2.4vw, 1.95rem);
      font-weight: 700;
      letter-spacing: -0.025em;
      line-height: 1.15;
    }}

    .subtitle {{
      margin: 0;
      color: var(--text-secondary);
      max-inline-size: 68ch;
      font-size: 0.95rem;
    }}

    nav.header-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}

    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      min-block-size: 36px;
      padding: 6px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font: inherit;
      font-size: 0.86rem;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      transition: transform 150ms var(--ease-out), background-color 150ms ease, border-color 150ms ease;
    }}
    .btn:active {{
      transform: scale(0.97);
    }}
    .btn-primary {{
      background: var(--text);
      border-color: var(--text);
      color: #ffffff;
    }}
    @media (hover: hover) and (pointer: fine) {{
      .btn:hover {{
        background: var(--surface-subtle);
        border-color: #a1a1aa;
      }}
      .btn-primary:hover {{
        background: #27272a;
        border-color: #27272a;
      }}
    }}

    .fair-strip {{
      margin-block-start: 14px;
      padding: 10px 14px;
      border-radius: var(--radius-sm);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 0.88rem;
      color: var(--text-secondary);
    }}

    /* Origin-aware Info Popover */
    .popover-wrap {{
      position: relative;
      display: inline-block;
    }}

    .info-popover {{
      position: absolute;
      inset-inline-end: 0;
      inset-block-start: calc(100% + 8px);
      inline-size: min(360px, 86vw);
      padding: 14px 16px;
      border-radius: var(--radius);
      background: var(--surface);
      border: 1px solid var(--border-strong);
      box-shadow: 0 12px 32px -8px rgb(9 9 11 / 0.18);
      color: var(--text);
      font-size: 0.85rem;
      z-index: 80;
      transform-origin: top right;
      opacity: 1;
      transform: scale(1) translateY(0);
      transition: transform 160ms var(--ease-out), opacity 140ms var(--ease-out);
    }}

    .info-popover[hidden] {{
      display: block;
      pointer-events: none;
      opacity: 0;
      transform: scale(0.95) translateY(-4px);
    }}

    .info-popover h3 {{
      margin: 0 0 6px;
      font-size: 0.92rem;
    }}
    .info-popover ul {{
      margin: 0;
      padding-inline-start: 18px;
      display: grid;
      gap: 4px;
      color: var(--text-secondary);
    }}

    /* Layout & Cards */
    main {{
      padding-block: 22px 56px;
      display: grid;
      gap: 20px;
    }}

    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px 22px;
      box-shadow: var(--shadow-card);
    }}

    .section-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-block-end: 16px;
    }}

    .section-head h2 {{
      margin: 0;
      font-size: 1.12rem;
      font-weight: 700;
      letter-spacing: -0.015em;
    }}

    /* Emil's clip-path segmented tabs */
    .seg-shell {{
      position: relative;
      display: inline-grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
      padding: 3px;
      border-radius: 10px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      max-inline-size: 100%;
    }}

    .seg-layer {{
      display: contents;
    }}

    .seg-overlay {{
      position: absolute;
      inset: 3px;
      display: grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
      border-radius: 7px;
      background: var(--surface);
      box-shadow: 0 1px 3px rgb(9 9 11 / 0.1);
      pointer-events: none;
      clip-path: inset(0 75% 0 0 round 7px);
      transition: clip-path 200ms var(--ease-out);
      z-index: 2;
    }}

    .seg-btn {{
      position: relative;
      z-index: 1;
      border: 0;
      background: transparent;
      color: var(--text-secondary);
      font: inherit;
      font-size: 0.84rem;
      font-weight: 600;
      padding: 6px 12px;
      min-block-size: 32px;
      border-radius: 7px;
      cursor: pointer;
      white-space: nowrap;
      transition: transform 140ms var(--ease-out), color 140ms ease;
    }}
    .seg-btn:active {{
      transform: scale(0.97);
    }}

    .seg-overlay-label {{
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 0.84rem;
      font-weight: 600;
      color: var(--text);
      padding: 6px 12px;
      white-space: nowrap;
    }}

    .controls-row {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 16px;
      align-items: start;
    }}

    .control-block {{
      display: flex;
      flex-direction: column;
      gap: 7px;
    }}

    .control-label {{
      font-size: 0.84rem;
      font-weight: 600;
      color: var(--text);
    }}

    .control-select,
    .control-input {{
      min-block-size: 38px;
      padding: 6px 10px;
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-sm);
      font: inherit;
      font-size: 0.9rem;
      background: var(--surface);
      color: var(--text);
    }}

    /* Featured quick-pick root pills */
    .quick-roots {{
      margin-block-start: 14px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }}

    .quick-label {{
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-muted);
      margin-inline-end: 4px;
    }}

    .quick-pill {{
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text-secondary);
      border-radius: 999px;
      padding: 4px 11px;
      font-family: var(--mono);
      font-size: 0.78rem;
      font-weight: 600;
      cursor: pointer;
      min-block-size: 28px;
      transition: transform 150ms var(--ease-out), background-color 150ms ease, border-color 150ms ease, color 150ms ease;
    }}
    .quick-pill:active {{
      transform: scale(0.97);
    }}
    .quick-pill[aria-pressed="true"] {{
      background: var(--text);
      border-color: var(--text);
      color: #ffffff;
    }}
    @media (hover: hover) and (pointer: fine) {{
      .quick-pill:not([aria-pressed="true"]):hover {{
        background: var(--surface-subtle);
        border-color: var(--border-strong);
        color: var(--text);
      }}
    }}

    /* Range slider + clickable stops */
    .range-header {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
    }}
    .cutoff-badge {{
      font-family: var(--mono);
      font-size: 0.95rem;
      font-weight: 700;
      color: var(--accent-ink);
    }}
    .slider-el {{
      inline-size: 100%;
      accent-color: var(--accent);
      cursor: pointer;
      margin: 4px 0 2px;
    }}
    .tick-row {{
      display: flex;
      justify-content: space-between;
      gap: 4px;
    }}
    .tick-btn {{
      border: 0;
      background: transparent;
      color: var(--text-muted);
      font-family: var(--mono);
      font-size: 0.75rem;
      padding: 2px 6px;
      border-radius: 5px;
      cursor: pointer;
      transition: transform 130ms var(--ease-out), background-color 130ms ease, color 130ms ease;
    }}
    .tick-btn:active {{
      transform: scale(0.96);
    }}
    .tick-btn.active-tick {{
      background: var(--accent-soft);
      color: var(--accent-ink);
      font-weight: 700;
    }}

    .switches-bar {{
      margin-block-start: 16px;
      padding-block-start: 14px;
      border-block-start: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 14px;
      align-items: center;
    }}

    .switch-label {{
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
    }}

    input[type="checkbox"][switch] {{
      accent-color: var(--accent);
      inline-size: 2.15rem;
      block-size: 1.25rem;
      margin: 0;
      cursor: pointer;
    }}

    /* Root Support Card */
    .root-card-body {{
      transition: opacity 160ms var(--ease-out), filter 160ms var(--ease-out);
    }}
    .root-card-body.swapping {{
      opacity: 0.72;
      filter: blur(1.5px);
    }}

    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-block-end: 14px;
    }}

    .kpi {{
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 12px 14px;
    }}

    .kpi-label {{
      font-size: 0.75rem;
      color: var(--text-muted);
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}

    .kpi-val {{
      margin-block-start: 4px;
      font-size: 1.4rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      font-family: var(--mono);
    }}

    .kpi-sub {{
      margin-block-start: 2px;
      font-size: 0.8rem;
      color: var(--text-secondary);
    }}

    /* Root Check Fingerprint Grid */
    .checks-strip {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 8px;
      margin-block: 12px 14px;
    }}

    .chk-cell {{
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
      font-size: 0.78rem;
    }}
    .chk-name {{
      color: var(--text-secondary);
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .chk-score {{
      font-family: var(--mono);
      font-weight: 700;
      padding: 1px 6px;
      border-radius: 5px;
      font-size: 0.76rem;
      flex-shrink: 0;
    }}
    .chk-ok {{ background: var(--ok-bg); color: var(--ok-ink); }}
    .chk-low {{ background: var(--warn-bg); color: var(--warn-ink); }}
    .chk-inc {{ background: var(--surface-subtle); color: var(--text-muted); }}

    .cargo-callout {{
      margin-block: 10px 12px;
      padding: 12px 14px;
      border-radius: var(--radius-sm);
      background: var(--warn-bg);
      border: 1px solid var(--warn-border);
      color: var(--warn-ink);
      font-size: 0.89rem;
    }}

    .pill {{
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      line-height: 1.5;
      white-space: nowrap;
      border: 1px solid transparent;
    }}
    .pill-ok {{ background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok-ink); }}
    .pill-warn {{ background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn-ink); }}
    .pill-alert {{ background: var(--alert-bg); border-color: var(--alert-border); color: var(--alert-ink); }}
    .pill-info {{ background: var(--info-bg); border-color: var(--info-border); color: var(--info-ink); }}
    .pill-muted {{ background: var(--surface-subtle); border-color: var(--border); color: var(--text-secondary); }}

    .help-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
      margin-block-start: 6px;
    }}

    /* Tables (@container responsive + sticky headers) */
    .table-wrapper {{
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(500px, 70vh);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      container-type: inline-size;
    }}

    table {{
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.88rem;
    }}

    caption {{
      text-align: start;
      padding: 10px 14px;
      font-weight: 600;
      font-size: 0.86rem;
      color: var(--text-secondary);
      background: var(--surface-subtle);
      border-block-end: 1px solid var(--border);
    }}

    thead {{
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--surface-subtle);
    }}

    th, td {{
      padding: 10px 14px;
      text-align: start;
      border-block-end: 1px solid var(--border);
      vertical-align: middle;
    }}

    th {{
      font-weight: 700;
      font-size: 0.81rem;
      color: var(--text-secondary);
      text-transform: uppercase;
      letter-spacing: 0.02em;
    }}

    tbody th {{
      position: sticky;
      inset-inline-start: 0;
      background: var(--surface);
      font-family: var(--mono);
      font-size: 0.83rem;
      color: var(--text);
      text-transform: none;
      letter-spacing: 0;
      z-index: 1;
    }}

    @media (hover: hover) and (pointer: fine) {{
      tbody tr:hover td,
      tbody tr:hover th {{
        background: #fafafa;
      }}
    }}

    .sweep-bar-track {{
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .sweep-bar {{
      block-size: 9px;
      border-radius: 999px;
      background: var(--accent);
      min-inline-size: 4px;
      transition: inline-size 180ms var(--ease-out);
    }}
    .sweep-bar-ceil {{
      background: #d97706;
    }}

    @container (width < 620px) {{
      .responsive-deps table,
      .responsive-deps thead,
      .responsive-deps tbody,
      .responsive-deps tr,
      .responsive-deps th,
      .responsive-deps td {{
        display: block;
      }}
      .responsive-deps thead {{
        display: none;
      }}
      .responsive-deps tr {{
        margin-block-end: 10px;
        border: 1px solid var(--border);
        border-radius: var(--radius-sm);
        overflow: hidden;
      }}
      .responsive-deps tbody th {{
        position: static;
        background: var(--surface-subtle);
      }}
      .responsive-deps td::before {{
        content: attr(data-label) ": ";
        font-weight: 700;
        color: var(--text-secondary);
      }}
    }}

    .live-note {{
      margin: 6px 0 0;
      font-size: 0.84rem;
      color: var(--text-muted);
    }}

    .mono {{ font-family: var(--mono); }}

    /* Sonner-inspired toast */
    .toast {{
      position: fixed;
      inset-inline-end: 20px;
      inset-block-end: 20px;
      z-index: 150;
      padding: 10px 16px;
      border-radius: var(--radius-sm);
      background: var(--text);
      color: #ffffff;
      font-size: 0.86rem;
      font-weight: 600;
      box-shadow: 0 10px 28px -6px rgb(9 9 11 / 0.35);
      transform: translateY(120%);
      opacity: 0;
      pointer-events: none;
      transition: transform 320ms var(--ease-out), opacity 220ms var(--ease-out);
    }}
    .toast.visible {{
      transform: translateY(0);
      opacity: 1;
    }}

    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{
        transition-duration: 0.01ms !important;
      }}
      .root-card-body.swapping {{
        filter: none;
      }}
      .toast {{
        transform: none;
      }}
    }}

    footer {{
      border-block-start: 1px solid var(--border);
      padding-block: 18px 32px;
      color: var(--text-muted);
      font-size: 0.84rem;
    }}
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to explorer</a>

  <header class="site-header">
    <div class="container">
      <div class="header-top">
        <div>
          <div class="eyebrow-row">
            <span class="status-chip"><span class="status-dot" aria-hidden="true"></span>Offline Snapshot · 2026-12-07</span>
            <span class="pill pill-muted">24 Roots · 312 Packages · M=50 Cargo Audit</span>
          </div>
          <h1>BEAR Fair Support Card &amp; Threshold Explorer</h1>
          <p class="subtitle">
            See how Scorecard thresholds, dependency depth, and missing/<code>-1</code> data reshape inherited risk across
            Cargo, PyPI, and npm — framed around upstream help rather than maintainer blame.
          </p>
        </div>
        <nav class="header-links" aria-label="Documentation links">
          <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/SUMMARY.md">1-Page Summary</a>
          <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/REPORTING_PRINCIPLES.md">Fair Reporting</a>
          <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/GUIDE.md">User Guide</a>
          <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco">GitHub Repo</a>
        </nav>
      </div>

      <div class="fair-strip">
        <span>
          <strong>Reading guide:</strong> Scorecard checks reflect automated GitHub signals; <code>-1</code> is
          <em>inconclusive</em> (not <code>0</code>), and only public OSV advisories are listed.
        </span>
        <div class="popover-wrap">
          <button id="guide-btn" type="button" class="btn" aria-expanded="false" aria-controls="guide-popover">
            How Floor vs. Ceiling works
          </button>
          <div id="guide-popover" class="info-popover" hidden>
            <h3>Why two numbers?</h3>
            <ul>
              <li><strong>Optimistic floor:</strong> Counts only scored dependencies under your cutoff; treats unscored packages as safe.</li>
              <li><strong>Missing-data ceiling:</strong> Counts unscored packages as unverified so blind spots stay visible (often +15–30 pp).</li>
              <li><strong>Cargo trap:</strong> Fixed <code>7.0</code> cutoff excludes <code>8/8</code> Cargo roots, and <code>deps.dev</code> leaks dev edges on <code>14/14</code> ok crates with dev deps.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  </header>

  <main id="main-content" tabindex="-1" class="container">
    <section class="card" aria-labelledby="controls-heading">
      <div class="section-head">
        <h2 id="controls-heading">1. Cohort, Cutoff &amp; Depth Controls</h2>
        <div class="seg-shell" role="group" aria-label="Ecosystem filter" id="eco-seg">
          <div class="seg-layer">
            <button type="button" class="seg-btn" data-val="ALL" aria-pressed="true">All (24)</button>
            <button type="button" class="seg-btn" data-val="CARGO" aria-pressed="false">Cargo (8)</button>
            <button type="button" class="seg-btn" data-val="PYPI" aria-pressed="false">PyPI (8)</button>
            <button type="button" class="seg-btn" data-val="NPM" aria-pressed="false">npm (8)</button>
          </div>
          <div class="seg-overlay" aria-hidden="true">
            <span class="seg-overlay-label">All (24)</span>
            <span class="seg-overlay-label">Cargo (8)</span>
            <span class="seg-overlay-label">PyPI (8)</span>
            <span class="seg-overlay-label">npm (8)</span>
          </div>
        </div>
      </div>

      <div class="controls-row">
        <div class="control-block">
          <label class="control-label" for="root-select">Select Project Root (24 available)</label>
          <select id="root-select" class="control-select"></select>
        </div>

        <div class="control-block">
          <div class="range-header">
            <label class="control-label" for="cutoff-range">Scorecard Threshold</label>
            <span id="cutoff-out" class="cutoff-badge">5.0</span>
          </div>
          <input id="cutoff-range" class="slider-el" type="range" min="4.0" max="8.0" step="0.5" value="5.0">
          <div class="tick-row" aria-label="Preset cutoffs">
            <button type="button" class="tick-btn" data-cut="4.0">4.0</button>
            <button type="button" class="tick-btn active-tick" data-cut="5.0">5.0</button>
            <button type="button" class="tick-btn" data-cut="6.0">6.0</button>
            <button type="button" class="tick-btn" data-cut="7.0">7.0</button>
            <button type="button" class="tick-btn" data-cut="8.0">8.0</button>
          </div>
        </div>

        <div class="control-block">
          <span class="control-label" id="depth-lbl">Tree Depth</span>
          <div class="seg-shell" role="group" aria-labelledby="depth-lbl" id="depth-seg">
            <div class="seg-layer">
              <button type="button" class="seg-btn" data-val="ALL" aria-pressed="true">Full</button>
              <button type="button" class="seg-btn" data-val="1" aria-pressed="false">Depth 1</button>
              <button type="button" class="seg-btn" data-val="2" aria-pressed="false">Depth 1–2</button>
            </div>
            <div class="seg-overlay" aria-hidden="true">
              <span class="seg-overlay-label">Full</span>
              <span class="seg-overlay-label">Depth 1</span>
              <span class="seg-overlay-label">Depth 1–2</span>
            </div>
          </div>
        </div>
      </div>

      <div class="quick-roots" aria-label="Quick case studies">
        <span class="quick-label">Quick examples:</span>
        <button type="button" class="quick-pill" data-root="cargo:humantime@2.1.0">humantime@2.1.0 (dev leak)</button>
        <button type="button" class="quick-pill" data-root="cargo:tokio@1.41.0">tokio@1.41.0 (deps.dev error)</button>
        <button type="button" class="quick-pill" data-root="cargo:axum@0.7.5">axum@0.7.5 (Packaging -1)</button>
        <button type="button" class="quick-pill" data-root="cargo:pulldown-cmark@0.11.0">pulldown-cmark@0.11.0</button>
        <button type="button" class="quick-pill" data-root="pypi:requests@2.32.3">requests@2.32.3</button>
        <button type="button" class="quick-pill" data-root="npm:express@4.21.1">express@4.21.1</button>
      </div>

      <div class="switches-bar">
        <label class="switch-label" for="missing-switch">
          <input id="missing-switch" type="checkbox" switch checked>
          Show Missing-Data Ceiling alongside Optimistic Floor
        </label>

        <div class="control-block" style="min-inline-size: min(290px, 100%);">
          <label class="control-label" for="dep-search-input">Filter Dependency Table</label>
          <input id="dep-search-input" class="control-input" type="search" placeholder="package name, OSV ID, or practice...">
        </div>
      </div>

      <p id="status-live" class="live-note" aria-live="polite"></p>
    </section>

    <section class="card" aria-labelledby="root-card-heading">
      <div class="section-head">
        <h2 id="root-card-heading">2. "What You Inherit" Support Card</h2>
        <button id="copy-card-btn" type="button" class="btn btn-primary">Copy 1-Min Markdown Card</button>
      </div>
      <div id="root-card-body" class="root-card-body">
        <div id="root-kpis" class="kpi-grid"></div>
        <div id="root-checks" class="checks-strip" aria-label="Root Scorecard check profile"></div>
        <div id="root-context"></div>
        <div id="root-help-area"></div>
      </div>
    </section>

    <section class="card" aria-labelledby="sweep-heading">
      <div class="section-head">
        <h2 id="sweep-heading">3. Threshold Sweep: Six Definitions of "Weak" Dependency</h2>
      </div>
      <p id="sweep-note" class="live-note" style="margin-block: 0 12px;"></p>
      <div tabindex="0" role="region" aria-labelledby="sweep-caption" class="table-wrapper">
        <table>
          <caption id="sweep-caption">Share of well-scored roots (&gt;= active cutoff) inheriting at least one weak or unverified runtime dependency</caption>
          <thead>
            <tr>
              <th scope="col">Weak Definition</th>
              <th scope="col">Optimistic Floor</th>
              <th scope="col">Missing-Data Ceiling</th>
              <th scope="col">Floor vs. Unverified Gap</th>
            </tr>
          </thead>
          <tbody id="sweep-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-labelledby="deps-heading">
      <div class="section-head">
        <h2 id="deps-heading">4. Runtime Dependencies &amp; Community Support Opportunities</h2>
      </div>
      <div tabindex="0" role="region" aria-labelledby="deps-caption" class="table-wrapper responsive-deps">
        <table>
          <caption id="deps-caption">Sorted by public OSV count then Scorecard; dev-only edges excluded, no maintainer handles</caption>
          <thead>
            <tr>
              <th scope="col">Package &amp; Version</th>
              <th scope="col">Hops</th>
              <th scope="col">Scorecard</th>
              <th scope="col">Public OSV IDs</th>
              <th scope="col">Where Community Can Help</th>
            </tr>
          </thead>
          <tbody id="deps-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="container">
    Offline snapshot generated by <code>make replay</code> from <code>data/dataset.json</code>,
    <code>data/analysis.json</code>, and <code>data/cargo_audit_summary.json</code>. Upstream receipts:
    <a href="https://github.com/google/deps.dev/issues/430">google/deps.dev#430</a> ·
    <a href="https://github.com/ossf/scorecard/pull/5548">ossf/scorecard#5548</a>.
  </footer>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <script id="bear-data" type="application/json">{embedded_json}</script>
  <script>
    (function () {{
      const DATA = JSON.parse(document.getElementById("bear-data").textContent);

      const PRACTICE_HELP = {{
        "Maintained": "Confirm mature/stable status or offer triage help",
        "Code-Review": "Encourage PR review (when >1 maintainer)",
        "Branch-Protection": "Protect default branch from force-push",
        "Pinned-Dependencies": "SHA-pin GitHub Actions workflows",
        "SAST": "Add lightweight static check (Clippy/CodeQL/Bandit)",
        "Fuzzing": "Add fuzz target for parser/network boundary",
        "Security-Policy": "Add SECURITY.md reporting contact",
        "Token-Permissions": "Set workflow permissions: contents: read"
      }};
      const CHECK_ORDER = Object.keys(PRACTICE_HELP);

      let activeEco = "ALL";
      let activeDepth = "ALL";
      let swapTimer = null;
      let toastTimer = null;

      const ecoSeg = document.getElementById("eco-seg");
      const depthSeg = document.getElementById("depth-seg");
      const rootSelect = document.getElementById("root-select");
      const cutoffRange = document.getElementById("cutoff-range");
      const cutoffOut = document.getElementById("cutoff-out");
      const missingSwitch = document.getElementById("missing-switch");
      const searchInput = document.getElementById("dep-search-input");
      const statusLive = document.getElementById("status-live");
      const guideBtn = document.getElementById("guide-btn");
      const guidePopover = document.getElementById("guide-popover");
      const copyBtn = document.getElementById("copy-card-btn");
      const toastEl = document.getElementById("toast");

      const rootCardBody = document.getElementById("root-card-body");
      const rootKpis = document.getElementById("root-kpis");
      const rootChecks = document.getElementById("root-checks");
      const rootContext = document.getElementById("root-context");
      const rootHelpArea = document.getElementById("root-help-area");
      const sweepNote = document.getElementById("sweep-note");
      const sweepTbody = document.getElementById("sweep-tbody");
      const depsTbody = document.getElementById("deps-tbody");

      function el(tag, className, text) {{
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }}

      function clearNode(node) {{
        while (node.firstChild) node.removeChild(node.firstChild);
      }}

      function showToast(msg) {{
        toastEl.textContent = msg;
        toastEl.classList.add("visible");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove("visible"), 2400);
      }}

      function updateSegmentedClip(segEl, val) {{
        const btns = Array.from(segEl.querySelectorAll(".seg-btn"));
        const overlay = segEl.querySelector(".seg-overlay");
        const count = btns.length;
        let activeIdx = 0;
        btns.forEach((b, i) => {{
          const match = b.dataset.val === val;
          b.setAttribute("aria-pressed", match ? "true" : "false");
          if (match) activeIdx = i;
        }});
        const leftPct = (activeIdx * 100) / count;
        const rightPct = ((count - 1 - activeIdx) * 100) / count;
        overlay.style.clipPath = `inset(0 ${{rightPct.toFixed(2)}}% 0 ${{leftPct.toFixed(2)}}% round 7px)`;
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
          const opt = el("option", null, `${{r.ecosystem}} · ${{r.name}}@${{r.version}} (Scorecard ${{sc}})`);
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
          btn.classList.toggle("active-tick", parseFloat(btn.dataset.cut) === val);
        }});
      }}

      function activeDepsForRoot(root, maxDepth) {{
        return root.deps.filter((d) => maxDepth === null || d.depth <= maxDepth);
      }}

      function renderRootCard() {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const rnode = DATA.nodes[root.root_purl];
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = activeDepth === "ALL" ? null : parseInt(activeDepth, 10);
        const includeCeiling = missingSwitch.checked;

        const deps = activeDepsForRoot(root, maxDepth);
        let scoredCnt = 0;
        let lowCnt = 0;
        let unknownCnt = 0;
        let osvCnt = 0;
        const missingPracticeCounts = {{}};

        for (const d of deps) {{
          const nd = DATA.nodes[d.purl];
          if (!nd) continue;
          if (nd.osv_vuln_count > 0) osvCnt += 1;
          if (nd.scorecard_status === "scored" && nd.scorecard_aggregate !== null) {{
            scoredCnt += 1;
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
          ? `${{lowCnt}}–${{lowCnt + unknownCnt}} / ${{deps.length}}`
          : `${{lowCnt}} / ${{deps.length}}`;
        const lowSub = includeCeiling
          ? `Floor ${{lowCnt}} confirmed + ${{unknownCnt}} unscored`
          : `${{unknownCnt}} unscored treated as safe`;

        const cards = [
          ["Root Scorecard", String(rootScVal), rootMeets ? `Meets >= ${{cutoff.toFixed(1)}}` : `Below ${{cutoff.toFixed(1)}}`],
          ["Runtime Deps Shown", String(deps.length), `Source: ${{root.dep_graph_source}}`],
          [`Deps < ${{cutoff.toFixed(1)}} / Unscored`, lowRange, lowSub],
          ["Public OSV Deps", String(osvCnt), "Runtime only (dev excluded)"],
        ];
        if (root.ecosystem === "CARGO") {{
          const pkgScore = rnode.checks && "Packaging" in rnode.checks ? rnode.checks["Packaging"] : "n/a";
          const srScore = rnode.checks && "Signed-Releases" in rnode.checks ? rnode.checks["Signed-Releases"] : "n/a";
          cards.push(["Cargo -1 Signals", `Pkg ${{pkgScore}} / SR ${{srScore}}`, "-1 means inconclusive"]);
        }}

        for (const [lbl, val, sub] of cards) {{
          const box = el("div", "kpi");
          box.appendChild(el("div", "kpi-label", lbl));
          box.appendChild(el("div", "kpi-val", val));
          box.appendChild(el("div", "kpi-sub", sub));
          rootKpis.appendChild(box);
        }}

        // Root per-check fingerprint strip
        clearNode(rootChecks);
        const fingerprintChecks = [...CHECK_ORDER, ...(root.ecosystem === "CARGO" ? ["Packaging", "Signed-Releases"] : [])];
        for (const chk of fingerprintChecks) {{
          if (!rnode.checks || !(chk in rnode.checks)) continue;
          const v = rnode.checks[chk];
          const cell = el("div", "chk-cell");
          cell.appendChild(el("span", "chk-name", chk));
          const cls = v === -1 ? "chk-score chk-inc" : (v < 5 ? "chk-score chk-low" : "chk-score chk-ok");
          cell.appendChild(el("span", cls, v === -1 ? "-1" : `${{v}}/10`));
          rootChecks.appendChild(cell);
        }}

        clearNode(rootContext);
        if (root.ecosystem === "CARGO") {{
          const box = el("div", "cargo-callout");
          if (root.cargo_delta) {{
            const cd = root.cargo_delta;
            box.textContent =
              `deps.dev vs. runtime lockfile audit: deps.dev returns ${{cd.depsdev_dep_count}} deps ` +
              `(${{cd.depsdev_osv_affected_packages}} OSV-affected packages / ${{cd.depsdev_osv_dedup_advisories}} advisories ` +
              `and ${{cd.depsdev_low5_scored_obs[0]}} deps < 5.0), vs. ${{cd.runtime_dep_count}} runtime deps ` +
              `and ${{cd.runtime_osv_affected_packages}} OSV-affected packages in cargo metadata (google/deps.dev#430).`;
          }} else if (root.depsdev_graph_status !== "ok") {{
            box.textContent =
              `deps.dev returned "${{root.depsdev_graph_status}}" (0 nodes). ` +
              `Recovered ${{deps.length}} runtime deps via Cargo.lock + cargo metadata (Syft components: ${{root.syft_component_count}}).` +
              (root.name === "axum" ? " Also affected by Scorecard Packaging = -1 on release-plz (fix PR: ossf/scorecard#5548)." : "");
          }}
          if (box.textContent) rootContext.appendChild(box);
        }}

        clearNode(rootHelpArea);
        const topPractices = Object.entries(missingPracticeCounts)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 4);
        if (topPractices.length > 0) {{
          rootHelpArea.appendChild(el("p", "live-note", "Top upstream help opportunities across runtime dependencies (check score 0–4):"));
          const strip = el("div", "help-strip");
          for (const [chk, cnt] of topPractices) {{
            strip.appendChild(el("span", "pill pill-info", `${{chk}} (${{cnt}}) · ${{PRACTICE_HELP[chk]}}`));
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
          `Active cohort: ${{activeEco}} — ${{qualified.length}} of ${{pool.length}} roots meet Scorecard >= ${{cutoff.toFixed(1)}}` +
          (qualified.length === 0 ? " (lower cutoff below 6.8 or switch to All to include Cargo roots)." : ".");

        clearNode(sweepTbody);
        for (const [label, isWeak, isUnk] of defs) {{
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

          const tr = el("tr");
          const th = el("th", null, label);
          th.setAttribute("scope", "row");
          tr.appendChild(th);
          tr.appendChild(el("td", "mono", `${{floorHits}}/${{nq}} (${{floorPct}}%)`));
          tr.appendChild(
            el("td", "mono", includeCeiling ? `${{ceilHits}}/${{nq}} (${{ceilPct}}%)` : "Hidden")
          );

          const vizTd = el("td");
          const track = el("div", "sweep-bar-track");
          const fbar = el("div", "sweep-bar");
          fbar.style.inlineSize = `${{Math.max(4, Math.round(floorPct * 1.4))}}px`;
          track.appendChild(fbar);
          if (includeCeiling && ceilPct > floorPct) {{
            const cbar = el("div", "sweep-bar sweep-bar-ceil");
            cbar.style.inlineSize = `${{Math.max(4, Math.round((ceilPct - floorPct) * 1.4))}}px`;
            track.appendChild(cbar);
            track.appendChild(el("span", "pill pill-warn", `+${{(ceilPct - floorPct).toFixed(1)}}pp`));
          }}
          vizTd.appendChild(track);
          tr.appendChild(vizTd);
          sweepTbody.appendChild(tr);
        }}
      }}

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

        clearNode(depsTbody);
        let shown = 0;
        for (const {{ dep, node }} of rows) {{
          const missingChecks = CHECK_ORDER.filter(
            (c) => node.checks && c in node.checks && node.checks[c] >= 0 && node.checks[c] < 5
          );
          const helpText = missingChecks.length > 0
            ? missingChecks.slice(0, 3).map((c) => `${{c}}: ${{PRACTICE_HELP[c]}}`).join(" · ")
            : (node.scorecard_status === "scored" ? "No CI/docs practice gap (<5) flagged" : "Needs Scorecard scan (unverified, not unsafe)");

          const haystack = `${{node.package}} ${{node.version}} ${{node.scorecard_status}} ${{node.osv_primary_ids.join(" ")}} ${{helpText}}`.toLowerCase();
          if (q && !haystack.includes(q)) continue;
          shown += 1;

          const tr = el("tr");
          const pkgTh = el("th", null, `${{node.package}}@${{node.version}}`);
          pkgTh.setAttribute("scope", "row");
          tr.appendChild(pkgTh);

          const depthTd = el("td", "mono", `Depth ${{dep.depth}}`);
          depthTd.setAttribute("data-label", "Hops");
          tr.appendChild(depthTd);

          const scTd = el("td");
          scTd.setAttribute("data-label", "Scorecard");
          if (node.scorecard_status === "scored" && node.scorecard_aggregate !== null) {{
            const cls = node.scorecard_aggregate < cutoff ? "pill pill-alert" : "pill pill-ok";
            scTd.appendChild(el("span", cls, node.scorecard_aggregate.toFixed(1)));
          }} else {{
            scTd.appendChild(el("span", "pill pill-muted", `Unknown (${{node.scorecard_status}})`));
          }}
          tr.appendChild(scTd);

          const osvTd = el("td");
          osvTd.setAttribute("data-label", "Public OSV IDs");
          if (node.osv_vuln_count > 0) {{
            osvTd.appendChild(el("span", "pill pill-warn", node.osv_primary_ids.join(", ")));
          }} else {{
            osvTd.textContent = "None";
          }}
          tr.appendChild(osvTd);

          const helpTd = el("td", null, helpText);
          helpTd.setAttribute("data-label", "Where Community Can Help");
          tr.appendChild(helpTd);

          depsTbody.appendChild(tr);
        }}

        if (shown === 0) {{
          const tr = el("tr");
          const td = el("td", null, "No runtime dependencies match the active filter for this root (humantime@2.1.0 and dotenvy@0.15.7 have 0 runtime dependencies once dev edges are excluded).");
          td.colSpan = 5;
          tr.appendChild(td);
          depsTbody.appendChild(tr);
        }}
      }}

      function refreshAll(withBlurPulse) {{
        const cutoff = parseFloat(cutoffRange.value);
        cutoffOut.textContent = cutoff.toFixed(1);
        syncCutoffTicks(cutoff);
        syncQuickPills();

        if (withBlurPulse) {{
          rootCardBody.classList.add("swapping");
          clearTimeout(swapTimer);
          swapTimer = setTimeout(() => rootCardBody.classList.remove("swapping"), 140);
        }}

        renderRootCard();
        renderSweepTable();
        renderDepsTable();
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value);
        statusLive.textContent = root
          ? `Showing ${{root.name}}@${{root.version}} (${{root.ecosystem}}) at cutoff ${{cutoff.toFixed(1)}}.`
          : "";
      }}

      // Segmented tab clicks
      ecoSeg.addEventListener("click", (e) => {{
        const btn = e.target.closest(".seg-btn");
        if (!btn) return;
        activeEco = btn.dataset.val;
        updateSegmentedClip(ecoSeg, activeEco);
        populateRootsDropdown();
        refreshAll(true);
      }});

      depthSeg.addEventListener("click", (e) => {{
        const btn = e.target.closest(".seg-btn");
        if (!btn) return;
        activeDepth = btn.dataset.val;
        updateSegmentedClip(depthSeg, activeDepth);
        refreshAll(true);
      }});

      // Quick case-study pills
      document.querySelectorAll(".quick-pill").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          const targetId = btn.dataset.root;
          const targetRoot = DATA.roots.find((r) => r.project_id === targetId);
          if (!targetRoot) return;
          if (activeEco !== "ALL" && activeEco !== targetRoot.ecosystem) {{
            activeEco = "ALL";
            updateSegmentedClip(ecoSeg, "ALL");
            populateRootsDropdown();
          }}
          rootSelect.value = targetId;
          refreshAll(true);
        }});
      }});

      // Clickable slider ticks
      document.querySelectorAll(".tick-btn").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          cutoffRange.value = btn.dataset.cut;
          refreshAll(false);
        }});
      }});

      // Origin-aware guide popover
      guideBtn.addEventListener("click", () => {{
        const open = guidePopover.hasAttribute("hidden");
        if (open) {{
          guidePopover.removeAttribute("hidden");
          guideBtn.setAttribute("aria-expanded", "true");
        }} else {{
          guidePopover.setAttribute("hidden", "");
          guideBtn.setAttribute("aria-expanded", "false");
        }}
      }});
      document.addEventListener("click", (e) => {{
        if (!guidePopover.hasAttribute("hidden") && !e.target.closest(".popover-wrap")) {{
          guidePopover.setAttribute("hidden", "");
          guideBtn.setAttribute("aria-expanded", "false");
        }}
      }});
      document.addEventListener("keydown", (e) => {{
        if (e.key === "Escape" && !guidePopover.hasAttribute("hidden")) {{
          guidePopover.setAttribute("hidden", "");
          guideBtn.setAttribute("aria-expanded", "false");
          guideBtn.focus();
        }}
      }});

      // Copy 1-minute non-shaming markdown card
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
          showToast(`Copied 1-min card for ${{root.name}}@${{root.version}}`);
        }} catch (_err) {{
          showToast("Clipboard unavailable — view cards in docs/sample_cards/");
        }}
      }});

      rootSelect.addEventListener("change", () => refreshAll(true));
      // Instant updates during continuous slider drag / search typing (no transition delay)
      cutoffRange.addEventListener("input", () => refreshAll(false));
      missingSwitch.addEventListener("change", () => refreshAll(false));
      searchInput.addEventListener("input", renderDepsTable);

      updateSegmentedClip(ecoSeg, activeEco);
      updateSegmentedClip(depthSeg, activeDepth);
      populateRootsDropdown();
      refreshAll(false);
    }})();
  </script>
</body>
</html>
"""
    written: list[Path] = []
    for p in out_paths:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(doc, encoding="utf-8")
        written.append(p)
    return written
