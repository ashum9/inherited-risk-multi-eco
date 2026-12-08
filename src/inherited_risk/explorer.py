"""Generate the zero-backend, offline-ready Fair Support Card & Threshold Explorer (HTML).

Crafted with Apple Fluid Interface & HIG principles:
- Continuous 1:1 pointer feedback and zero-latency scrubbing across cutoffs (4.0..8.0)
- Interruptible critically-damped springs (damping=1.0, response=0.28s; bounce ~0.82 on flick)
  with velocity handoff, momentum projection (0.998 decay), and boundary rubber-banding
- Translucent frosted-glass sticky chrome (backdrop-filter + dark/light system vibrancy)
- Optical typography (size-specific tracking/leading, tabular-nums, rem spacing)
- Slide-over Dependency Inspector sheet with 1:1 swipe-to-dismiss + safe DOM textContent rendering
- Full support for prefers-reduced-motion, prefers-reduced-transparency, prefers-contrast, and WCAG landmarks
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
  <meta name="color-scheme" content="light">
  <title>{html.escape(page_title)}</title>
  <style>
    :root {{
      --bg: #fbfbfd;
      --surface: #ffffff;
      --surface-elevated: #ffffff;
      --surface-subtle: #f4f5f7;
      --glass-bg: rgb(255 255 255 / 0.8);
      --glass-sheet: rgb(255 255 255 / 0.94);
      --glass-border: rgb(15 23 42 / 0.08);
      --border: rgb(15 23 42 / 0.08);
      --border-strong: rgb(15 23 42 / 0.14);
      --text: #111827;
      --text-secondary: #374151;
      --text-muted: #64748b;
      --tint: #0071e3;
      --tint-soft: rgb(0 113 227 / 0.09);
      --tint-ink: #0058b0;
      --green: #15803d;
      --green-bg: rgb(22 163 74 / 0.11);
      --amber: #a16207;
      --amber-bg: rgb(245 158 11 / 0.13);
      --red: #b91c1c;
      --red-bg: rgb(239 68 68 / 0.11);
      --purple: #6b21a8;
      --purple-bg: rgb(147 51 234 / 0.09);
      --scrim: rgb(15 23 42 / 0.14);
      --shadow-card:
        0 0 0 1px rgb(15 23 42 / 0.04),
        0 1px 2px rgb(15 23 42 / 0.03),
        0 8px 24px -10px rgb(15 23 42 / 0.07);
      --shadow-popover:
        0 0 0 1px rgb(15 23 42 / 0.06),
        0 16px 36px -10px rgb(15 23 42 / 0.14),
        0 4px 12px -4px rgb(15 23 42 / 0.05);
      --shadow-sheet:
        0 0 0 1px rgb(15 23 42 / 0.06),
        -10px 0 40px -12px rgb(15 23 42 / 0.14);
      --radius-lg: 20px;
      --radius: 14px;
      --radius-sm: 10px;
      --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
      --ease-in-out: cubic-bezier(0.77, 0, 0.175, 1);
      --ease-drawer: cubic-bezier(0.32, 0.72, 0, 1);
      --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", system-ui, sans-serif;
      --mono: "SF Mono", ui-monospace, Menlo, Monaco, Consolas, monospace;
      font: 100%/1.5 var(--sans);
    }}

    @media (prefers-reduced-transparency: reduce) {{
      :root {{
        --glass-bg: var(--surface);
        --glass-sheet: var(--surface);
      }}
      .sticky-nav, .sheet, .info-popover, .sheet-backdrop {{
        backdrop-filter: none !important;
        -webkit-backdrop-filter: none !important;
      }}
    }}

    @media (prefers-contrast: more) {{
      :root {{
        --border: var(--text-muted);
        --border-strong: var(--text);
        --glass-bg: var(--surface);
        --glass-sheet: var(--surface);
      }}
    }}

    *, *::before, *::after {{ box-sizing: border-box; }}

    body {{
      margin: 0;
      font-family: var(--sans);
      color: var(--text);
      background:
        radial-gradient(960px 440px at 16% -8%, rgb(0 113 227 / 0.05), transparent 65%),
        radial-gradient(840px 400px at 86% -6%, rgb(16 185 129 / 0.04), transparent 65%),
        var(--bg);
      font-variant-numeric: tabular-nums;
      -webkit-font-smoothing: antialiased;
      text-rendering: optimizeLegibility;
    }}

    .skip-link {{
      position: absolute;
      inset-block-start: -8rem;
      inset-inline-start: 1rem;
      padding: 0.65rem 1rem;
      border-radius: var(--radius-sm);
      background: var(--tint);
      color: #ffffff;
      font-weight: 600;
      text-decoration: none;
      z-index: 500;
    }}
    .skip-link:focus {{
      inset-block-start: 0.75rem;
      outline: 3px solid var(--tint);
      outline-offset: 2px;
    }}

    :where(a, button, select, input):focus-visible {{
      outline: 2.5px solid var(--tint);
      outline-offset: 2px;
    }}

    .shell {{
      max-inline-size: 74rem;
      margin-inline: auto;
      padding-inline: clamp(1rem, 3vw, 2rem);
    }}

    /* Translucent Apple Floating Chrome Navigation */
    .sticky-nav {{
      position: sticky;
      inset-block-start: 0;
      z-index: 60;
      background: var(--glass-bg);
      backdrop-filter: blur(22px) saturate(180%);
      -webkit-backdrop-filter: blur(22px) saturate(180%);
      border-block-end: 1px solid var(--border);
    }}
    /* Subtle scroll-edge fade underneath floating chrome */
    .sticky-nav::after {{
      content: "";
      position: absolute;
      inset-inline: 0;
      inset-block-end: -14px;
      block-size: 14px;
      background: linear-gradient(to bottom, rgb(15 23 42 / 0.025), transparent);
      pointer-events: none;
    }}

    .nav-inner {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding-block: 0.7rem;
    }}

    .brand-cluster {{
      display: flex;
      align-items: center;
      gap: 0.65rem;
      min-inline-size: 0;
    }}

    .brand-mark {{
      inline-size: 1.85rem;
      block-size: 1.85rem;
      border-radius: 9px;
      background: linear-gradient(145deg, var(--tint), #30d158);
      display: grid;
      place-items: center;
      color: #fff;
      font-weight: 700;
      font-size: 0.9rem;
      box-shadow: 0 2px 8px rgb(0 113 227 / 0.28);
      flex-shrink: 0;
    }}

    .brand-title {{
      font-weight: 600;
      font-size: 0.92rem;
      letter-spacing: -0.01em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}

    .nav-actions {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }}

    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.35rem;
      min-block-size: 2.15rem;
      padding: 0.38rem 0.85rem;
      border-radius: 999px;
      border: 1px solid var(--border-strong);
      background: var(--surface-elevated);
      color: var(--text);
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.04);
      font: inherit;
      font-size: 0.82rem;
      font-weight: 600;
      letter-spacing: 0.005em;
      text-decoration: none;
      cursor: pointer;
      touch-action: manipulation;
      transition:
        transform 160ms var(--ease-out),
        background-color 140ms var(--ease-out),
        border-color 140ms var(--ease-out),
        box-shadow 140ms var(--ease-out),
        color 140ms var(--ease-out);
    }}
    .btn:active {{
      transform: scale(0.97);
    }}
    .btn-tint {{
      background: linear-gradient(180deg, #0077ed 0%, #0066cc 100%);
      border-color: rgb(0 88 176 / 0.25);
      box-shadow: 0 1px 2px rgb(0 102 204 / 0.22), inset 0 1px 0 rgb(255 255 255 / 0.22);
      color: #ffffff;
    }}
    .btn-confirm {{
      background: var(--green) !important;
      border-color: transparent !important;
      box-shadow: 0 1px 2px rgb(21 128 61 / 0.22) !important;
      color: #ffffff !important;
    }}
    .copy-btn-fixed {{
      min-inline-size: 9.6rem;
    }}
    .btn-icon {{
      inline-size: 0.92rem;
      block-size: 0.92rem;
      flex-shrink: 0;
    }}
    @media (hover: hover) and (pointer: fine) {{
      .btn:hover {{
        background: #f8fafc;
        border-color: rgb(15 23 42 / 0.2);
      }}
      .btn-tint:hover {{
        background: linear-gradient(180deg, #006be0 0%, #0058b0 100%);
      }}
      .btn-tint.btn-confirm:hover {{
        background: var(--green) !important;
      }}
    }}

    /* Editorial Hero with Optical Typography & First-Load Reveal */
    @keyframes bearEnter {{
      from {{
        opacity: 0;
        transform: translate3d(0, 10px, 0);
      }}
      to {{
        opacity: 1;
        transform: none;
      }}
    }}
    .hero {{
      padding-block: 1.85rem 1.2rem;
      animation: bearEnter 300ms var(--ease-out) backwards;
    }}
    .hero-eyebrow {{
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.26rem 0.72rem;
      border-radius: 999px;
      background: #ffffff;
      border: 1px solid var(--border);
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.04);
      font-size: 0.75rem;
      font-weight: 600;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      color: var(--tint-ink);
      margin-block-end: 0.65rem;
    }}
    .live-dot {{
      inline-size: 0.45rem;
      block-size: 0.45rem;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 0 3px rgb(22 163 74 / 0.14);
    }}
    h1 {{
      margin: 0 0 0.5rem;
      font-size: clamp(1.8rem, 3.4vw, 2.45rem);
      font-weight: 700;
      line-height: 1.07;
      letter-spacing: -0.032em;
      font-optical-sizing: auto;
      text-wrap: balance;
    }}
    .hero-lead {{
      margin: 0;
      font-size: 1rem;
      line-height: 1.5;
      letter-spacing: -0.005em;
      color: var(--text-secondary);
      max-inline-size: 64ch;
      text-wrap: pretty;
    }}

    /* Popover anchored to trigger */
    .popover-anchor {{
      position: relative;
      display: inline-block;
    }}
    .info-popover {{
      position: absolute;
      inset-inline-end: 0;
      inset-block-start: calc(100% + 10px);
      inline-size: min(23rem, 88vw);
      padding: 1rem 1.1rem;
      border-radius: var(--radius);
      background: var(--glass-sheet);
      backdrop-filter: blur(24px) saturate(180%);
      -webkit-backdrop-filter: blur(24px) saturate(180%);
      border: 1px solid var(--border);
      box-shadow: var(--shadow-popover);
      transform-origin: top right;
      visibility: visible;
      opacity: 1;
      transform: scale(1) translate3d(0, 0, 0);
      filter: blur(0px);
      transition:
        transform 180ms var(--ease-out),
        opacity 160ms var(--ease-out),
        filter 160ms var(--ease-out),
        visibility 0s linear 0s;
      z-index: 90;
    }}
    .info-popover[hidden] {{
      display: block;
      visibility: hidden;
      pointer-events: none;
      opacity: 0;
      transform: scale(0.95) translate3d(0, -4px, 0);
      filter: blur(2px);
      transition:
        transform 130ms var(--ease-out),
        opacity 120ms var(--ease-out),
        filter 120ms var(--ease-out),
        visibility 0s linear 130ms;
    }}
    .info-popover h3 {{
      margin: 0 0 0.45rem;
      font-size: 0.92rem;
      letter-spacing: -0.01em;
    }}
    .info-popover ul {{
      margin: 0;
      padding-inline-start: 1.1rem;
      font-size: 0.84rem;
      color: var(--text-secondary);
      display: grid;
      gap: 0.35rem;
    }}

    main {{
      padding-block: 0.5rem 4rem;
      display: grid;
      gap: 1.25rem;
    }}

    .surface-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: clamp(1.1rem, 2.5vw, 1.6rem);
      box-shadow: var(--shadow-card);
      animation: bearEnter 320ms var(--ease-out) backwards;
    }}
    main > .surface-card:nth-of-type(1) {{ animation-delay: 45ms; }}
    main > .surface-card:nth-of-type(2) {{ animation-delay: 90ms; }}
    main > .surface-card:nth-of-type(3) {{ animation-delay: 125ms; }}
    main > .surface-card:nth-of-type(4) {{ animation-delay: 155ms; }}

    .root-stage {{
      transition: filter 170ms var(--ease-out), opacity 170ms var(--ease-out);
    }}
    .root-stage.is-swapping {{
      filter: blur(2px);
      opacity: 0.72;
      transition-duration: 0ms;
    }}

    .section-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-block-end: 1rem;
    }}
    .section-head h2 {{
      margin: 0;
      font-size: 1.15rem;
      font-weight: 700;
      line-height: 1.2;
      letter-spacing: -0.018em;
    }}

    /* Spring-driven Apple Segmented Control */
    .seg-control {{
      position: relative;
      display: inline-grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
      padding: 3px;
      border-radius: 11px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      user-select: none;
      touch-action: pan-y;
    }}
    .seg-thumb {{
      position: absolute;
      inset-block: 3px;
      inset-inline-start: 3px;
      border-radius: 8px;
      background: #ffffff;
      box-shadow: 0 1px 3px rgb(15 23 42 / 0.09), 0 1px 1px rgb(15 23 42 / 0.04);
      border: 1px solid rgb(15 23 42 / 0.06);
      pointer-events: none;
      will-change: transform;
      z-index: 1;
    }}
    .seg-btn {{
      position: relative;
      z-index: 2;
      border: 0;
      background: transparent;
      color: var(--text-secondary);
      font: inherit;
      font-size: 0.82rem;
      font-weight: 600;
      padding: 0.38rem 0.85rem;
      min-block-size: 2rem;
      border-radius: 8px;
      cursor: pointer;
      white-space: nowrap;
      transition: color 140ms var(--ease-out), transform 150ms var(--ease-out);
    }}
    .seg-btn:active {{
      transform: scale(0.97);
    }}
    .seg-btn[aria-pressed="true"] {{
      color: var(--text);
    }}

    /* Controls Layout */
    .controls-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr));
      gap: 1.1rem;
      align-items: start;
    }}
    .field {{
      display: flex;
      flex-direction: column;
      gap: 0.42rem;
    }}
    .field-label {{
      font-size: 0.8rem;
      font-weight: 600;
      letter-spacing: 0.01em;
      color: var(--text-secondary);
    }}
    .control-select, .control-input {{
      min-block-size: 2.4rem;
      padding: 0.4rem 0.72rem;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--surface-elevated);
      color: var(--text);
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.03);
      font: inherit;
      font-size: 0.9rem;
      transition: border-color 140ms var(--ease-out), box-shadow 140ms var(--ease-out);
    }}
    .control-select:focus-visible, .control-input:focus-visible {{
      outline: none;
      border-color: var(--tint);
      box-shadow: 0 0 0 3px rgb(0 113 227 / 0.14);
    }}
    @media (hover: hover) and (pointer: fine) {{
      .control-select:hover, .control-input:hover {{
        border-color: rgb(15 23 42 / 0.22);
      }}
    }}

    /* Tactile Cutoff Scrubber */
    .cutoff-top {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
    }}
    .cutoff-readout {{
      font-family: var(--mono);
      font-size: 1rem;
      font-weight: 700;
      color: var(--tint-ink);
    }}
    .apple-range {{
      inline-size: 100%;
      block-size: 1.5rem;
      appearance: none;
      -webkit-appearance: none;
      background: transparent;
      cursor: pointer;
      margin: 0.2rem 0;
    }}
    .apple-range::-webkit-slider-runnable-track {{
      block-size: 6px;
      border-radius: 999px;
      background: #e2e5ea;
      box-shadow: inset 0 1px 2px rgb(15 23 42 / 0.08);
    }}
    .apple-range::-webkit-slider-thumb {{
      -webkit-appearance: none;
      appearance: none;
      inline-size: 18px;
      block-size: 18px;
      margin-block-start: -6px;
      border-radius: 50%;
      background: #ffffff;
      border: 1px solid rgb(15 23 42 / 0.14);
      box-shadow: 0 1px 3px rgb(15 23 42 / 0.16), 0 0 0 2px rgb(0 113 227 / 0.12);
      transition: transform 140ms var(--ease-out), box-shadow 140ms var(--ease-out);
    }}
    .apple-range:active::-webkit-slider-thumb {{
      transform: scale(1.08);
      box-shadow: 0 2px 6px rgb(0 113 227 / 0.24), 0 0 0 4px rgb(0 113 227 / 0.16);
    }}
    .apple-range::-moz-range-track {{
      block-size: 6px;
      border-radius: 999px;
      background: #e2e5ea;
    }}
    .apple-range::-moz-range-thumb {{
      inline-size: 18px;
      block-size: 18px;
      border-radius: 50%;
      background: #ffffff;
      border: 1px solid rgb(15 23 42 / 0.14);
      box-shadow: 0 1px 3px rgb(15 23 42 / 0.16), 0 0 0 2px rgb(0 113 227 / 0.12);
    }}
    .tick-row {{
      display: flex;
      justify-content: space-between;
      gap: 0.25rem;
    }}
    .tick-btn {{
      border: 0;
      background: transparent;
      color: var(--text-muted);
      font-family: var(--mono);
      font-size: 0.75rem;
      padding: 0.18rem 0.45rem;
      border-radius: 6px;
      cursor: pointer;
      transition:
        transform 150ms var(--ease-out),
        background-color 140ms var(--ease-out),
        color 140ms var(--ease-out);
    }}
    .tick-btn:active {{ transform: scale(0.96); }}
    @media (hover: hover) and (pointer: fine) {{
      .tick-btn:hover {{
        background: var(--surface-subtle);
        color: var(--text);
      }}
    }}
    .tick-btn.is-active {{
      background: var(--tint-soft);
      color: var(--tint-ink);
      font-weight: 700;
    }}

    /* Quick case study pills */
    .quick-strip {{
      margin-block-start: 1rem;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }}
    .quick-label {{
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--text-muted);
      margin-inline-end: 0.2rem;
    }}
    .quick-pill {{
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text-secondary);
      border-radius: 999px;
      padding: 0.28rem 0.72rem;
      font-family: var(--mono);
      font-size: 0.76rem;
      font-weight: 600;
      cursor: pointer;
      min-block-size: 1.8rem;
      transition:
        transform 160ms var(--ease-out),
        background-color 140ms var(--ease-out),
        color 140ms var(--ease-out),
        border-color 140ms var(--ease-out);
    }}
    .quick-pill:active {{ transform: scale(0.97); }}
    @media (hover: hover) and (pointer: fine) {{
      .quick-pill:not([aria-pressed="true"]):hover {{
        border-color: var(--border-strong);
        color: var(--text);
      }}
    }}
    .quick-pill[aria-pressed="true"] {{
      background: #ffffff;
      color: var(--tint-ink);
      border-color: rgb(0 113 227 / 0.36);
      box-shadow: 0 0 0 1px rgb(0 113 227 / 0.12), 0 2px 6px -1px rgb(0 113 227 / 0.15);
    }}

    .switches-bar {{
      margin-block-start: 1rem;
      padding-block-start: 0.95rem;
      border-block-start: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
    }}
    .switch-label {{
      display: inline-flex;
      align-items: center;
      gap: 0.65rem;
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
    }}
    input[type="checkbox"][switch] {{
      appearance: none;
      -webkit-appearance: none;
      position: relative;
      inline-size: 2.5rem;
      block-size: 1.45rem;
      margin: 0;
      border-radius: 999px;
      background: #e2e5ea;
      border: 1px solid rgb(15 23 42 / 0.08);
      box-shadow: inset 0 1px 2px rgb(15 23 42 / 0.08);
      cursor: pointer;
      transition: background-color 180ms var(--ease-out), border-color 180ms var(--ease-out);
      flex-shrink: 0;
    }}
    input[type="checkbox"][switch]::after {{
      content: "";
      position: absolute;
      inset-block-start: 2px;
      inset-inline-start: 2px;
      inline-size: calc(1.45rem - 6px);
      block-size: calc(1.45rem - 6px);
      border-radius: 50%;
      background: #ffffff;
      box-shadow: 0 1px 3px rgb(15 23 42 / 0.2), 0 0 0 1px rgb(15 23 42 / 0.04);
      transition: transform 180ms var(--ease-out);
    }}
    input[type="checkbox"][switch]:checked {{
      background: var(--tint);
      border-color: rgb(0 88 176 / 0.2);
      box-shadow: none;
    }}
    input[type="checkbox"][switch]:checked::after {{
      transform: translate3d(1.05rem, 0, 0);
    }}
    input[type="checkbox"][switch]:active::after {{
      transform: scale(0.92);
    }}
    input[type="checkbox"][switch]:checked:active::after {{
      transform: translate3d(1.05rem, 0, 0) scale(0.92);
    }}

    /* Root Support Card & Fingerprint */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
      gap: 0.75rem;
      margin-block-end: 0.9rem;
    }}
    .kpi {{
      background: linear-gradient(180deg, #ffffff 0%, #f8fafc 100%);
      border: 1px solid var(--border);
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.03);
      border-radius: var(--radius);
      padding: 0.85rem 0.95rem;
    }}
    .kpi-label {{
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--text-muted);
    }}
    .kpi-val {{
      margin-block-start: 0.25rem;
      font-size: 1.45rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      font-family: var(--mono);
    }}
    .kpi-sub {{
      margin-block-start: 0.15rem;
      font-size: 0.78rem;
      color: var(--text-secondary);
    }}

    .checks-strip {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(9.5rem, 1fr));
      gap: 0.5rem;
      margin-block: 0.85rem 1rem;
    }}
    .chk-cell {{
      padding: 0.5rem 0.65rem;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface-elevated);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.4rem;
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
      font-size: 0.74rem;
      padding: 0.1rem 0.42rem;
      border-radius: 6px;
      flex-shrink: 0;
    }}
    .chk-ok {{ background: var(--green-bg); color: var(--green); }}
    .chk-low {{ background: var(--amber-bg); color: var(--amber); }}
    .chk-inc {{ background: var(--surface-subtle); color: var(--text-muted); }}

    .cargo-callout {{
      margin-block: 0.75rem 0.9rem;
      padding: 0.8rem 1rem;
      border-radius: var(--radius);
      background: var(--amber-bg);
      border: 1px solid rgb(255 159 10 / 0.35);
      color: var(--amber);
      font-size: 0.88rem;
      font-weight: 500;
    }}

    .pill {{
      display: inline-flex;
      align-items: center;
      padding: 0.16rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1.45;
      white-space: nowrap;
    }}
    .pill-ok {{ background: var(--green-bg); color: var(--green); }}
    .pill-warn {{ background: var(--amber-bg); color: var(--amber); }}
    .pill-alert {{ background: var(--red-bg); color: var(--red); }}
    .pill-info {{ background: var(--tint-soft); color: var(--tint-ink); }}
    .pill-muted {{ background: var(--surface-subtle); color: var(--text-secondary); }}

    .help-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem;
      margin-block-start: 0.4rem;
    }}

    /* Tables (@container responsive + clickable rows to open Inspector Sheet) */
    .table-wrapper {{
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(32rem, 68vh);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      container-type: inline-size;
    }}
    table {{
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.87rem;
    }}
    caption {{
      text-align: start;
      padding: 0.65rem 0.9rem;
      font-weight: 600;
      font-size: 0.84rem;
      color: var(--text-secondary);
      background: #fafbfc;
      border-block-end: 1px solid var(--border);
    }}
    thead {{
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: #f8fafc;
    }}
    th, td {{
      padding: 0.65rem 0.9rem;
      text-align: start;
      border-block-end: 1px solid rgb(15 23 42 / 0.06);
      vertical-align: middle;
    }}
    th {{
      font-weight: 700;
      font-size: 0.74rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--text-muted);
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

    .dep-row {{
      cursor: pointer;
      transition: background-color 120ms var(--ease-out);
    }}
    @media (hover: hover) and (pointer: fine) {{
      .dep-row:hover td,
      .dep-row:hover th {{
        background: rgb(0 113 227 / 0.045);
      }}
      .dep-row:hover .row-inspect-btn {{
        text-decoration-color: var(--tint);
      }}
    }}

    .row-inspect-btn {{
      border: 0;
      background: transparent;
      color: inherit;
      font: inherit;
      padding: 0;
      text-align: start;
      cursor: pointer;
      font-weight: 700;
      text-decoration: underline;
      text-decoration-color: var(--border-strong);
      text-underline-offset: 3px;
    }}

    .sweep-bar-track {{
      display: flex;
      align-items: center;
      gap: 0.55rem;
    }}
    .sweep-rail {{
      position: relative;
      inline-size: 140px;
      block-size: 0.55rem;
      border-radius: 999px;
      background: var(--surface-subtle);
      overflow: hidden;
      flex-shrink: 0;
    }}
    .sweep-bar {{
      position: absolute;
      inset: 0;
      border-radius: 999px;
      background: var(--tint);
      transform-origin: left center;
      transform: scaleX(0);
      transition: transform 220ms var(--ease-out);
      will-change: transform;
      z-index: 2;
    }}
    .sweep-bar-ceil {{
      background: var(--amber);
      z-index: 1;
    }}
    .is-scrubbing .sweep-bar {{
      transition-duration: 0ms;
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
      .responsive-deps thead {{ display: none; }}
      .responsive-deps tr {{
        margin-block-end: 0.75rem;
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
        color: var(--text-muted);
      }}
    }}

    /* Translucent Slide-Over Inspector Sheet (Gesture Drag + Velocity Projection + Rubber-banding) */
    .sheet-backdrop {{
      position: fixed;
      inset: 0;
      background: var(--scrim);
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
      inset-block: 12px;
      inset-inline-end: 12px;
      inline-size: min(29rem, calc(100vw - 24px));
      border-radius: var(--radius-lg);
      background: var(--glass-sheet);
      backdrop-filter: blur(28px) saturate(180%);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--glass-border);
      box-shadow: var(--shadow-sheet);
      z-index: 210;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      transform: translate3d(110%, 0, 0);
      will-change: transform;
      touch-action: pan-y;
    }}
    .sheet-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding: 1rem 1.25rem;
      border-block-end: 1px solid var(--border);
      cursor: grab;
    }}
    .sheet-header:active {{ cursor: grabbing; }}
    .sheet-grabber {{
      inline-size: 2.2rem;
      block-size: 0.25rem;
      border-radius: 999px;
      background: var(--border-strong);
      margin-inline: auto;
      margin-block: 0.5rem 0;
      flex-shrink: 0;
    }}
    .sheet-body {{
      padding: 1.1rem 1.25rem 1.5rem;
      overflow-y: auto;
      display: grid;
      gap: 1rem;
    }}
    @keyframes bearSheetItemIn {{
      from {{
        opacity: 0;
        transform: translate3d(0, 8px, 0);
      }}
      to {{
        opacity: 1;
        transform: none;
      }}
    }}
    .sheet.is-opening .sheet-body > * {{
      animation: bearSheetItemIn 280ms var(--ease-out) backwards;
    }}
    .sheet.is-opening .sheet-body > *:nth-child(1) {{ animation-delay: 40ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(2) {{ animation-delay: 85ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(3) {{ animation-delay: 120ms; }}
    .sheet.is-opening .sheet-body > *:nth-child(4) {{ animation-delay: 145ms; }}
    .sheet-title {{
      margin: 0;
      font-family: var(--mono);
      font-size: 1.08rem;
      font-weight: 700;
      letter-spacing: -0.015em;
    }}
    .sheet-hint {{
      margin: 0;
      font-size: 0.8rem;
      color: var(--text-muted);
    }}

    /* Toast (Sonner daylight card: pause on hover & hidden tab) */
    .toast {{
      position: fixed;
      inset-inline-end: 1.25rem;
      inset-block-end: 1.25rem;
      z-index: 300;
      display: inline-flex;
      align-items: center;
      gap: 0.55rem;
      padding: 0.72rem 1.05rem;
      border-radius: var(--radius);
      background: #ffffff;
      color: var(--text);
      border: 1px solid var(--border);
      font-size: 0.84rem;
      font-weight: 600;
      box-shadow: var(--shadow-popover);
      transform: translate3d(0, calc(100% + 1.5rem), 0);
      opacity: 0;
      pointer-events: none;
      transition: transform 360ms var(--ease-drawer), opacity 280ms ease;
    }}
    .toast.visible {{
      transform: translate3d(0, 0, 0);
      opacity: 1;
      pointer-events: auto;
    }}
    .toast-icon {{
      inline-size: 1rem;
      block-size: 1rem;
      color: var(--green);
      flex-shrink: 0;
    }}

    .live-note {{
      margin: 0.45rem 0 0;
      font-size: 0.84rem;
      color: var(--text-muted);
    }}
    .mono {{ font-family: var(--mono); }}

    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{
        animation-duration: 0.01ms !important;
        animation-delay: 0ms !important;
        transition-duration: 0.01ms !important;
      }}
      .hero, .surface-card, .sheet.is-opening .sheet-body > * {{
        animation: none !important;
        opacity: 1 !important;
        transform: none !important;
      }}
      .info-popover, .root-stage, .root-stage.is-swapping {{
        filter: none !important;
      }}
      .info-popover {{
        transition: opacity 150ms ease, visibility 0s linear 0s !important;
      }}
      .info-popover[hidden] {{
        transform: none !important;
        transition: opacity 120ms ease, visibility 0s linear 120ms !important;
      }}
      .sheet-backdrop {{
        transition: opacity 150ms ease !important;
      }}
      .toast {{ transform: none !important; }}
      .btn:active, .seg-btn:active, .tick-btn:active, .quick-pill:active {{
        transform: none !important;
      }}
    }}

    footer {{
      border-block-start: 1px solid var(--border);
      padding-block: 1.25rem 2.25rem;
      color: var(--text-muted);
      font-size: 0.84rem;
    }}
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to explorer</a>

  <nav class="sticky-nav" aria-label="Explorer navigation">
    <div class="shell nav-inner">
      <div class="brand-cluster">
        <div class="brand-mark" aria-hidden="true">B</div>
        <span class="brand-title">BEAR Fair Support Explorer</span>
        <span class="pill pill-muted">Snapshot 2026-12-07</span>
      </div>
      <div class="nav-actions">
        <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/SUMMARY.md">Summary</a>
        <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/REPORTING_PRINCIPLES.md">Fair Reporting</a>
        <a class="btn" href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/GUIDE.md">Guide</a>
        <div class="popover-anchor">
          <button id="guide-btn" type="button" class="btn" aria-expanded="false" aria-controls="guide-popover">
            Why 2 Bounds?
          </button>
          <div id="guide-popover" class="info-popover" hidden>
            <h3>Floor vs. Missing-Data Ceiling</h3>
            <ul>
              <li><strong>Optimistic floor:</strong> Counts only scored dependencies below your cutoff; treats unscored deps as safe.</li>
              <li><strong>Missing-data ceiling:</strong> Keeps unscored dependencies visible as unverified (adds +15–30 pp).</li>
              <li><strong>Cargo bias:</strong> Cutoff <code>7.0</code> excludes <code>8/8</code> Cargo roots, and <code>deps.dev</code> leaks dev-only edges on <code>14/14</code> ok crates with dev deps.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  </nav>

  <header class="shell hero">
    <div class="hero-eyebrow">
      <span class="live-dot" aria-hidden="true"></span>
      OpenSSF BEAR · 24 Roots · 312 Package Versions · M = 50 Cargo Audit
    </div>
    <h1>What open source projects inherit — without blaming maintainers.</h1>
    <p class="hero-lead">
      Scrub threshold cutoffs, inspect missing/<code>-1</code> Scorecard signals, compare <code>deps.dev</code> against
      runtime lockfiles, and click any dependency row to slide open its community help inspector.
    </p>
  </header>

  <main id="main-content" tabindex="-1" class="shell">
    <section class="surface-card" aria-labelledby="controls-heading">
      <div class="section-head">
        <h2 id="controls-heading">1. Cohort, Cutoff &amp; Depth</h2>
        <div class="seg-control" role="group" aria-label="Ecosystem filter" id="eco-seg">
          <div class="seg-thumb" aria-hidden="true"></div>
          <button type="button" class="seg-btn" data-val="ALL" aria-pressed="true">All (24)</button>
          <button type="button" class="seg-btn" data-val="CARGO" aria-pressed="false">Cargo (8)</button>
          <button type="button" class="seg-btn" data-val="PYPI" aria-pressed="false">PyPI (8)</button>
          <button type="button" class="seg-btn" data-val="NPM" aria-pressed="false">npm (8)</button>
        </div>
      </div>

      <div class="controls-grid">
        <div class="field">
          <label class="field-label" for="root-select">Project Root (24 available)</label>
          <select id="root-select" class="control-select"></select>
        </div>

        <div class="field">
          <div class="cutoff-top">
            <label class="field-label" for="cutoff-range">Scorecard Cutoff</label>
            <span id="cutoff-out" class="cutoff-readout">5.0</span>
          </div>
          <input id="cutoff-range" class="apple-range" type="range" min="4.0" max="8.0" step="0.5" value="5.0">
          <div class="tick-row" aria-label="Preset cutoffs">
            <button type="button" class="tick-btn" data-cut="4.0">4.0</button>
            <button type="button" class="tick-btn is-active" data-cut="5.0">5.0</button>
            <button type="button" class="tick-btn" data-cut="6.0">6.0</button>
            <button type="button" class="tick-btn" data-cut="7.0">7.0</button>
            <button type="button" class="tick-btn" data-cut="8.0">8.0</button>
          </div>
        </div>

        <div class="field">
          <span class="field-label" id="depth-lbl">Tree Depth</span>
          <div class="seg-control" role="group" aria-labelledby="depth-lbl" id="depth-seg">
            <div class="seg-thumb" aria-hidden="true"></div>
            <button type="button" class="seg-btn" data-val="ALL" aria-pressed="true">Full</button>
            <button type="button" class="seg-btn" data-val="1" aria-pressed="false">Depth 1</button>
            <button type="button" class="seg-btn" data-val="2" aria-pressed="false">Depth 1–2</button>
          </div>
        </div>
      </div>

      <div class="quick-strip" aria-label="Quick case studies">
        <span class="quick-label">Case studies:</span>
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

        <div class="field" style="min-inline-size: min(19rem, 100%);">
          <label class="field-label" for="dep-search-input">Filter Dependencies</label>
          <input id="dep-search-input" class="control-input" type="search" placeholder="crate, OSV ID, or help action...">
        </div>
      </div>

      <p id="status-live" class="live-note" aria-live="polite"></p>
    </section>

    <section class="surface-card" aria-labelledby="root-card-heading">
      <div class="section-head">
        <h2 id="root-card-heading">2. "What You Inherit" Support Card</h2>
        <button id="copy-card-btn" type="button" class="btn btn-tint copy-btn-fixed">
          <svg id="copy-icon" class="btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="5" y="5" width="8.5" height="9" rx="1.8"></rect>
            <path d="M3.5 11H3a1.5 1.5 0 0 1-1.5-1.5V3A1.5 1.5 0 0 1 3 1.5h6.5A1.5 1.5 0 0 1 11 3v.5"></path>
          </svg>
          <svg id="check-icon" class="btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" hidden>
            <path d="M3.2 8.4l3.1 3.1 6.5-6.8"></path>
          </svg>
          <span id="copy-label">Copy 1-Min Card</span>
        </button>
      </div>
      <div id="root-stage" class="root-stage">
        <div id="root-kpis" class="kpi-grid"></div>
        <div id="root-checks" class="checks-strip" aria-label="Root Scorecard check profile"></div>
        <div id="root-context"></div>
        <div id="root-help-area"></div>
      </div>
    </section>

    <section class="surface-card" aria-labelledby="sweep-heading">
      <div class="section-head">
        <h2 id="sweep-heading">3. Threshold Sweep: Six Definitions of "Weak" Dependency</h2>
      </div>
      <p id="sweep-note" class="live-note" style="margin-block: 0 0.75rem;"></p>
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

    <section class="surface-card" aria-labelledby="deps-heading">
      <div class="section-head">
        <h2 id="deps-heading">4. Runtime Dependencies &amp; Support Opportunities</h2>
        <span class="pill pill-info">Click any row to open Inspector Sheet</span>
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

  <footer class="shell">
    Offline snapshot generated by <code>make replay</code> from <code>data/dataset.json</code>,
    <code>data/analysis.json</code>, and <code>data/cargo_audit_summary.json</code>. Upstream receipts:
    <a href="https://github.com/google/deps.dev/issues/430">google/deps.dev#430</a> ·
    <a href="https://github.com/ossf/scorecard/pull/5548">ossf/scorecard#5548</a>.
  </footer>

  <!-- Slide-over Dependency Support Inspector Sheet (1:1 swipe-to-dismiss with spring + projection) -->
  <div id="sheet-backdrop" class="sheet-backdrop" hidden></div>
  <aside id="dep-sheet" class="sheet" role="dialog" aria-modal="true" aria-labelledby="sheet-pkg-title" hidden>
    <div class="sheet-grabber" aria-hidden="true"></div>
    <div id="sheet-drag-handle" class="sheet-header">
      <div>
        <h2 id="sheet-pkg-title" class="sheet-title">Package Details</h2>
        <p id="sheet-pkg-sub" class="sheet-hint">Drag right or press Esc to close</p>
      </div>
      <button id="sheet-close-btn" type="button" class="btn">Close</button>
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
      const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

      // Apple WWDC 2018 Damping-Ratio + Response Spring Solver (interruptible, velocity-preserving)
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

      // Apple exponential-decay momentum projection (Designing Fluid Interfaces, WWDC 2018)
      function projectMomentum(velocityPxPerSec, decelerationRate) {{
        const d = decelerationRate || 0.998;
        return (velocityPxPerSec / 1000) * d / (1 - d);
      }}

      // Boundary rubber-banding
      function rubberband(overshoot, dim, c) {{
        const k = c || 0.55;
        return (overshoot * dim * k) / (dim + k * Math.abs(overshoot));
      }}

      let activeEco = "ALL";
      let activeDepth = "ALL";
      let toastTimer = null;
      let lastTriggerEl = null;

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
      const copyIcon = document.getElementById("copy-icon");
      const checkIcon = document.getElementById("check-icon");
      const copyLabel = document.getElementById("copy-label");
      const toastEl = document.getElementById("toast");
      const toastMsg = document.getElementById("toast-msg");
      let toastHovering = false;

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
        const btns = Array.from(segEl.querySelectorAll(".seg-btn"));
        const thumb = segEl.querySelector(".seg-thumb");
        const spring = createSpring(0, (tx) => {{
          thumb.style.transform = `translate3d(${{tx.toFixed(2)}}px, 0, 0)`;
        }});

        function layoutThumb(val, animate) {{
          let targetBtn = btns[0];
          btns.forEach((b) => {{
            const on = b.dataset.val === val;
            b.setAttribute("aria-pressed", on ? "true" : "false");
            if (on) targetBtn = b;
          }});
          const offsetLeft = targetBtn.offsetLeft - 3;
          thumb.style.inlineSize = `${{targetBtn.offsetWidth}}px`;
          if (animate) {{
            spring.to(offsetLeft, {{ damping: 1.0, response: 0.28 }});
          }} else {{
            spring.setImmediate(offsetLeft);
          }}
        }}

        function activate(btn, shouldAnimate) {{
          if (!btn) return;
          const val = btn.dataset.val;
          if (btn.getAttribute("aria-pressed") === "true") return;
          layoutThumb(val, shouldAnimate);
          onSelect(val, shouldAnimate);
        }}

        segEl.addEventListener("pointerdown", (e) => {{
          activate(e.target.closest(".seg-btn"), true);
        }});
        segEl.addEventListener("keydown", (e) => {{
          if (e.key === "Enter" || e.key === " ") {{
            const btn = e.target.closest(".seg-btn");
            if (!btn) return;
            e.preventDefault();
            activate(btn, false);
          }}
        }});
        window.addEventListener("resize", () => {{
          const active = btns.find((b) => b.getAttribute("aria-pressed") === "true") || btns[0];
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
          btn.classList.toggle("is-active", parseFloat(btn.dataset.cut) === val);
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
          rootHelpArea.appendChild(el("p", "live-note", "Top community support opportunities across runtime dependencies:"));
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
          (qualified.length === 0 ? " (lower cutoff below 6.8 or choose All to include Cargo roots)." : ".");

        if (!sweepTbody._rows) {{
          clearNode(sweepTbody);
          sweepTbody._rows = defs.map(([label]) => {{
            const tr = el("tr");
            const th = el("th", null, label);
            th.setAttribute("scope", "row");
            tr.appendChild(th);
            const floorTd = el("td", "mono");
            const ceilTd = el("td", "mono");
            tr.appendChild(floorTd);
            tr.appendChild(ceilTd);

            const vizTd = el("td");
            const track = el("div", "sweep-bar-track");
            const rail = el("div", "sweep-rail");
            const ceilBar = el("div", "sweep-bar sweep-bar-ceil");
            const floorBar = el("div", "sweep-bar");
            rail.appendChild(ceilBar);
            rail.appendChild(floorBar);
            const gapPill = el("span", "pill pill-warn");
            gapPill.hidden = true;
            track.appendChild(rail);
            track.appendChild(gapPill);
            vizTd.appendChild(track);
            tr.appendChild(vizTd);
            sweepTbody.appendChild(tr);
            return {{ floorTd, ceilTd, ceilBar, floorBar, gapPill }};
          }});
        }}

        defs.forEach(([label, isWeak, isUnk], idx) => {{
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

      // Slide-over Inspector Sheet with Apple 1:1 Pointer Drag + Momentum Projection
      const sheetWidth = () => Math.max(320, sheetEl.getBoundingClientRect().width || 440);
      const sheetSpring = createSpring(600, (tx) => {{
        sheetEl.style.transform = `translate3d(${{tx.toFixed(2)}}px, 0, 0)`;
      }});
      let isSheetOpen = false;

      function openInspector(node, hopDepth, triggerEl) {{
        lastTriggerEl = triggerEl || document.activeElement;
        sheetTitle.textContent = `${{node.package}}@${{node.version}}`;
        sheetSub.textContent = `${{node.ecosystem}} · Depth ${{hopDepth}} · ${{node.repo_url || "No GitHub repo mapped"}}`;

        clearNode(sheetBody);

        const summaryRow = el("div", "kpi-grid");
        const k1 = el("div", "kpi");
        k1.appendChild(el("div", "kpi-label", "Scorecard"));
        k1.appendChild(el("div", "kpi-val", node.scorecard_aggregate !== null ? node.scorecard_aggregate.toFixed(1) : node.scorecard_status));
        k1.appendChild(el("div", "kpi-sub", node.scorecard_status === "scored" ? "Weekly GitHub scan" : "Treat as unverified"));
        summaryRow.appendChild(k1);

        const k2 = el("div", "kpi");
        k2.appendChild(el("div", "kpi-label", "Public OSV IDs"));
        k2.appendChild(el("div", "kpi-val", String(node.osv_vuln_count)));
        k2.appendChild(el("div", "kpi-sub", node.osv_primary_ids.length ? node.osv_primary_ids.join(", ") : "None in osv.dev"));
        summaryRow.appendChild(k2);
        sheetBody.appendChild(summaryRow);

        const checksWrap = el("div");
        checksWrap.appendChild(el("h3", null, "Per-Check Scores (-1 = Inconclusive)"));
        checksWrap.lastChild.style.margin = "0 0 0.5rem";
        checksWrap.lastChild.style.fontSize = "0.9rem";
        const grid = el("div", "checks-strip");
        for (const [k, v] of Object.entries(node.checks || {{}})) {{
          const cell = el("div", "chk-cell");
          cell.appendChild(el("span", "chk-name", k));
          const cls = v === -1 ? "chk-score chk-inc" : (v < 5 ? "chk-score chk-low" : "chk-score chk-ok");
          cell.appendChild(el("span", cls, v === -1 ? "-1" : `${{v}}/10`));
          grid.appendChild(cell);
        }}
        if (grid.childElementCount === 0) {{
          checksWrap.appendChild(el("p", "live-note", "No per-check scores recorded in snapshot."));
        }} else {{
          checksWrap.appendChild(grid);
        }}
        sheetBody.appendChild(checksWrap);

        const helpBox = el("div");
        const hTitle = el("h3", null, "Non-Shaming Help Opportunities");
        hTitle.style.margin = "0 0 0.45rem";
        hTitle.style.fontSize = "0.9rem";
        helpBox.appendChild(hTitle);
        const lowChks = CHECK_ORDER.filter((c) => node.checks && c in node.checks && node.checks[c] >= 0 && node.checks[c] < 5);
        if (lowChks.length === 0) {{
          helpBox.appendChild(el("p", "live-note", node.scorecard_status === "scored" ? "All tracked CI/policy checks scored >= 5." : "Package needs initial Scorecard scan or repo mapping before attributing gaps."));
        }} else {{
          const list = el("ul");
          list.style.margin = "0";
          list.style.paddingInlineStart = "1.1rem";
          list.style.display = "grid";
          list.style.gap = "0.35rem";
          list.style.fontSize = "0.86rem";
          for (const c of lowChks) {{
            list.appendChild(el("li", null, `${{c}} (${{node.checks[c]}}/10): ${{PRACTICE_HELP[c]}}`));
          }}
          helpBox.appendChild(list);
        }}
        sheetBody.appendChild(helpBox);

        if (node.repo_url) {{
          const link = el("a", "btn btn-tint", `Open https://${{node.repo_url}}`);
          link.href = `https://${{node.repo_url}}`;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          sheetBody.appendChild(link);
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

      // Pointer Capture + Hysteresis + Boundary Rubber-Banding + Momentum Projection on Sheet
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

        clearNode(depsTbody);
        let shown = 0;
        for (const {{ dep, node }} of rows) {{
          const missingChecks = CHECK_ORDER.filter(
            (c) => node.checks && c in node.checks && node.checks[c] >= 0 && node.checks[c] < 5
          );
          const helpText = missingChecks.length > 0
            ? missingChecks.slice(0, 3).map((c) => `${{c}}: ${{PRACTICE_HELP[c]}}`).join(" · ")
            : (node.scorecard_status === "scored" ? "No CI/policy gap (<5) flagged" : "Needs Scorecard scan (unverified, not unsafe)");

          const haystack = `${{node.package}} ${{node.version}} ${{node.scorecard_status}} ${{node.osv_primary_ids.join(" ")}} ${{helpText}}`.toLowerCase();
          if (q && !haystack.includes(q)) continue;
          shown += 1;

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

          tr.addEventListener("click", (e) => {{
            const trigger = e.target.closest("button") || rowBtn;
            openInspector(node, dep.depth, trigger);
          }});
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

      function refreshAll() {{
        const cutoff = parseFloat(cutoffRange.value);
        cutoffOut.textContent = cutoff.toFixed(1);
        syncCutoffTicks(cutoff);
        syncQuickPills();
        renderRootCard();
        renderSweepTable();
        renderDepsTable();
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value);
        statusLive.textContent = root
          ? `Showing ${{root.name}}@${{root.version}} (${{root.ecosystem}}) at cutoff ${{cutoff.toFixed(1)}}.`
          : "";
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
        if (!guidePopover.hasAttribute("hidden") && !e.target.closest(".popover-anchor")) {{
          guidePopover.setAttribute("hidden", "");
          guideBtn.setAttribute("aria-expanded", "false");
        }}
      }});
      document.addEventListener("keydown", (e) => {{
        if (e.key === "Escape") {{
          if (isSheetOpen) {{
            closeInspector(0);
          }} else if (!guidePopover.hasAttribute("hidden")) {{
            guidePopover.setAttribute("hidden", "");
            guideBtn.setAttribute("aria-expanded", "false");
            guideBtn.focus();
          }}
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
          if (copyLabel) copyLabel.textContent = "Copied Card";
          clearTimeout(copyResetTimer);
          copyResetTimer = setTimeout(() => {{
            copyBtn.classList.remove("btn-confirm");
            if (checkIcon) checkIcon.setAttribute("hidden", "");
            if (copyIcon) copyIcon.removeAttribute("hidden");
            if (copyLabel) copyLabel.textContent = "Copy 1-Min Card";
          }}, 1800);
          showToast(`Copied 1-min card for ${{root.name}}@${{root.version}}`);
        }} catch (_err) {{
          showToast("Clipboard unavailable — view cards in docs/sample_cards/");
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
        pulseRootStage();
        refreshAll();
      }});
      cutoffRange.addEventListener("input", refreshAll);
      missingSwitch.addEventListener("change", refreshAll);
      searchInput.addEventListener("input", renderDepsTable);

      populateRootsDropdown();
      syncEcoThumb(activeEco, false);
      syncDepthThumb(activeDepth, false);
      refreshAll();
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
