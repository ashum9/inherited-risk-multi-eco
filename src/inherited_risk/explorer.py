"""Generate the zero-backend, offline-ready Fair Support Card & Threshold Explorer (HTML).

Reads the pinned snapshot (dataset.json, analysis.json, cargo_audit_summary.json) and writes a
self-contained interactive HTML page using semantic landmarks, safe DOM textContent rendering,
responsive @container tables, and progressive-enhancement <input type="checkbox" switch> controls.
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
    # Escape '<' inside embedded JSON so </script> can never break HTML parsing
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
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-muted: #f1f5f9;
      --border: #cbd5e1;
      --border-soft: #e2e8f0;
      --text: #0f172a;
      --text-muted: #475569;
      --accent: #0f766e;
      --accent-soft: #ccfbf1;
      --accent-ink: #115e59;
      --warn-bg: #fef3c7;
      --warn-ink: #92400e;
      --alert-bg: #fee2e2;
      --alert-ink: #991b1b;
      --ok-bg: #dcfce7;
      --ok-ink: #166534;
      --info-bg: #e0f2fe;
      --info-ink: #075985;
      --focus: #c2410c;
      --radius: 10px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}

    *, *::before, *::after {{ box-sizing: border-box; }}

    body {{
      margin: 0;
      font-family: var(--sans);
      color: var(--text);
      background: var(--bg);
      line-height: 1.5;
    }}

    .skip-link {{
      position: absolute;
      inset-block-start: -100px;
      inset-inline-start: 16px;
      background: var(--text);
      color: #fff;
      padding: 10px 14px;
      border-radius: 6px;
      z-index: 100;
      text-decoration: none;
      font-weight: 600;
    }}
    .skip-link:focus {{
      inset-block-start: 12px;
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}

    :where(a, button, select, input):focus-visible {{
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}

    .container {{
      max-inline-size: 1180px;
      margin-inline: auto;
      padding-inline: 20px;
    }}

    header.site-header {{
      background: var(--surface);
      border-block-end: 1px solid var(--border-soft);
      padding-block: 20px;
    }}

    .header-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
    }}

    h1 {{
      margin: 0 0 6px;
      font-size: clamp(1.4rem, 2.5vw, 1.9rem);
      line-height: 1.2;
    }}

    .subtitle {{
      margin: 0;
      color: var(--text-muted);
      max-inline-size: 72ch;
      font-size: 0.98rem;
    }}

    nav.header-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }}

    nav.header-links a {{
      display: inline-flex;
      align-items: center;
      min-block-size: 36px;
      padding: 6px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      text-decoration: none;
      font-size: 0.9rem;
      font-weight: 600;
    }}
    nav.header-links a:hover {{
      background: var(--surface-muted);
    }}

    .fair-banner {{
      margin-block: 18px 0;
      padding: 12px 16px;
      border-radius: var(--radius);
      background: var(--info-bg);
      border: 1px solid #bae6fd;
      color: var(--info-ink);
      font-size: 0.92rem;
    }}

    main {{
      padding-block: 22px 48px;
      display: grid;
      gap: 22px;
    }}

    .card {{
      background: var(--surface);
      border: 1px solid var(--border-soft);
      border-radius: var(--radius);
      padding: 18px 20px;
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.04);
    }}

    .card h2 {{
      margin: 0 0 12px;
      font-size: 1.18rem;
    }}

    .controls-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      align-items: end;
    }}

    .field {{
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}

    .field label {{
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--text);
    }}

    .field select,
    .field input[type="search"] {{
      min-block-size: 40px;
      padding: 6px 10px;
      border: 1px solid var(--border);
      border-radius: 8px;
      font: inherit;
      background: var(--surface);
      color: var(--text);
    }}

    .range-row {{
      display: flex;
      align-items: center;
      gap: 10px;
      min-block-size: 40px;
    }}

    .range-row input[type="range"] {{
      flex: 1;
      accent-color: var(--accent);
      cursor: pointer;
    }}

    .range-val {{
      font-family: var(--mono);
      font-weight: 700;
      min-inline-size: 46px;
      text-align: end;
    }}

    .switches-bar {{
      margin-block-start: 16px;
      padding-block-start: 14px;
      border-block-start: 1px solid var(--border-soft);
      display: flex;
      flex-wrap: wrap;
      gap: 20px;
      align-items: center;
    }}

    .switch-label {{
      display: inline-flex;
      align-items: center;
      gap: 10px;
      min-block-size: 32px;
      font-size: 0.93rem;
      font-weight: 600;
      cursor: pointer;
    }}

    input[type="checkbox"][switch] {{
      accent-color: var(--accent);
      inline-size: 2.2rem;
      block-size: 1.25rem;
      margin: 0;
      cursor: pointer;
    }}

    .live-note {{
      margin-block-start: 10px;
      font-size: 0.88rem;
      color: var(--text-muted);
    }}

    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-block-end: 16px;
    }}

    .kpi {{
      background: var(--surface-muted);
      border: 1px solid var(--border-soft);
      border-radius: 8px;
      padding: 12px 14px;
    }}

    .kpi-label {{
      font-size: 0.8rem;
      color: var(--text-muted);
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.02em;
    }}

    .kpi-val {{
      margin-block-start: 4px;
      font-size: 1.35rem;
      font-weight: 700;
      font-family: var(--mono);
    }}

    .kpi-sub {{
      margin-block-start: 2px;
      font-size: 0.82rem;
      color: var(--text-muted);
    }}

    .pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      line-height: 1.5;
      white-space: nowrap;
    }}
    .pill-ok {{ background: var(--ok-bg); color: var(--ok-ink); }}
    .pill-warn {{ background: var(--warn-bg); color: var(--warn-ink); }}
    .pill-alert {{ background: var(--alert-bg); color: var(--alert-ink); }}
    .pill-info {{ background: var(--info-bg); color: var(--info-ink); }}
    .pill-muted {{ background: var(--surface-muted); color: var(--text-muted); }}

    .help-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-block: 10px 4px;
    }}

    .cargo-callout {{
      margin-block-start: 12px;
      padding: 12px 14px;
      border-radius: 8px;
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #78350f;
      font-size: 0.92rem;
    }}

    /* Responsive Accessible Table (@container query pattern) */
    .table-wrapper {{
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(520px, 72vh);
      border: 1px solid var(--border-soft);
      border-radius: 8px;
      container-type: inline-size;
    }}

    table {{
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.9rem;
    }}

    caption {{
      text-align: start;
      padding: 10px 12px;
      font-weight: 600;
      font-size: 0.92rem;
      color: var(--text-muted);
      background: var(--surface-muted);
      border-block-end: 1px solid var(--border-soft);
    }}

    thead {{
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--surface-muted);
    }}

    th, td {{
      padding: 9px 12px;
      text-align: start;
      border-block-end: 1px solid var(--border-soft);
      vertical-align: top;
    }}

    th {{
      font-weight: 700;
      font-size: 0.84rem;
      color: var(--text);
    }}

    tbody th {{
      position: sticky;
      inset-inline-start: 0;
      background: var(--surface);
      font-family: var(--mono);
      font-size: 0.85rem;
      z-index: 1;
    }}

    .sweep-bar-track {{
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .sweep-bar {{
      block-size: 10px;
      border-radius: 999px;
      background: var(--accent);
      min-inline-size: 4px;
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
        margin-block-end: 12px;
        border: 1px solid var(--border-soft);
        border-radius: 8px;
        overflow: hidden;
      }}
      .responsive-deps tbody th {{
        position: static;
        background: var(--surface-muted);
      }}
      .responsive-deps td::before {{
        content: attr(data-label) ": ";
        font-weight: 700;
        color: var(--text-muted);
      }}
    }}

    .mono {{ font-family: var(--mono); }}

    footer {{
      border-block-start: 1px solid var(--border-soft);
      padding-block: 18px 32px;
      color: var(--text-muted);
      font-size: 0.86rem;
    }}
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to main explorer</a>

  <header class="site-header">
    <div class="container">
      <div class="header-top">
        <div>
          <h1>BEAR Fair Support Card &amp; Threshold Explorer</h1>
          <p class="subtitle">
            Interactive offline explorer for <strong>24 pinned roots</strong> (Cargo, PyPI, npm;
            <strong>312 unique packages</strong>, <strong>610 runtime edges</strong>, snapshot
            <code>2026-12-07</code>) and the <strong>M = 50 Cargo resolver audit</strong>.
          </p>
        </div>
        <nav class="header-links" aria-label="Documentation links">
          <a href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/SUMMARY.md">1-Page Summary</a>
          <a href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/REPORTING_PRINCIPLES.md">Fair Reporting Policy</a>
          <a href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/GUIDE.md">Plain-English Guide</a>
          <a href="https://github.com/ashum9/inherited-risk-multi-eco/blob/main/docs/METHOD.md">Full Method</a>
        </nav>
      </div>
      <p class="fair-banner">
        <strong>Fair-reporting rule:</strong> OpenSSF Scorecard checks are automated GitHub signals, not a
        blame verdict on volunteer maintainers. Score <code>-1</code> means inconclusive (kept separate from
        <code>0</code>), and only vulnerabilities already public in OSV are shown.
      </p>
    </div>
  </header>

  <main id="main-content" tabindex="-1" class="container">
    <section class="card" aria-labelledby="controls-heading">
      <h2 id="controls-heading">1. Explore Thresholds, Depth, and Missing Scorecard Data</h2>
      <div class="controls-grid">
        <div class="field">
          <label for="eco-select">Ecosystem Filter</label>
          <select id="eco-select">
            <option value="ALL">All Ecosystems (24 roots)</option>
            <option value="CARGO">Rust / Cargo (8 roots)</option>
            <option value="PYPI">Python / PyPI (8 roots)</option>
            <option value="NPM">JavaScript / npm (8 roots)</option>
          </select>
        </div>

        <div class="field">
          <label for="root-select">Project Root ("What You Inherit" Card)</label>
          <select id="root-select"></select>
        </div>

        <div class="field">
          <label for="cutoff-range">Scorecard Cutoff ("Well-Scored / Low" Threshold)</label>
          <div class="range-row">
            <input id="cutoff-range" type="range" min="4.0" max="8.0" step="0.5" value="5.0" aria-describedby="cutoff-hint">
            <span id="cutoff-out" class="range-val">5.0</span>
          </div>
          <span id="cutoff-hint" class="live-note">At 7.0, 0/8 Cargo roots qualify (tokio 6.7, clap 6.6).</span>
        </div>

        <div class="field">
          <label for="depth-select">Dependency Tree Depth</label>
          <select id="depth-select">
            <option value="ALL">Full runtime closure</option>
            <option value="1">Depth 1 only (direct deps)</option>
            <option value="2">Depth 1–2 only</option>
          </select>
        </div>
      </div>

      <div class="switches-bar">
        <label class="switch-label" for="missing-switch">
          <input id="missing-switch" type="checkbox" switch checked>
          Show Missing-Data Ceiling alongside Naive Floor (don't treat unscored deps as safe)
        </label>

        <label class="switch-label" for="dep-search-input">
          Filter table:
          <input id="dep-search-input" type="search" placeholder="package name, OSV ID, or help need">
        </label>
      </div>

      <p id="status-live" class="live-note" aria-live="polite"></p>
    </section>

    <section class="card" aria-labelledby="root-card-heading">
      <h2 id="root-card-heading">2. "What You Inherit" Support Card (Selected Root)</h2>
      <div id="root-kpis" class="kpi-grid"></div>
      <div id="root-context"></div>
      <div id="root-help-area"></div>
    </section>

    <section class="card" aria-labelledby="sweep-heading">
      <h2 id="sweep-heading">3. Live Cohort Sweep: How Cutoff &amp; Missing Data Change Conclusions</h2>
      <p id="sweep-note" class="live-note"></p>
      <div tabindex="0" role="region" aria-labelledby="sweep-caption" class="table-wrapper">
        <table>
          <caption id="sweep-caption">Share of well-scored roots (&gt;= chosen cutoff) inheriting at least one weak or unverified runtime dependency</caption>
          <thead>
            <tr>
              <th scope="col">Weak Dependency Definition</th>
              <th scope="col">Optimistic Floor (unknown = safe)</th>
              <th scope="col">Missing-Data Ceiling (unknown = unverified)</th>
              <th scope="col">Visual Spread</th>
            </tr>
          </thead>
          <tbody id="sweep-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-labelledby="deps-heading">
      <h2 id="deps-heading">4. Runtime Dependencies &amp; Support Opportunities</h2>
      <div tabindex="0" role="region" aria-labelledby="deps-caption" class="table-wrapper responsive-deps">
        <table>
          <caption id="deps-caption">Dependencies of the selected root under active depth, threshold, and search filters (no maintainer names)</caption>
          <thead>
            <tr>
              <th scope="col">Package &amp; Version</th>
              <th scope="col">Hops</th>
              <th scope="col">Scorecard State</th>
              <th scope="col">Public OSV Advisories</th>
              <th scope="col">How Community Can Help (Non-Shaming)</th>
            </tr>
          </thead>
          <tbody id="deps-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="container">
    Offline snapshot generated deterministically by <code>make replay</code> from <code>data/dataset.json</code>,
    <code>data/analysis.json</code>, and <code>data/cargo_audit_summary.json</code>. Related upstream work:
    <a href="https://github.com/google/deps.dev/issues/430">google/deps.dev#430</a> and
    <a href="https://github.com/ossf/scorecard/pull/5548">ossf/scorecard#5548</a>.
  </footer>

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

      const ecoSelect = document.getElementById("eco-select");
      const rootSelect = document.getElementById("root-select");
      const cutoffRange = document.getElementById("cutoff-range");
      const cutoffOut = document.getElementById("cutoff-out");
      const depthSelect = document.getElementById("depth-select");
      const missingSwitch = document.getElementById("missing-switch");
      const searchInput = document.getElementById("dep-search-input");
      const statusLive = document.getElementById("status-live");

      const rootKpis = document.getElementById("root-kpis");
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

      function filteredRoots() {{
        const eco = ecoSelect.value;
        return DATA.roots.filter((r) => eco === "ALL" || r.ecosystem === eco);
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

      function activeDepsForRoot(root, maxDepth) {{
        return root.deps.filter((d) => maxDepth === null || d.depth <= maxDepth);
      }}

      function renderRootCard() {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const rnode = DATA.nodes[root.root_purl];
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = depthSelect.value === "ALL" ? null : parseInt(depthSelect.value, 10);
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
          ? `Floor ${{lowCnt}} confirmed + ${{unknownCnt}} unscored (${{scoredCnt}} scored)`
          : `Unscored (${{unknownCnt}}) treated as safe (floor only)`;

        const cards = [
          ["Root Scorecard", String(rootScVal), rootMeets ? `Meets >= ${{cutoff.toFixed(1)}} cutoff` : `Below ${{cutoff.toFixed(1)}} cutoff`],
          ["Runtime Deps Shown", String(deps.length), `Source: ${{root.dep_graph_source}}`],
          [`Deps < ${{cutoff.toFixed(1)}} or Unknown`, lowRange, lowSub],
          ["Public OSV Deps", String(osvCnt), "Runtime edges only (dev excluded)"],
        ];
        if (root.ecosystem === "CARGO") {{
          const pkgScore = rnode.checks && "Packaging" in rnode.checks ? rnode.checks["Packaging"] : "n/a";
          const srScore = rnode.checks && "Signed-Releases" in rnode.checks ? rnode.checks["Signed-Releases"] : "n/a";
          cards.push(["Cargo -1 Check Trap", `Pkg: ${{pkgScore}} | SR: ${{srScore}}`, "-1 = inconclusive (never 0)"]);
        }}

        for (const [lbl, val, sub] of cards) {{
          const box = el("div", "kpi");
          box.appendChild(el("div", "kpi-label", lbl));
          box.appendChild(el("div", "kpi-val", val));
          box.appendChild(el("div", "kpi-sub", sub));
          rootKpis.appendChild(box);
        }}

        clearNode(rootContext);
        if (root.ecosystem === "CARGO") {{
          const box = el("div", "cargo-callout");
          if (root.cargo_delta) {{
            const cd = root.cargo_delta;
            box.textContent =
              `deps.dev vs. runtime lockfile audit: deps.dev returns ${{cd.depsdev_dep_count}} deps ` +
              `(with ${{cd.depsdev_osv_affected_packages}} OSV-affected packages / ${{cd.depsdev_osv_dedup_advisories}} advisories ` +
              `and ${{cd.depsdev_low5_scored_obs[0]}} deps < 5.0), whereas true runtime cargo metadata has ` +
              `${{cd.runtime_dep_count}} deps and ${{cd.runtime_osv_affected_packages}} OSV-affected packages ` +
              `(see google/deps.dev#430).`;
          }} else if (root.depsdev_graph_status !== "ok") {{
            box.textContent =
              `deps.dev resolver failure: API returned "${{root.depsdev_graph_status}}" (0 deps). ` +
              `Recovered ${{deps.length}} runtime deps via Cargo.lock + cargo metadata (Syft component count: ${{root.syft_component_count}}).` +
              (root.name === "axum" ? " Also affected by Scorecard Packaging = -1 on release-plz (fix PR: ossf/scorecard#5548)." : "");
          }}
          if (box.textContent) rootContext.appendChild(box);
        }}

        clearNode(rootHelpArea);
        const topPractices = Object.entries(missingPracticeCounts)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 4);
        if (topPractices.length > 0) {{
          const title = el("p", "live-note", "Top upstream support opportunities in this root's tree (count of runtime deps scoring 0–4 on each check):");
          rootHelpArea.appendChild(title);
          const strip = el("div", "help-strip");
          for (const [chk, cnt] of topPractices) {{
            strip.appendChild(el("span", "pill pill-info", `${{chk}} (${{cnt}} deps) — ${{PRACTICE_HELP[chk]}}`));
          }}
          rootHelpArea.appendChild(strip);
        }}
      }}

      function renderSweepTable() {{
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = depthSelect.value === "ALL" ? null : parseInt(depthSelect.value, 10);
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
          `Active cohort: ${{ecoSelect.value}} — ${{qualified.length}} of ${{pool.length}} roots have root Scorecard >= ${{cutoff.toFixed(1)}}` +
          (qualified.length === 0 ? " (raise pool or lower cutoff slider below 6.8 to include Cargo roots)." : ".");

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
          tr.appendChild(el("th", null, label));
          tr.lastChild.setAttribute("scope", "row");
          tr.appendChild(el("td", "mono", `${{floorHits}}/${{nq}} (${{floorPct}}%)`));
          tr.appendChild(
            el(
              "td",
              "mono",
              includeCeiling ? `${{ceilHits}}/${{nq}} (${{ceilPct}}%)` : "Hidden (floor-only switch)"
            )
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
            track.appendChild(el("span", "pill pill-warn", `+${{(ceilPct - floorPct).toFixed(1)}}pp unverified`));
          }}
          vizTd.appendChild(track);
          tr.appendChild(vizTd);
          sweepTbody.appendChild(tr);
        }}
      }}

      function renderDepsTable() {{
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value) || DATA.roots[0];
        const cutoff = parseFloat(cutoffRange.value);
        const maxDepth = depthSelect.value === "ALL" ? null : parseInt(depthSelect.value, 10);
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
            : (node.scorecard_status === "scored" ? "No major CI/docs practice gap (<5) flagged" : "Needs first Scorecard scan (treat as unverified, not unsafe)");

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
          scTd.setAttribute("data-label", "Scorecard State");
          if (node.scorecard_status === "scored" && node.scorecard_aggregate !== null) {{
            const cls = node.scorecard_aggregate < cutoff ? "pill pill-alert" : "pill pill-ok";
            scTd.appendChild(el("span", cls, node.scorecard_aggregate.toFixed(1)));
          }} else {{
            scTd.appendChild(el("span", "pill pill-muted", `Unknown (${{node.scorecard_status}})`));
          }}
          tr.appendChild(scTd);

          const osvTd = el("td");
          osvTd.setAttribute("data-label", "Public OSV Advisories");
          if (node.osv_vuln_count > 0) {{
            osvTd.appendChild(el("span", "pill pill-warn", node.osv_primary_ids.join(", ")));
          }} else {{
            osvTd.textContent = "None";
          }}
          tr.appendChild(osvTd);

          const helpTd = el("td", null, helpText);
          helpTd.setAttribute("data-label", "How Community Can Help");
          tr.appendChild(helpTd);

          depsTbody.appendChild(tr);
        }}

        if (shown === 0) {{
          const tr = el("tr");
          const td = el("td", null, "No runtime dependencies match the active filter for this root (e.g. humantime@2.1.0 and dotenvy@0.15.7 have 0 runtime deps once dev-only edges are excluded).");
          td.colSpan = 5;
          tr.appendChild(td);
          depsTbody.appendChild(tr);
        }}
      }}

      function refreshAll() {{
        cutoffOut.textContent = parseFloat(cutoffRange.value).toFixed(1);
        renderRootCard();
        renderSweepTable();
        renderDepsTable();
        const root = DATA.roots.find((r) => r.project_id === rootSelect.value);
        statusLive.textContent = root
          ? `Showing ${{root.name}}@${{root.version}} (${{root.ecosystem}}) at threshold ${{parseFloat(cutoffRange.value).toFixed(1)}}, ceiling ${{missingSwitch.checked ? "on" : "off"}}.`
          : "";
      }}

      ecoSelect.addEventListener("change", () => {{
        populateRootsDropdown();
        refreshAll();
      }});
      rootSelect.addEventListener("change", refreshAll);
      cutoffRange.addEventListener("input", refreshAll);
      depthSelect.addEventListener("change", refreshAll);
      missingSwitch.addEventListener("change", refreshAll);
      searchInput.addEventListener("input", renderDepsTable);

      populateRootsDropdown();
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
