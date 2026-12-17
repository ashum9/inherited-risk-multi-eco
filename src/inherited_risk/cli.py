"""CLI entry point for reproducible collection, offline replay, and Cargo leakage audits."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any

from .analyze import (
    analyze_dataset,
    export_csv_and_reports,
    export_maintainer_cards,
    export_one_page_visual_summary,
)
from .cargo_audit import filter_depsdev_cargo_tree, run_cargo_audit
from .charts import generate_all_charts
from .collect import run_collection
from .explorer import generate_explorer_html
from .sbom_audit import (
    export_sbom_audit_report,
    generate_pypi_and_npm_sboms,
    run_sbom_audit,
)
from .warehouse import (
    build_warehouse_and_run_queries,
    export_capacity_and_truth_report,
    export_cross_tool_truth_matrix,
)


def _tool_version(cmd: list[str]) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        return "not installed"
    try:
        proc = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=5)
        first = (proc.stdout or proc.stderr or "").strip().splitlines()
        return first[0] if first else "unknown"
    except Exception:
        return "unknown"


def _extract_headlines(ds: dict[str, Any], ana: dict[str, Any], aud: dict[str, Any]) -> dict[str, Any]:
    q1 = ana["q1_check_failures_by_ecosystem"]
    q2 = ana["q2_cutoff_sensitivity"]
    strat = ana["q2_popularity_stratum_comparison"]
    guac = ana["guac_join_summary"]
    return {
        "roots_total": len(ds["roots"]),
        "unique_package_versions": guac["package_purl_nodes"],
        "runtime_dependency_edges": guac["is_dependency_edges"],
        "certify_scorecard_records": guac["certify_scorecard_records"],
        "certify_vuln_records": guac["certify_vuln_records"],
        "cargo_audit_sample_size": aud["sample_size"],
        "cargo_audit_depsdev_errors": aud["depsdev_error_count"],
        "cargo_audit_depsdev_ok": aud["depsdev_ok_count"],
        "cargo_audit_ok_with_dev_deps": aud["ok_crates_declaring_dev_only_deps"],
        "cargo_audit_leaking_crates": aud["leaking_crates_count"],
        "cargo_audit_median_extra_nodes": aud["median_extra_nodes_among_leaking"],
        "cargo_audit_total_extra_nodes": aud["total_extra_nodes_across_leaking"],
        "cargo_signed_releases_minus_one": q1["Signed-Releases"]["CARGO"]["inconclusive_minus_1"],
        "cargo_packaging_minus_one": q1["Packaging"]["CARGO"]["inconclusive_minus_1"],
        "cargo_roots_meeting_cutoff_7": q2["7.0"]["CARGO"]["roots_meeting_cutoff"],
        "popular_mean_scorecard": strat["popular_critical"]["mean_root_scorecard"],
        "long_tail_mean_scorecard": strat["long_tail"]["mean_root_scorecard"],
    }


def _print_headline_table(ds: dict[str, Any], ana: dict[str, Any], aud: dict[str, Any], headlines: dict[str, Any]) -> None:
    print("=== Environment & Snapshot Provenance ===")
    print(f"Python:           {platform.python_version()}")
    print(f"Cargo:            {_tool_version(['cargo', '--version'])}")
    print(f"Syft:             {_tool_version(['syft', '--version'])}")
    print(f"Dataset snapshot: {ds['retrieved_at']} (Criticality CSV: 2025-07-25)")
    print(f"Cargo audit date: {aud['audit_date']} (M={aud['sample_size']})")
    print()
    print("=== Headline Results (Offline Replay) ===")
    rows = [
        ("Pilot roots (Cargo / PyPI / npm)", f"{headlines['roots_total']} (8 / 8 / 8)"),
        ("Unique package versions (PURL nodes)", str(headlines["unique_package_versions"])),
        ("Runtime dependency edges", str(headlines["runtime_dependency_edges"])),
        ("Scorecard records / OSV vuln records", f"{headlines['certify_scorecard_records']} / {headlines['certify_vuln_records']}"),
        (
            "Cargo M=50: deps.dev errors",
            f"{aud['depsdev_error_count']}/{aud['sample_size']} ({aud['depsdev_error_rate']*100:.1f}%, 95% CI {aud['depsdev_error_wilson_95ci']})",
        ),
        (
            "Cargo M=50: dev-dep leaks (of deps.dev ok)",
            f"{aud['leaking_crates_count']}/{aud['depsdev_ok_count']} ({aud['leakage_rate_among_depsdev_ok']*100:.1f}%, 95% CI {aud['leakage_rate_among_depsdev_ok_wilson_95ci']})",
        ),
        (
            "Cargo M=50: dev-dep leaks (of ok w/ dev deps)",
            f"{aud['leaking_crates_count']}/{aud['ok_crates_declaring_dev_only_deps']} ({aud['leakage_rate_among_ok_with_dev_deps']*100:.1f}%, 95% CI {aud['leakage_rate_among_ok_with_dev_deps_wilson_95ci']})",
        ),
        (
            "Cargo M=50: extra nodes from dev leak",
            f"median {aud['median_extra_nodes_among_leaking']}, max {aud['max_extra_nodes_among_leaking']}, total {aud['total_extra_nodes_across_leaking']}",
        ),
        (
            "Cargo Scorecard -1 (Signed-Releases / Packaging)",
            f"{headlines['cargo_signed_releases_minus_one']}/87 (98.9%) / {headlines['cargo_packaging_minus_one']}/87 (97.7%)",
        ),
        (
            "Roots >= 7.0 (Cargo / PyPI / npm)",
            f"{ana['q2_cutoff_sensitivity']['7.0']['CARGO']['roots_meeting_cutoff']}/8 / "
            f"{ana['q2_cutoff_sensitivity']['7.0']['PYPI']['roots_meeting_cutoff']}/8 / "
            f"{ana['q2_cutoff_sensitivity']['7.0']['NPM']['roots_meeting_cutoff']}/8",
        ),
        (
            "Stratum mean Scorecard (popular vs long_tail)",
            f"{headlines['popular_mean_scorecard']} vs {headlines['long_tail_mean_scorecard']}",
        ),
    ]
    width = max(len(k) for k, _ in rows) + 2
    for label, val in rows:
        print(f"{label:<{width}} {val}")


def _write_or_verify_manifest(data_dir: Path, manifest_path: Path, verify: bool) -> int:
    tracked = sorted(
        p for p in data_dir.rglob("*")
        if p.is_file()
        and "raw_cache" not in p.parts
        and p.resolve() != manifest_path.resolve()
        and not p.name.startswith(".")
    )
    computed: dict[str, str] = {}
    for p in tracked:
        rel = p.relative_to(data_dir.parent).as_posix()
        computed[rel] = hashlib.sha256(p.read_bytes()).hexdigest()

    if not verify:
        lines = [f"{digest}  {rel}" for rel, digest in computed.items()]
        manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Wrote {len(lines)} SHA-256 entries to {manifest_path}")
        return 0

    if not manifest_path.exists():
        print(f"ERROR: manifest not found: {manifest_path}", file=sys.stderr)
        return 1

    mismatches = 0
    expected_map: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, rel = line.split("  ", 1)
        expected_map[rel] = digest

    for rel, exp_hash in expected_map.items():
        actual_hash = computed.get(rel)
        if actual_hash != exp_hash:
            print(f"HASH MISMATCH: {rel} (expected {exp_hash[:12]}..., got {str(actual_hash)[:12]}...)", file=sys.stderr)
            mismatches += 1
    extra = set(computed) - set(expected_map)
    for rel in sorted(extra):
        print(f"UNTRACKED DATA FILE: {rel}", file=sys.stderr)
        mismatches += 1

    if mismatches:
        print(f"Manifest verification FAILED ({mismatches} issues).", file=sys.stderr)
        return 1
    print(f"Manifest verified cleanly ({len(expected_map)} files match SHA-256).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-ecosystem inherited supply-chain risk prototype")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_col = sub.add_parser("collect", help="Run live collection across Cargo, PyPI, and npm")
    p_col.add_argument("--sample", type=Path, default=Path("data/sample.json"))
    p_col.add_argument("--out", type=Path, default=Path("data"))
    p_col.add_argument("--criticality-gz", type=Path, default=None)

    p_ana = sub.add_parser("analyze", help="Replay offline analysis from dataset.json")
    p_ana.add_argument("--dataset", type=Path, default=Path("data/dataset.json"))
    p_ana.add_argument("--out", type=Path, default=Path("data"))
    p_ana.add_argument("--max-depth", type=int, default=None)

    p_aud = sub.add_parser("cargo-audit", help="Run or replay the M=50 Cargo dev-dependency leakage audit")
    p_aud.add_argument("--dataset", type=Path, default=Path("data/dataset.json"))
    p_aud.add_argument("--out", type=Path, default=Path("data"))
    p_aud.add_argument("--offline", action="store_true", help="Replay strictly from cached data/raw/cargo_audit/")
    p_aud.add_argument("--sample-size", type=int, default=50)

    p_flt = sub.add_parser(
        "filter-depsdev",
        help="Filter first-hop dev-only edges from a deps.dev Cargo dependency tree using crates.io manifest",
    )
    p_flt.add_argument("--crate", required=True, help="Cargo crate name (e.g. humantime)")
    p_flt.add_argument("--version", required=True, help="Crate version (e.g. 2.1.0)")
    p_flt.add_argument("--out", type=Path, default=Path("data"))
    p_flt.add_argument("--live", action="store_true", help="Fetch live from APIs if not in data/raw/cargo_audit/")

    p_rep = sub.add_parser("replay", help="Offline replay of analysis + M=50 Cargo audit + headline verification")
    p_rep.add_argument("--dataset", type=Path, default=Path("data/dataset.json"))
    p_rep.add_argument("--out", type=Path, default=Path("data"))
    p_rep.add_argument("--expected", type=Path, default=Path("data/expected_headlines.json"))
    p_rep.add_argument("--cards-dir", type=Path, default=Path("docs/sample_cards"))
    p_rep.add_argument("--write-expected", action="store_true")

    p_man = sub.add_parser("manifest", help="Generate or verify SHA-256 manifest for data/")
    p_man.add_argument("--data-dir", type=Path, default=Path("data"))
    p_man.add_argument("--manifest", type=Path, default=Path("data/manifest.sha256"))
    p_man.add_argument("--verify", action="store_true")

    p_sbom = sub.add_parser(
        "sbom-audit",
        help="Run 3-ecosystem Syft SBOM completeness and CycloneDX/GUAC order-invariance audit",
    )
    p_sbom.add_argument("--dataset", type=Path, default=Path("data/dataset.json"))
    p_sbom.add_argument("--sboms-dir", type=Path, default=Path("data/sboms"))
    p_sbom.add_argument("--out", type=Path, default=Path("data"))
    p_sbom.add_argument("--report", type=Path, default=Path("docs/SBOM_AND_GUAC_AUDIT.md"))
    p_sbom.add_argument(
        "--generate",
        action="store_true",
        help="Generate missing PyPI (uv.lock) and npm (package-lock.json --omit=dev) Syft SBOMs first",
    )

    p_truth = sub.add_parser(
        "truth-audit",
        help="Build 4-ecosystem SQLite warehouse, execute sql/bear_queries.sql, and write Cross-Tool Truth Matrix",
    )
    p_truth.add_argument("--dataset", type=Path, default=Path("data/dataset.json"))
    p_truth.add_argument("--out", type=Path, default=Path("data"))
    p_truth.add_argument("--sql", type=Path, default=Path("sql/bear_queries.sql"))
    p_truth.add_argument("--report", type=Path, default=Path("docs/CROSS_TOOL_TRUTH_MATRIX.md"))

    args = parser.parse_args(argv)

    if args.cmd == "collect":
        ds = run_collection(args.sample, args.out, criticality_gz=args.criticality_gz)
        ana = analyze_dataset(ds)
        export_csv_and_reports(ds, ana, args.out)
        print(
            f"Collected {len(ds['roots'])} roots, {len(ds['nodes'])} unique package versions, "
            f"{len(ds['edges'])} edges -> {args.out}"
        )
        return 0

    if args.cmd == "analyze":
        ds = json.loads(args.dataset.read_text(encoding="utf-8"))
        ana = analyze_dataset(ds, max_depth=args.max_depth)
        if args.max_depth is None:
            export_csv_and_reports(ds, ana, args.out)
        print(json.dumps(ana["guac_join_summary"], indent=2))
        return 0

    if args.cmd == "cargo-audit":
        summary = run_cargo_audit(
            args.dataset,
            args.out,
            offline=args.offline,
            target_size=args.sample_size,
        )
        print(json.dumps(summary, indent=2))
        return 0

    if args.cmd == "filter-depsdev":
        filtered = filter_depsdev_cargo_tree(args.crate, args.version, args.out, live=args.live)
        print(json.dumps(filtered, indent=2))
        return 0

    if args.cmd == "replay":
        ds = json.loads(args.dataset.read_text(encoding="utf-8"))
        ana = analyze_dataset(ds)
        export_csv_and_reports(ds, ana, args.out)
        aud = run_cargo_audit(args.dataset, args.out, offline=True, target_size=50)
        export_maintainer_cards(ds, ana, args.cards_dir)
        docs_dir = args.cards_dir.parent
        export_one_page_visual_summary(aud, docs_dir, analysis=ana)
        sbom_dir = args.out / "sboms"
        sbom_aud = None
        if sbom_dir.exists():
            sbom_aud = run_sbom_audit(args.dataset, sbom_dir, args.out)
            export_sbom_audit_report(sbom_aud, docs_dir / "SBOM_AND_GUAC_AUDIT.md")
        sql_path = Path("sql/bear_queries.sql")
        if sql_path.exists():
            wh_res = build_warehouse_and_run_queries(
                dataset_path=args.dataset,
                go_cohort_path=args.out / "go_cohort_8.json",
                sql_path=sql_path,
                db_path=args.out / "bear_warehouse.sqlite",
                results_json_path=args.out / "warehouse_query_results.json",
            )
            go_coh = (
                json.loads((args.out / "go_cohort_8.json").read_text(encoding="utf-8"))
                if (args.out / "go_cohort_8.json").exists()
                else None
            )
            syft_npm = (
                json.loads((args.out / "syft_npm_scope_bug_audit.json").read_text(encoding="utf-8"))
                if (args.out / "syft_npm_scope_bug_audit.json").exists()
                else None
            )
            if sbom_aud is not None:
                export_cross_tool_truth_matrix(
                    warehouse_results=wh_res,
                    cargo_audit=aud,
                    sbom_audit=sbom_aud,
                    go_cohort=go_coh,
                    syft_npm_audit=syft_npm,
                    out_path=docs_dir / "CROSS_TOOL_TRUTH_MATRIX.md",
                )
            cap_data = None
            cap_path = args.out / "capacity_and_truth_raw.json"
            if cap_path.exists():
                cap_data = json.loads(cap_path.read_text(encoding="utf-8"))
                generate_all_charts(
                    capacity_truth=cap_data,
                    warehouse_results=wh_res,
                    charts_dir=docs_dir / "charts",
                )
                export_capacity_and_truth_report(
                    warehouse_results=wh_res,
                    capacity_truth=cap_data,
                    out_path=docs_dir / "CAPACITY_AND_TRUTH_REPORT.md",
                )
        else:
            cap_data = None
        guac_live_path = args.out / "guac_live_v1_1_0_audit.json"
        guac_live = (
            json.loads(guac_live_path.read_text(encoding="utf-8"))
            if guac_live_path.exists()
            else None
        )
        generate_explorer_html(
            ds,
            ana,
            aud,
            out_paths=(docs_dir / "explorer.html", docs_dir / "index.html"),
            sbom_audit=sbom_aud,
            cargo_audit_csv=args.out / "cargo_audit_50.csv",
            capacity_truth=cap_data,
            guac_live=guac_live,
        )
        headlines = _extract_headlines(ds, ana, aud)
        _print_headline_table(ds, ana, aud, headlines)

        if args.write_expected:
            args.expected.write_text(json.dumps(headlines, indent=2) + "\n", encoding="utf-8")
            print(f"\nWrote expected headlines to {args.expected}")
            return 0

        if not args.expected.exists():
            print(f"\nERROR: expected headlines file missing: {args.expected}", file=sys.stderr)
            return 1

        expected = json.loads(args.expected.read_text(encoding="utf-8"))
        mismatches = []
        for k, exp_v in expected.items():
            got_v = headlines.get(k)
            if got_v != exp_v:
                mismatches.append((k, exp_v, got_v))
        if mismatches:
            print("\nREPLAY VERIFICATION FAILED:", file=sys.stderr)
            for k, exp_v, got_v in mismatches:
                print(f"  {k}: expected {exp_v!r}, got {got_v!r}", file=sys.stderr)
            return 1
        print(f"\nReplay verified cleanly: all {len(expected)} headline figures match {args.expected}.")
        return 0

    if args.cmd == "manifest":
        return _write_or_verify_manifest(args.data_dir, args.manifest, verify=args.verify)

    if args.cmd == "sbom-audit":
        if args.generate:
            generate_pypi_and_npm_sboms(args.dataset, args.sboms_dir)
        summary = run_sbom_audit(args.dataset, args.sboms_dir, args.out)
        export_sbom_audit_report(summary, args.report)
        compact = {k: v for k, v in summary.items() if k != "per_root"}
        print(json.dumps(compact, indent=2))
        return 0

    if args.cmd == "truth-audit":
        wh_res = build_warehouse_and_run_queries(
            dataset_path=args.dataset,
            go_cohort_path=args.out / "go_cohort_8.json",
            sql_path=args.sql,
            db_path=args.out / "bear_warehouse.sqlite",
            results_json_path=args.out / "warehouse_query_results.json",
        )
        aud = json.loads((args.out / "cargo_audit_summary.json").read_text(encoding="utf-8"))
        sbom_aud = json.loads((args.out / "sbom_audit_summary.json").read_text(encoding="utf-8"))
        go_coh = (
            json.loads((args.out / "go_cohort_8.json").read_text(encoding="utf-8"))
            if (args.out / "go_cohort_8.json").exists()
            else None
        )
        syft_npm = (
            json.loads((args.out / "syft_npm_scope_bug_audit.json").read_text(encoding="utf-8"))
            if (args.out / "syft_npm_scope_bug_audit.json").exists()
            else None
        )
        export_cross_tool_truth_matrix(
            warehouse_results=wh_res,
            cargo_audit=aud,
            sbom_audit=sbom_aud,
            go_cohort=go_coh,
            syft_npm_audit=syft_npm,
            out_path=args.report,
        )
        cap_path = args.out / "capacity_and_truth_raw.json"
        if cap_path.exists():
            cap_data = json.loads(cap_path.read_text(encoding="utf-8"))
            docs_dir = args.report.parent
            generate_all_charts(
                capacity_truth=cap_data,
                warehouse_results=wh_res,
                charts_dir=docs_dir / "charts",
            )
            export_capacity_and_truth_report(
                warehouse_results=wh_res,
                capacity_truth=cap_data,
                out_path=docs_dir / "CAPACITY_AND_TRUTH_REPORT.md",
            )
        print(
            json.dumps(
                {
                    "roots_total": wh_res["roots_total"],
                    "unique_packages_total": wh_res["unique_packages_total"],
                    "dependency_edges_total": wh_res["dependency_edges_total"],
                    "queries_executed": list(wh_res["queries"].keys()),
                },
                indent=2,
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
