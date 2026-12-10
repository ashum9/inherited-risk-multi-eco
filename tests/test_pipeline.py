"""Offline regression and golden-fixture tests guarding methodology invariants.

Tests verify:
1. GitHub URL normalization across SSH, git+https, .git, and fragments.
2. Scorecard JSON parser preserves -1 ('inconclusive') separately from 0.
3. Scorecard plaintext fallback parser preserves '?' and '-1' as inconclusive.
4. OSV connected-component deduplication merges CVE + GHSA + RUSTSEC aliases into one record.
5. Coverage triplet (low, scored, observed) never coerces missing or -1 to low.
6. Depth filtering (--max-depth 1) isolates direct vs transitive dependencies and -1 coverage.
7. Negative-control fixture: zero-dependency crate reports 0 deps, 0 low-score, 0 OSV.
8. Cargo dev-dependency leakage detector + Option (b) first-hop dev-edge filter on a fixture graph.
9. Wilson 95% confidence interval bounds and Gini concentration helper invariants.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from inherited_risk.analyze import analyze_dataset
from inherited_risk.cargo_audit import inspect_depsdev_against_manifest, parse_crates_io_manifest
from inherited_risk.cli import main as cli_main
from inherited_risk.models import (
    coverage_triplet,
    deduplicate_osv_vulns,
    gini_coefficient,
    make_purl,
    normalize_github_repo,
    parse_scorecard_payload,
    wilson_ci,
)
from inherited_risk.sbom_audit import (
    parse_cyclonedx_graph_two_pass,
    simulate_single_pass_ordered_parser,
)
from inherited_risk.warehouse import build_warehouse_and_run_queries


def _node(
    eco: str,
    pkg: str,
    ver: str,
    repo: str,
    status: str,
    agg: float | None,
    checks: dict[str, int],
    osv_ids: list[str] | None = None,
) -> dict:
    owner = repo.split("/")[1] if repo and "/" in repo else ""
    ids = osv_ids or []
    return {
        "purl": make_purl(eco, pkg, ver),
        "ecosystem": eco,
        "package": pkg,
        "version": ver,
        "repo_url": repo,
        "repo_owner": owner,
        "repo_mapping_source": "fixture",
        "in_criticality_snapshot": False,
        "criticality_score_202507": None,
        "scorecard_status": status,
        "scorecard_aggregate": agg,
        "scorecard_checks": checks,
        "scorecard_version": "v5.3.0" if status == "scored" else None,
        "scorecard_date": "2026-12-01" if status == "scored" else None,
        "scorecard_format": "json" if status == "scored" else "none",
        "osv_vuln_count": len(ids),
        "osv_primary_ids": ids,
    }


class InheritedRiskPipelineTests(unittest.TestCase):
    def test_normalize_github_repo_variants(self) -> None:
        self.assertEqual(
            normalize_github_repo("git+https://github.com/Tokio-rs/Tokio.git#readme"),
            "github.com/tokio-rs/tokio",
        )
        self.assertEqual(
            normalize_github_repo("git@github.com:serde-rs/serde.git"),
            "github.com/serde-rs/serde",
        )
        self.assertIsNone(normalize_github_repo("https://gitlab.com/foo/bar"))

    def test_scorecard_json_preserves_minus_one_inconclusive(self) -> None:
        raw = json.dumps(
            {
                "date": "2026-12-01",
                "score": 6.7,
                "scorecard": {"version": "v5.3.0"},
                "checks": [
                    {"name": "Code-Review", "score": 9},
                    {"name": "Packaging", "score": -1},
                    {"name": "Signed-Releases", "score": -1},
                    {"name": "SAST", "score": 0},
                ],
            }
        )
        parsed = parse_scorecard_payload(raw)
        self.assertEqual(parsed["status"], "scored")
        self.assertEqual(parsed["aggregate"], 6.7)
        self.assertEqual(parsed["checks"]["Packaging"], -1)
        self.assertEqual(parsed["checks"]["Signed-Releases"], -1)
        self.assertEqual(parsed["checks"]["SAST"], 0)

    def test_scorecard_plaintext_fallback(self) -> None:
        text_payload = (
            "Aggregate score: 6.7 / 10\n\n"
            "Check scores:\n"
            "9 / 10 | Code-Review | ...\n"
            "?      | Packaging | ...\n"
            "-1     | Signed-Releases | ...\n"
            "2 / 10 | Fuzzing | ...\n"
        )
        parsed = parse_scorecard_payload(text_payload)
        self.assertEqual(parsed["status"], "scored")
        self.assertEqual(parsed["format"], "text")
        self.assertEqual(parsed["aggregate"], 6.7)
        self.assertEqual(parsed["checks"]["Packaging"], -1)
        self.assertEqual(parsed["checks"]["Signed-Releases"], -1)
        self.assertEqual(parsed["checks"]["Fuzzing"], 2)

    def test_osv_connected_component_alias_deduplication(self) -> None:
        vulns = [
            {"id": "RUSTSEC-2026-0007", "aliases": ["CVE-2026-1111"], "published": "2026-02-02T00:00:00Z"},
            {"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-2026-1111"], "published": "2026-02-01T00:00:00Z"},
            {"id": "CVE-2026-1111", "aliases": [], "published": "2026-02-03T00:00:00Z"},
            {"id": "RUSTSEC-2024-9999", "aliases": [], "published": "2024-05-01T00:00:00Z"},
        ]
        merged = deduplicate_osv_vulns(vulns)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["primary_id"], "CVE-2026-1111")
        self.assertEqual(
            merged[0]["all_ids"],
            ["CVE-2026-1111", "GHSA-xxxx-yyyy-zzzz", "RUSTSEC-2026-0007"],
        )
        self.assertEqual(merged[0]["earliest_published"], "2026-02-01T00:00:00Z")

    def test_coverage_triplet_never_treats_missing_as_low(self) -> None:
        low, scored, obs = coverage_triplet([7.5, 4.2, None, -1.0, 0.0], 5.0)
        self.assertEqual((low, scored, obs), (2, 3, 5))
        self.assertLessEqual(low, scored)
        self.assertLessEqual(scored, obs)

    def test_depth_filtering_and_minus_one_check_separation(self) -> None:
        synthetic_ds = {
            "retrieved_at": "2026-12-07T00:00:00Z",
            "roots": [
                {
                    "project_id": "cargo:demo@1.0.0",
                    "ecosystem": "CARGO",
                    "name": "demo",
                    "version": "1.0.0",
                    "stratum": "popular_critical",
                    "retrieved_at": "2026-12-07T00:00:00Z",
                    "depsdev_graph_status": "error:no candidates found",
                    "dep_graph_source": "cargo_lock_syft",
                    "dep_graph_status": "ok_via_fallback",
                    "syft_ran": True,
                    "syft_component_count": 2,
                    "nodes": [
                        {"ecosystem": "CARGO", "name": "demo", "version": "1.0.0", "depth": 0, "dep_kind": "self"},
                        {"ecosystem": "CARGO", "name": "direct_a", "version": "0.2.0", "depth": 1, "dep_kind": "direct"},
                        {"ecosystem": "CARGO", "name": "deep_b", "version": "0.1.0", "depth": 2, "dep_kind": "transitive"},
                    ],
                }
            ],
            "nodes": [
                _node("CARGO", "demo", "1.0.0", "github.com/org/demo", "scored", 6.8, {"Packaging": -1, "SAST": 2}),
                _node("CARGO", "direct_a", "0.2.0", "github.com/org/direct_a", "scored", 5.5, {"Packaging": -1, "SAST": 6}),
                _node(
                    "CARGO",
                    "deep_b",
                    "0.1.0",
                    "github.com/other/deep_b",
                    "scored",
                    3.4,
                    {"Packaging": -1, "SAST": 0},
                    osv_ids=["RUSTSEC-2025-0001"],
                ),
            ],
            "edges": [],
        }

        full_ana = analyze_dataset(synthetic_ds)
        direct_ana = analyze_dataset(synthetic_ds, max_depth=1)

        # Full tree inherits low-score (<5) deep_b; max_depth=1 sees only direct_a (5.5)
        self.assertEqual(full_ana["project_summaries"][0]["total_deps"], 2)
        self.assertEqual(full_ana["project_summaries"][0]["deps_below_5_count"], 1)
        self.assertEqual(full_ana["project_summaries"][0]["deps_with_osv_count"], 1)
        self.assertEqual(direct_ana["project_summaries"][0]["total_deps"], 1)
        self.assertEqual(direct_ana["project_summaries"][0]["deps_below_5_count"], 0)
        self.assertEqual(direct_ana["project_summaries"][0]["deps_with_osv_count"], 0)

        # Packaging=-1 across all 3 repos -> 0 scored, 3 inconclusive, fail_rate_among_scored is None
        pkg_chk = full_ana["q1_check_failures_by_ecosystem"]["Packaging"]["CARGO"]
        self.assertEqual(pkg_chk["scored_0_to_10"], 0)
        self.assertEqual(pkg_chk["inconclusive_minus_1"], 3)
        self.assertIsNone(pkg_chk["fail_rate_among_scored"])
        self.assertEqual(pkg_chk["naive_fail_rate_if_minus1_as_zero"], 1.0)

    def test_negative_control_zero_dep_crate(self) -> None:
        """Negative control: a zero-dependency crate must inherit 0 deps, 0 weak packages, and 0 OSV."""
        zero_ds = {
            "retrieved_at": "2026-12-07T00:00:00Z",
            "roots": [
                {
                    "project_id": "cargo:leaf@1.0.0",
                    "ecosystem": "CARGO",
                    "name": "leaf",
                    "version": "1.0.0",
                    "stratum": "long_tail",
                    "retrieved_at": "2026-12-07T00:00:00Z",
                    "depsdev_graph_status": "ok",
                    "dep_graph_source": "cargo_lock_syft",
                    "dep_graph_status": "ok",
                    "syft_ran": True,
                    "syft_component_count": 1,
                    "nodes": [
                        {"ecosystem": "CARGO", "name": "leaf", "version": "1.0.0", "depth": 0, "dep_kind": "self"},
                    ],
                }
            ],
            "nodes": [
                _node("CARGO", "leaf", "1.0.0", "github.com/org/leaf", "scored", 7.2, {"SAST": 8}),
            ],
            "edges": [],
        }
        ana = analyze_dataset(zero_ds)
        ps = ana["project_summaries"][0]
        self.assertEqual(ps["total_deps"], 0)
        self.assertEqual(ps["deps_below_5_count"], 0)
        self.assertEqual(ps["deps_with_osv_count"], 0)
        self.assertEqual(ana["q2_cutoff_sensitivity"]["7.0"]["CARGO"]["roots_meeting_cutoff"], 1)
        self.assertEqual(ana["q2_cutoff_sensitivity"]["7.0"]["CARGO"]["roots_inheriting_low_score_dep"], 0)

    def test_cargo_dev_dependency_leakage_and_first_hop_filter(self) -> None:
        """Verify dev-only direct nodes in deps.dev are detected and stripped cleanly by Option (b)."""
        crates_io_rec = {
            "body": {
                "dependencies": [
                    {"crate_id": "rt_lib", "kind": "normal", "optional": False},
                    {"crate_id": "bench_only", "kind": "dev", "optional": False},
                    {"crate_id": "dual_used", "kind": "normal", "optional": False},
                    {"crate_id": "dual_used", "kind": "dev", "optional": False},
                ]
            }
        }
        manifest = parse_crates_io_manifest(crates_io_rec)
        # dual_used is both normal and dev, so it MUST NOT be flagged as dev_only
        self.assertEqual(manifest["dev_only"], ["bench_only"])

        dd_rec = {
            "http_status": 200,
            "body": {
                "nodes": [
                    {"versionKey": {"name": "root", "version": "1.0.0"}, "relation": "SELF"},
                    {"versionKey": {"name": "rt_lib", "version": "0.1.0"}, "relation": "DIRECT"},
                    {"versionKey": {"name": "bench_only", "version": "0.2.0"}, "relation": "DIRECT"},
                    {"versionKey": {"name": "bench_trans", "version": "0.3.0"}, "relation": "INDIRECT"},
                ],
                "edges": [
                    {"fromNode": 0, "toNode": 1},
                    {"fromNode": 0, "toNode": 2},
                    {"fromNode": 2, "toNode": 3},
                ],
            },
        }
        res = inspect_depsdev_against_manifest(dd_rec, manifest)
        self.assertTrue(res["leaks_dev_deps"])
        self.assertEqual(res["leaked_direct_dev_names"], ["bench_only"])
        self.assertEqual(res["depsdev_transitive_count"], 3)
        self.assertEqual(res["depsdev_after_dropping_root_dev_count"], 1)
        self.assertEqual(res["extra_nodes_from_dev_leak"], 2)

    def test_wilson_ci_and_gini_bounds(self) -> None:
        lo, hi = wilson_ci(14, 14)
        self.assertGreater(lo, 0.75)
        self.assertEqual(hi, 1.0)
        lo0, hi0 = wilson_ci(0, 10)
        self.assertEqual(lo0, 0.0)
        self.assertLess(hi0, 0.35)
        self.assertIsNone(wilson_ci(0, 0))
        self.assertEqual(gini_coefficient([1, 1, 1, 1]), 0.0)
        self.assertGreater(gini_coefficient([1, 1, 1, 50]), 0.6)

    def test_filter_depsdev_cli_offline_on_humantime(self) -> None:
        """Standalone filter-depsdev CLI strips all 56 dev-only nodes from humantime@2.1.0 offline."""
        import io
        from contextlib import redirect_stdout

        repo_root = Path(__file__).resolve().parents[1]
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "filter-depsdev",
                    "--crate",
                    "humantime",
                    "--version",
                    "2.1.0",
                    "--out",
                    str(repo_root / "data"),
                ]
            )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["depsdev_transitive_count"], 56)
        self.assertEqual(out["depsdev_after_dropping_root_dev_count"], 0)
        self.assertEqual(out["leaked_direct_dev_names"], ["chrono", "rand", "time"])
        self.assertEqual(out["filtered_dependencies"], [])

    def test_explorer_html_generated_and_safe(self) -> None:
        """Interactive Fair Support Card & Threshold Explorer builds offline and contains all 24 roots."""
        repo_root = Path(__file__).resolve().parents[1]
        explorer = repo_root / "docs" / "explorer.html"
        self.assertTrue(explorer.exists(), "docs/explorer.html should be generated by replay")
        txt = explorer.read_text(encoding="utf-8")
        self.assertIn("BEAR Inherited Risk — Fair Support Card &amp; Threshold Explorer", txt)
        self.assertIn('id="bear-data"', txt)
        self.assertIn("createSpring", txt)
        self.assertIn("prefers-reduced-transparency", txt)
        self.assertIn("tokio", txt)
        self.assertIn("humantime", txt)
        self.assertIn("N/A (-1)", txt)
        self.assertIn("osv.dev/vulnerability/", txt)
        self.assertIn("Verify in dataset.json", txt)
        self.assertIn('id="before-after-bars"', txt)
        self.assertIn('id="lockfile-input"', txt)
        self.assertIn("Draft support issue", txt)
        self.assertIn('id="download-snapshot-btn"', txt)
        self.assertNotIn("GPU transform bars", txt)
        self.assertNotIn("antigravity", txt.lower())

    def test_cyclonedx_two_pass_parser_is_order_invariant_across_ecosystems(self) -> None:
        """Two-pass BFS recovers 100% of edges in forward & reversed order; single-pass drops edges."""
        repo_root = Path(__file__).resolve().parents[1]
        cases = [
            ("CARGO", "tokio", "1.41.0", "cargo_tokio_1.41.0.cdx.json", 10),
            ("PYPI", "httpx", "0.27.2", "pypi_httpx_0.27.2.cdx.json", 6),
            ("NPM", "express", "4.21.1", "npm_express_4.21.1.cdx.json", 99),
        ]
        for eco, name, ver, fname, expected_indirect in cases:
            cdx = json.loads((repo_root / "data" / "sboms" / fname).read_text(encoding="utf-8"))
            fwd = parse_cyclonedx_graph_two_pass(
                cdx, ecosystem=eco, root_name=name, root_version=ver, reverse_dependencies=False
            )
            rev = parse_cyclonedx_graph_two_pass(
                cdx, ecosystem=eco, root_name=name, root_version=ver, reverse_dependencies=True
            )
            self.assertEqual(fwd["guac_edges"], rev["guac_edges"])
            self.assertEqual(fwd["indirect_edge_count"], expected_indirect)
            self.assertEqual(fwd["file_component_count"], 1)

            sp_nat = simulate_single_pass_ordered_parser(
                cdx, root_ref=fwd["root_ref"], reverse_dependencies=False
            )
            self.assertLess(
                sp_nat["indirect_edges"],
                fwd["indirect_edge_count"],
                f"Expected Syft alphabetical order to lose indirect edges under single-pass for {fname}",
            )

    def test_sbom_audit_cli_offline_across_all_24_roots(self) -> None:
        """sbom-audit runs offline across all 24 roots, proves 100% invariance, and strips wrappers."""
        import io
        from contextlib import redirect_stdout
        import tempfile

        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            report_path = out_dir / "audit.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "sbom-audit",
                        "--dataset",
                        str(repo_root / "data" / "dataset.json"),
                        "--sboms-dir",
                        str(repo_root / "data" / "sboms"),
                        "--out",
                        str(out_dir),
                        "--report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["roots_total"], 24)
            self.assertEqual(summary["roots_with_sbom"], 24)
            self.assertTrue(summary["two_pass_order_invariant_all"])
            self.assertEqual(summary["canonical_indirect_edges_total"], 594)
            self.assertGreater(summary["sboms_losing_edges_in_natural_order"], 0)
            self.assertGreater(summary["sboms_losing_edges_in_reversed_order"], 0)
            top_keys = [item["package_key"] for item in summary["guac_top_shared_packages"]]
            self.assertNotIn("cargo:bear-synthetic-probe", top_keys)
            self.assertNotIn("pypi:bear-probe", top_keys)
            self.assertNotIn("npm:bear-probe", top_keys)
            self.assertTrue(report_path.exists())

    def test_go_cohort_and_syft_npm_scope_bug_receipts(self) -> None:
        """Verify 8-root Go cohort receipts (vanity mapping, -1, govulncheck) and Syft npm scope patch."""
        repo_root = Path(__file__).resolve().parents[1]
        go_data = json.loads((repo_root / "data" / "go_cohort_8.json").read_text(encoding="utf-8"))
        self.assertEqual(go_data["roots_total"], 8)
        self.assertEqual(go_data["unique_modules"], 84)
        self.assertEqual(go_data["vanity_modules_resolved_to_github"], 25)
        self.assertEqual(go_data["packaging_minus_one_count"], 73)
        self.assertGreater(go_data["govulncheck_dep_vulns_total"], go_data["govulncheck_dep_vulns_reachable"])

        syft_bench = json.loads((repo_root / "data" / "syft_npm_scope_bug_audit.json").read_text(encoding="utf-8"))
        by_pkg = {c["package"]: c for c in syft_bench["cases"]}
        for pname in ("express@5.1.0", "fastify@5.3.2", "express@4.21.1"):
            c = by_pkg[pname]
            self.assertEqual(c["patched_syft"]["direct_count"], c["npm_direct_ground_truth"])
            self.assertGreater(c["upstream_syft_v1_57_2"]["direct_count"], c["npm_direct_ground_truth"])
            self.assertEqual(c["patched_syft"]["duplicate_direct_names"], {})

    def test_sqlite_warehouse_executes_all_4_ecosystem_sql_queries(self) -> None:
        """Offline SQLite warehouse builds cleanly across 32 roots (4 ecosystems) and executes all SQL."""
        import tempfile

        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            res = build_warehouse_and_run_queries(
                dataset_path=repo_root / "data" / "dataset.json",
                go_cohort_path=repo_root / "data" / "go_cohort_8.json",
                sql_path=repo_root / "sql" / "bear_queries.sql",
                db_path=Path(td) / "test.sqlite",
                results_json_path=Path(td) / "results.json",
            )
            self.assertEqual(res["roots_total"], 32)
            self.assertEqual(len(res["queries"]["coverage_by_ecosystem"]), 4)
            self.assertGreaterEqual(len(res["queries"]["q3_shared_packages_and_version_splits"]), 10)
            self.assertEqual(len(res["queries"]["go_reachability_summary"]), 8)


if __name__ == "__main__":
    unittest.main()
