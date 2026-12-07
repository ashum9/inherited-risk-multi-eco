# Data Card (`DATA.md`)

## Overview
- **Dataset name:** Multi-Ecosystem Inherited Supply-Chain Risk Pilot Snapshot (`Cargo`, `PyPI`, `npm`)
- **Collection timestamp:** `2026-12-07T14:19:00Z` (main 24-root dataset) and `2026-12-07` (`M = 50` Cargo dev-dependency audit)
- **License:** Apache-2.0 (see [`LICENSE`](./LICENSE))
- **Contact / dispute path:** Open an issue in this repository or email `ashumofficial@gmail.com` to report repo-mapping errors, stale versions, or maintainer context.

---

## Sources and Tool Versions

| Source / Tool | Version or Snapshot Date | Role |
| :--- | :--- | :--- |
| **Python** | `3.14.8` (compatible with 3.10+, stdlib only) | Collector, analyzer, offline replay verifier |
| **Cargo** | `1.91.1` | Runtime lockfile (`Cargo.lock`) & `cargo metadata --format-version 1` |
| **Syft** | `1.57.2` | CycloneDX JSON SBOM generation (`rust-cargo-lock-cataloger`) |
| **deps.dev API** | `v3` (`2026-12-07`) | PyPI & npm graphs, metadata links, and Cargo comparison audit |
| **crates.io API** | `v1` (`2026-12-07`) | Ground-truth declared dependency kinds (`normal`, `build`, `dev`, `optional`) |
| **OpenSSF Scorecard API** | `api.scorecard.dev` (`2026-12-07`, weekly GitHub scans) | Aggregate and per-check scores (`-1` preserved as inconclusive) |
| **OSV API** | `api.osv.dev/v1/querybatch` & `/v1/vulns` (`2026-12-07`) | Public vulnerabilities (deduplicated across `CVE`/`RUSTSEC`/`GHSA`/`PYSEC`) |
| **OpenSSF Criticality Score** | Frozen CSV `20250725_all.csv.gz` (`2025-07-25`) | Stratification join (`22/24` roots matched; GCP hosting retired `2026-08-29`, `ossf/criticality_score#833`) |

---

## Files in `data/` and `seeds/`

| File | Records | Description |
| :--- | :---: | :--- |
| [`seeds/seed.csv`](./seeds/seed.csv) & [`data/sample.json`](./data/sample.json) | 24 roots | Pinned 24-root stratified seed list (8 Cargo, 8 PyPI, 8 npm) |
| [`data/dataset.json`](./data/dataset.json) | 24 roots, 312 nodes, 610 edges | Full normalized multi-ecosystem graph with Scorecard checks & OSV records |
| [`data/projects_summary.csv`](./data/projects_summary.csv) | 24 rows | Per-root tidy summary (Scorecard, Criticality, graph source, depth & unknown breakdown) |
| [`data/nodes.csv`](./data/nodes.csv) | 312 rows | Common cross-ecosystem node table (`purl`, `ecosystem`, `package`, `version`, `repo_url`, `repo_mapping_source`, `scorecard_status`, `scorecard_aggregate`, `osv_vuln_count`) |
| [`data/analysis.json`](./data/analysis.json) | Full JSON | Q1 check coverage/failures, Q2 sensitivity & depth curves, tree-size control, Q3 concentration & support opportunities |
| [`data/cargo_audit_50.csv`](./data/cargo_audit_50.csv) & [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) | 50 Cargo crates | Measured `deps.dev` error & dev-dependency leakage audit + 8-root ground truth + SBOM completeness + OSV/Scorecard runtime vs. all-edges delta |
| [`data/sboms/`](./data/sboms/) | 8 files | Real Syft `v1.57.2` CycloneDX JSON SBOMs generated from Cargo lockfiles |
| [`data/raw/cargo_audit/`](./data/raw/cargo_audit/) | 102 files | Frozen raw `crates.io` and `deps.dev` JSON responses + cached metadata/delta for 100% offline replay |
| [`data/expected_headlines.json`](./data/expected_headlines.json) | 17 metrics | Pinned expected headline figures verified by `make replay` |
| [`data/manifest.sha256`](./data/manifest.sha256) | 118 entries | SHA-256 checksums for every committed file in `data/` |

---

## Shared Cross-Ecosystem Schema

Every package node across `CARGO`, `PYPI`, and `NPM` maps into one common schema:
- **Identity:** `purl` (Package URL), `ecosystem`, `package`, `version`
- **Repository provenance:** `repo_url` (normalized `github.com/owner/repo`), `repo_owner`, `repo_mapping_source` (`sample_verified_hint`, `cargo_metadata`, `depsdev`, `crates_io`, `pypi_json`, `npm_registry`, `non_github_repo`, `unmapped`)
- **Graph provenance (per root):** `dep_graph_source` (`cargo_lock_syft`, `depsdev`), `depsdev_graph_status`, `dep_graph_status`, `syft_ran`, `syft_component_count`
- **Missing-data status enum (`scorecard_status`):** `scored`, `no_result`, `unmapped_repo`, `not_github`, `inconclusive`, `error`
- **Vulnerability fields:** `osv_vuln_count` (deduplicated count), `osv_primary_ids`, `osv_all_merged_ids`

---

## Exclusions and Known Biases
- **Exclusions:** Dev-only dependencies (`[dev-dependencies]` in Cargo) are excluded from the primary runtime graph (`data/dataset.json`) and analyzed separately in `data/cargo_audit_summary.json`. Non-public vulnerabilities are never collected or published.
- **Biases:** Hand-picked 24-root pilot sample; GitHub-only Scorecard coverage (`1` npm node is non-GitHub); clustered missing Scorecard records under specific orgs (`ljharb`, `wasm-bindgen`, `rustls`, `pallets`); `16`-month-old Criticality Score snapshot. See [`docs/LIMITS.md`](./docs/LIMITS.md) for full details.

---

## Verify Integrity & Cite

Verify every committed file's SHA-256 digest offline:
```bash
make verify-manifest
make replay
```

Suggested citation:
> Ashutosh Mishra (2026). *Multi-Ecosystem Inherited Supply-Chain Risk Prototype & Cargo Dependency-Graph Audit Dataset (Snapshot 2026-12-07)*. Apache-2.0.
