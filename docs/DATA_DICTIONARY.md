# Data Dictionary (`inherited-risk-multi-eco`)

**Data license:** [CC BY 4.0](../LICENSE-DATA) · **Citation metadata:** [`CITATION.cff`](../CITATION.cff) · **Integrity:** [`data/manifest.sha256`](../data/manifest.sha256) (`make verify-manifest`).

All tabular datasets and the 9-table analytical SQLite database (`data/bear_warehouse.sqlite`) are generated offline from committed snapshots with zero third-party Python dependencies.

---

## 1. SQLite Analytical Warehouse (`data/bear_warehouse.sqlite`)

Rebuilt deterministically via `make replay` or `make truth-audit` and queried by [`sql/bear_queries.sql`](../sql/bear_queries.sql) (`10` named queries -> [`data/warehouse_query_results.json`](../data/warehouse_query_results.json)).

| Table | Rows | Primary Key | Description |
| :--- | :---: | :--- | :--- |
| `root_project` | `32` | `project_id` | Pinned root packages across `CARGO` (8), `PYPI` (8), `NPM` (8), and `GO` (8), with popularity stratum, own Scorecard aggregate, and dependency graph source. |
| `package_version` | `396` | `purl` | Every unique observed package version (roots + transitive runtime dependencies) with normalized GitHub `repo_url`, `repo_mapping_source`, `scorecard_status`, `scorecard_aggregate`, and deduplicated `osv_vuln_count`. |
| `dep_edge` | `457` | `(root_id, dep_purl)` | Directed root-to-dependency edges (`depth >= 1`) with shortest-hop `depth` and `dep_kind` (`direct`, `indirect`, `transitive`). |
| `check_result` | `4,746` | `(purl, check_name)` | Per-check OpenSSF Scorecard integer scores (`-1` preserved explicitly as inconclusive/N/A; `0..10` scored). |
| `go_reachability` | `8` | `root_id` | Go-specific ground truth comparing `go list -m all` (`native_dep_count`), `syft file:go.mod` (`syft_library_count`), and `govulncheck@v1.11.0` (`dep_vulns_total` vs. symbol-level `dep_vulns_reachable`). |
| `repo_capacity_pipeline` | `291` | `repo_url` | Per-repository CHAOSS CAF (`2025-12-01`..`2026-11-30`), bot/AI-agent commit counts, GitHub Actions CI release-pipeline verifiability flags, Scorecard lowercase vs. canonical casing lookup, `deps.dev` staleness lag, and non-shaming `support_quadrant`. |
| `package_provenance` | `396` | `purl` | Per-package-version registry publish date (`published_at`), `version_lag_days` between release and live `HEAD` Scorecard date, and `deps.dev`-verified cryptographic attestations (`verified_attestations`, `attestation_types`) alongside live `Signed-Releases` and `Packaging` check scores. |
| `vuln_meaning_funnel` | `140` | `osv_id` | Unique public OSV advisories across all 4 ecosystems joined to canonical CVE aliases (`cves`, `cve_count`), FIRST.org EPSS probability/percentile (`max_epss`, `max_percentile`), and CISA KEV presence (`in_cisa_kev`). |
| `inherited_actions` | `25` | `action_repo` | Top 25 third-party GitHub Action repositories referenced across `.github/workflows/*.yml` of the `291` dependency repos, with `used_by_repos` count and live Scorecard status/score. |

---

## 2. `data/repo_capacity_truth.csv` (`291` rows · `41` columns)

One row per unique mapped GitHub repository across the 4-ecosystem (`Cargo`, `PyPI`, `npm`, `Go`) cohort (`2026-12-17` snapshot).

| Column | Type | Meaning / Allowed Values |
| :--- | :--- | :--- |
| `repo_url` | string | Lowercased canonical lookup key (`github.com/<owner>/<repo>`). |
| `canonical_slug` | string | Case-preserving GitHub `nameWithOwner` (e.g., `ChALkeR/safer-buffer`). |
| `github_found` | int (`0`/`1`) | `1` if resolved via GitHub GraphQL API. |
| `is_archived` | int (`0`/`1`) | `1` if the GitHub repository is explicitly archived. |
| `stars` | int | GitHub stargazer count at snapshot time. |
| `pushed_at` | ISO date | Last `pushedAt` date (`YYYY-MM-DD`). |
| `git_fetched` | int (`0`/`1`) | `1` if blobless shallow `git clone` + `git log --no-merges` succeeded (`291/291`). |
| `human_commits` | int | Non-merge commits in `2025-12-01`..`2026-11-30` after excluding bots and AI coding agents. |
| `bot_commits` | int | Commits matched by `BOT_RE` (Dependabot, Renovate, GitHub Actions, Copilot, Claude, Cursor, etc.). |
| `agent_commits` | int | Subset of `bot_commits` matched by `AI_AGENT_RE` (AI coding agent commits). |
| `authors` | int | Distinct normalized human author names in the 12-month window. |
| `authors_5plus` | int | Human authors with `>= 5` commits in the 12-month window. |
| `caf` | int | **CHAOSS Contributor Absence Factor:** fewest human authors accounting for `>= 50%` of `human_commits` (`0` if `human_commits == 0`). |
| `top1_share` | float / empty | Fraction of `human_commits` authored by the single top human contributor (`0..1`). |
| `workflows` | int | Count of `.github/workflows/*.yml|yaml` files at `HEAD`. |
| `uses_refs` | int | Count of external `uses:` references (excluding local `./` and `docker://`). |
| `sha_pinned` | int | Subset of `uses_refs` pinned to a 40-hex commit SHA. |
| `pin_share` | float | `sha_pinned / uses_refs` (`0.0` when `uses_refs == 0`). |
| `fully_pinned` | int (`0`/`1`) | `1` if `uses_refs > 0` and every reference is SHA-pinned. |
| `sigstore_sign` | int (`0`/`1`) | `1` if workflows/goreleaser invoke `cosign`, `sigstore/`, `gitsign`, or `actions/attest`. |
| `provenance` | int (`0`/`1`) | `1` if workflows/goreleaser emit SLSA/OIDC provenance (`slsa-github-generator`, `actions/attest-build-provenance`, `release-plz/action`, `pypa/gh-action-pypi-publish`, `npm publish --provenance`, etc.). |
| `provenance_disabled` | int (`0`/`1`) | `1` if workflow explicitly sets `provenance: false`. |
| `sbom` | int (`0`/`1`) | `1` if workflow mentions SBOM generation (`sbom`, `syft`, `cyclonedx`, `spdx`). |
| `pull_request_target` | int (`0`/`1`) | `1` if any workflow triggers on `pull_request_target`. |
| `harden_runner` | int (`0`/`1`) | `1` if workflow uses StepSecurity `harden-runner`. |
| `third_party_action_count` | int | Distinct non-`actions/*` third-party GitHub Action repos used in `.github/workflows/`. |
| `has_registry_attestation` | int (`0`/`1`) | `1` if any observed package version from this repo has `deps.dev`-verified registry attestations. |
| `has_uppercase` | int (`0`/`1`) | `1` if `canonical_slug` contains uppercase characters. |
| `lower_score`, `lower_date` | float / date | Live `api.scorecard.dev` score and date when queried with lowercased slug. |
| `canonical_score`, `canonical_date` | float / date | Live `api.scorecard.dev` score and date when queried with canonical GitHub casing. |
| `case_404_recovered` | int (`0`/`1`) | `1` if lowercased Scorecard query returned `404` while canonical casing returned `200`. |
| `case_stale_flip` | int (`0`/`1`) | `1` if both lowercased and canonical queries returned `200` with different scan dates. |
| `depsdev_score`, `depsdev_date` | float / date | Cached Scorecard overall score and scan date returned by `api.deps.dev/v3/projects/`. |
| `depsdev_staleness_days` | int / empty | `(canonical_date - depsdev_date).days` when both dates exist. |
| `threshold_5_flip` | int (`0`/`1`) | `1` if `(canonical_score < 5.0) != (depsdev_score < 5.0)`. |
| `live_signed_releases` | int / empty | Live canonical Scorecard `Signed-Releases` score (`-1` or `0..10`). |
| `live_packaging` | int / empty | Live canonical Scorecard `Packaging` score (`-1` or `0..10`). |
| `support_quadrant` | enum string | Non-shaming routing bucket: `Q1_MULTI_MAINTAINER_HYGIENE_PR`, `Q2_SOLO_MAINTAINER_STEWARDSHIP`, `Q3_DOWNSTREAM_UPGRADE_OR_REPLACE`, or `Q4_FIX_OPENSSF_TOOLING`. |

---

## 3. Core 3-Ecosystem & Audit CSVs

### `data/projects_summary.csv` (`24` rows)
Per-root summary for the `24`-root (`8` Cargo, `8` PyPI, `8` npm) pilot: identifiers (`project_id`, `ecosystem`, `package`, `version`, `repo_url`), stratification (`stratum`, `tree_size_band`, `in_criticality_snapshot`, `criticality_score_202507`), root Scorecard metadata (`scorecard_status`, `scorecard_aggregate`, `scorecard_version`, `scorecard_date`), resolver provenance (`depsdev_graph_status`, `depsdev_reported_deps`, `dep_graph_source`, `dep_graph_status`, `syft_ran`, `syft_component_count`), and dependency counts (`total_deps`, `direct_deps`, `transitive_deps`, `deps_scored_count`, `deps_unknown_count`, `deps_below_5_count`, `deps_with_osv_count`, plus depth-stratified JSON maps).

### `data/nodes.csv` (`312` rows)
Unique package versions across the `24`-root pilot: `purl`, `ecosystem`, `package`, `version`, `repo_url`, `repo_owner`, `repo_mapping_source`, `in_criticality_snapshot`, `criticality_score_202507`, `scorecard_status`, `scorecard_aggregate`, and deduplicated `osv_vuln_count`.

### `data/cargo_audit_50.csv` (`50` rows)
Empirical `M = 50` Cargo resolver audit comparing crates.io manifest edge kinds (`crates_io_normal_required`, `crates_io_normal_optional`, `crates_io_build_required`, `crates_io_build_optional`, `crates_io_dev_declared`, `crates_io_dev_only`) against `deps.dev` responses (`depsdev_status`, `depsdev_error`, `depsdev_transitive_count`, `depsdev_direct_count`) and measuring dev-dependency leakage (`leaks_dev_deps`, `leaked_direct_dev_count`, `leaked_direct_dev_names`, `depsdev_after_dropping_root_dev_count`, `extra_nodes_from_dev_leak`).

### `data/sbom_audit_24.csv` (`24` rows)
3-ecosystem `Syft v1.57.2` CycloneDX SBOM completeness and `dependencies[]` order-invariance audit: `project_id`, `ecosystem`, `name`, `version`, `sbom_file`, `dataset_dep_count`, `syft_dep_library_count`, `syft_file_component_count`, `dataset_in_syft_recall`, `canonical_direct_edges`, `canonical_indirect_edges`, `single_pass_natural_indirect_edges`, `single_pass_reversed_indirect_edges`, and `two_pass_order_invariant`.
