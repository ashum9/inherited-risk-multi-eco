# Methodology Note & Answers to the Five Open Design Questions

- **Main dataset snapshot:** `2026-12-07T14:19:00Z` (`data/dataset.json`, `data/analysis.json`) — **24 pinned root releases** across **Cargo (8), PyPI (8), and npm (8)** (`312` unique package versions, `610` runtime edges, `249` `CertifyScorecard`, `58` `CertifyVuln`, `8` Syft `v1.57.2` CycloneDX SBOMs).
- **Defined-sample Cargo audit:** `2026-12-07` (`data/cargo_audit_50.csv`, `data/cargo_audit_summary.json`) — **M = 50 unique Cargo crates** (`8` pilot roots + `42` evenly spaced crates from their alphabetically sorted closure).
- **Offline replay command:** `make replay && make test && make verify-manifest` (zero network calls; verifies all 17 headline figures and 118 SHA-256 checksums).

> **Scope note:** This is an independent exploratory pilot built to stress-test the toolchain across ecosystems and ground answers to the five open design questions on the BEAR LFX mentorship page. With $n = 24$ roots, it is **not** a population prevalence estimate. All design proposals below are starting defaults meant to be revised with mentors in Weeks 1–4.

---

## 1. Empirical Toolchain Findings (Cargo, `deps.dev`, Syft, and Scorecard)

### Finding A: Measured `deps.dev` Error & Dev-Dependency Leakage Rate Across $M = 50$ Cargo Crates

Earlier Scorecard tree studies (such as Elder et al., SCORED '25 on Go) assumed `deps.dev` transitive graphs contain only production dependencies. Testing `GET /v3/systems/cargo/packages/<pkg>/versions/<ver>:dependencies` against ground-truth `crates.io` manifests (`kind=normal|build|dev`, `optional`) on `2026-12-07` across a deterministic sample of **$M = 50$ Cargo crates** shows two distinct failure modes:

| Metric (`M = 50` Cargo crates, checked `2026-12-07`) | Count | Share | 95% Wilson CI |
| :--- | :---: | :---: | :---: |
| `deps.dev` returned an error (`17` `"no candidates found"`, `7` `HTTP 404`) | `24 / 50` | `48.0%` | `[34.8%, 61.5%]` |
| `deps.dev` returned a non-empty graph (`ok`) | `26 / 50` | `52.0%` | `[38.5%, 65.2%]` |
| **Dev-dep leakage among all sampled crates** | `14 / 50` | `28.0%` | `[17.5%, 41.7%]` |
| **Dev-dep leakage among `deps.dev` `ok` graphs** | `14 / 26` | `53.8%` | `[35.5%, 71.2%]` |
| **Dev-dep leakage among `ok` crates that declare `dev-only` deps** | **`14 / 14`** | **`100.0%`** | **`[78.5%, 100.0%]`** |
| Extra transitive nodes from dev-dep leakage (`14` leaking crates) | `380` total | **median `15.5`** | max `66` (`atomic-waker@1.1.2`) |

Every single Cargo crate in our sample that declared dev-only dependencies and returned a `deps.dev` graph (`14 / 14`) had its dev-only edges expanded into the returned tree. Examples outside our 8 pilot roots include `atomic-waker@1.1.2` (`67` deps in `deps.dev` vs. `1` after dropping root dev edges), `zmij@1.0.23` (`57` vs. `5`), `itoa@1.0.19` (`49` vs. `5`), and `ring@0.17.14` (`59` vs. `18`).

#### Ground-Truth Comparison on All 8 Cargo Pilot Roots (`2026-12-07`)

We define **runtime dependencies** explicitly as Cargo `normal` edges under default features (and report `normal + build` alongside it, matching `Cargo.lock` and `Syft`):

| Root Crate | `deps.dev` Status / Exact Error | `deps.dev` Transitive | After Dropping Root Dev Edges (Option b) | `cargo metadata` (`normal`) | `cargo metadata` (`normal + build`) | `Syft v1.57.2` Library Deps |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `tokio@1.41.0` | `error: bytes/^1.0.0: no candidates found` | — | — | **12** | 12 | 12 |
| `reqwest@0.12.5` | `error: bytes/^1.0: no candidates found` | — | — | **153** | 159 | 159 |
| `axum@0.7.5` | `error: bytes/^1.0: no candidates found` | — | — | **54** | 54 | 54 |
| `clap@4.5.0` | `error: snapbox/^0.4.16: no candidates found` | — | — | **14** | 14 | 14 |
| `serde@1.0.200` | `ok` | 5 | 5 | **5** | 5 | 5 |
| `humantime@2.1.0` | `ok` | **56** | 0 | **0** | 0 | 0 |
| `dotenvy@0.15.7` | `ok` | **29** | 19* | **0** | 0 | 0 |
| `pulldown-cmark@0.11.0` | `ok` | **72** | 11* | **6** | 6 | 6 |

- The four `"no candidates found"` failures look like the same failure class reported in [`google/deps.dev#375`](https://github.com/google/deps.dev/issues/375) (which names `sqlx`, `tauri`, and `reqwest`), with the exact failing dependency named in each error (`bytes` for `tokio`/`reqwest`/`axum`; `snapbox` for `clap`).
- \*Why Option (b) (`19` for `dotenvy`, `11` for `pulldown-cmark`) still exceeds `cargo metadata` (`0` and `6`): `deps.dev` also expands **optional non-default Cargo features** (e.g., `dotenvy`'s optional `clap` dependency under feature `"cli"`). Dropping only root dev edges removes dev-only branches (`humantime`: `56 -> 0`) but still overcounts optional features.
- **Platform timeline (`google/deps.dev#427`, Dec 3, 2026):** `deps.dev` stops generating new transitive graphs for **newly published** npm, Cargo, Maven, and PyPI versions starting **Dec 14, 2026** (existing graphs remain on the API until May 20, 2027, and in BigQuery indefinitely). Lockfile + Syft SBOM resolution will therefore be needed for versions published after Dec 14, 2026.

#### Side-by-Side Impact: Runtime-Only vs. `deps.dev` All-Edges on OSV & Scorecard (Q2 Delta)

Does dev-dependency and optional-feature leakage change actual risk conclusions? On the 4 Cargo roots where `deps.dev` returned a graph (`2026-12-07`), the answer is **yes — it flips OSV exposure from `0/4` to `3/4` roots and inflates `< 5.0` Scorecard dependency instances 13x (`4` to `52`)**:

| Root Crate | Runtime Deps | Runtime `<5.0` `(low, scored, obs)` | Runtime OSV Pkgs (Advisories) | `deps.dev` Deps | `deps.dev` `<5.0` `(low, scored, obs)` | `deps.dev` OSV Pkgs (Dedup Advisories) | Exact Advisories & How Reached |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `serde@1.0.200` | 5 | `(1, 5, 5)` | `0 (0)` | 5 | `(1, 5, 5)` | `0 (0)` | None |
| `humantime@2.1.0` | 0 | `(0, 0, 0)` | `0 (0)` | 56 | `(21, 46, 56)` | **`3 (3)`** | `chrono@0.4.45` (`RUSTSEC-2026-0543`), `rand_os@0.1.3` (`RUSTSEC-2025-0124`), `time@0.1.45` (`CVE-2020-26235` / `GHSA-wcg3-cvx6-7396` / `RUSTSEC-2020-0071`; 4 raw OSV IDs -> 3 deduplicated) — **all `dev-only`** |
| `dotenvy@0.15.7` | 0 | `(0, 0, 0)` | `0 (0)` | 29 | `(12, 23, 29)` | **`1 (2)`** | `atty@0.2.14` (`RUSTSEC-2021-0145`/`GHSA-g98v-hv3f-hcfr`, `RUSTSEC-2024-0375`) — **`optional-non-default`** (`clap` feature `"cli"`) |
| `pulldown-cmark@0.11.0` | 6 | `(3, 5, 6)` | `0 (0)` | 72 | `(18, 48, 72)` | **`2 (3)`** | `bincode@1.3.3` (`RUSTSEC-2025-0141`), `serde_json@1.0.143` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`) — **all `dev-only`** |

*Note:* Every advisory above is a real public OSV advisory — the distortion is that downstream users installing these crates with default features never install those packages.

---

### Finding B: SBOM Completeness Audit (`Syft v1.57.2` vs. `cargo metadata`)

Comparing our 8 generated `Syft v1.57.2` CycloneDX SBOMs (`data/sboms/cargo_*.cdx.json`) against `cargo metadata --format-version 1` highlights three practical SBOM quality details:

1. **100% recall on runtime + build libraries (`8/8` crates, `0` missed):** After filtering out the synthetic wrapper and Syft's `type: "file"` lockfile entry (`1` per SBOM), Syft's `type: "library"` component set matches `cargo metadata` (`normal + build`) **100.0%** on every root (`13/13`, `160/160`, `55/55`, `15/15`, `6/6`, `1/1`, `1/1`, `7/7`, root included).
2. **Build dependencies are unlabeled in `Cargo.lock`:** On `reqwest@0.12.5`, Syft reports `6` crates beyond `normal` runtime (`cc@1.13.0`, `find-msvc-tools@0.1.17`, `pkg-config@0.3.34`, `rustversion@1.0.23`, `shlex@2.0.1`, `vcpkg@0.2.15`). All 6 are `kind=build` (`build.rs`) dependencies — `Cargo.lock` does not store dependency kind, so pairing Syft with `cargo metadata` is required if you want `normal` vs. `build` separation.
3. **Naive component counting inflates by `+1`:** Every CycloneDX JSON output from `syft file:Cargo.lock` includes `1` `type: "file"` component representing `Cargo.lock` itself; pipelines must filter strictly to `type == "library"`.

---

### Finding C: Scorecard `-1` (Inconclusive) Rate on Cargo Mirrors Go (Elder et al., SCORED '25)

Across the **87 unique scored GitHub repos** in our Cargo runtime trees (vs. `19` in PyPI and `67` in npm):
- **`Signed-Releases`:** `-1` on **86 / 87 Cargo repos (`98.9%`)** and **67 / 67 npm repos (`100%`)** (vs. `12 / 19` in PyPI).
- **`Packaging`:** `-1` on **85 / 87 Cargo repos (`97.7%`)** and **62 / 67 npm repos (`92.5%`)** (vs. `8 / 19 = 42.1%` in PyPI) — matching the `97.8%` `Packaging` and `89.4%` `Signed-Releases` invalid rates Elder et al. reported for Go (`30,545` repos).
- **`Branch-Protection`:** `-1` on **41 / 87 Cargo repos (`47.1%`)**.
- **Weekly API omissions:** `api.scorecard.dev` omits `CI-Tests`, `Contributors`, and `Dependency-Update-Tool`.

**Pipeline rule:** Never coerce `-1` to `0`. Report per-check coverage share (`scored_0_to_10 / repos_evaluated`), fail rate strictly over scored repos (`0..10`), and Wilson 95% CIs (`data/analysis.json`).

---

## 2. Proposed Answers to the Five Open Design Questions

### Design Q1: Sampling — *How do we choose a fair, diverse sample, and could Criticality Score help?*
- **Criticality Score caveat:** GCP/BigQuery hosting shut down on **Aug 29, 2026** (`ossf/criticality_score#833`). Joining our 24 roots against the newest frozen CSV snapshot (`20250725_all.csv.gz`, dated `2025-07-25`) matched **22 / 24 roots** (`humantime` and `dotenv` absent).
- **Confounder & explicit tree-size control:** `popular_critical` roots average **6.58** on Scorecard vs. **4.38** in `long_tail`, yet inherit `< 5` dependencies more often (`6/12` vs. `2/12`) because their trees are ~32x larger (`mean_total_deps = 29.5` vs. `0.92`). Controlling directly for **tree-size band** (`data/analysis.json` -> `q2_tree_size_band_control`) makes the mechanism unmistakable:

| Tree-Size Band (`total_deps`) | Roots | Mean Root Scorecard | Mean Deps | Roots Inheriting `< 5.0` Dep | Share (95% Wilson CI) | Roots Inheriting OSV |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `small_0_to_5` | 14 | 4.92 | 0.64 | `1 / 14` | `7.1%` `[1.3%, 31.5%]` | `0 / 14` |
| `medium_6_to_25` | 7 | 6.68 | 11.14 | `4 / 7` | `57.1%` `[25.1%, 84.2%]` | `1 / 7` |
| `large_26_plus` | 3 | 6.47 | 92.67 | `3 / 3` | `100.0%` `[43.9%, 100.0%]` | `2 / 3` |

- **Proposal:** Use a **3-stratum sample per ecosystem** (top packages by registry downloads/dependents, high-criticality packages from the frozen `2025-07-25` Criticality CSV with age/missingness documented, and random draws from the active long tail), and always control for `total_deps`. (Note candidly that this pilot's `stratum` labels were hand-assigned — e.g., `serde` was placed in `long_tail` despite high popularity — which a download/Criticality-stratified frame fixes.)

### Design Q2: Thresholds — *What counts as a good or low score, and overall vs. per-check?*
- A single fixed cutoff of `7.0` leaves **0 / 8 Cargo roots** (`tokio` is `6.7`, `clap` is `6.6`) vs. `2/8` PyPI and `3/8` npm roots.
- **Proposal:** Report **per-check scores (`0..10`, excluding `-1`)** as primary for Q1 and Q3, and publish a **multi-cutoff sensitivity table (`4.0`, `5.0`, `6.0`, `7.0`, `8.0`)** for Q2 (`data/analysis.json`):

| Cutoff $X$ | Cargo Roots $\ge X$ | Cargo w/ Dep $< X$ | Cargo Dep `(low, scored, obs)` | PyPI Roots $\ge X$ | PyPI w/ Dep $< X$ | npm Roots $\ge X$ | npm w/ Dep $< X$ |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **4.0** | 5 | 3 | `(25, 196, 238)` | 5 | 0 | 6 | 2 |
| **5.0** | 5 | 4 | `(62, 196, 238)` | 4 | 1 | 4 | 2 |
| **6.0** | 2 | 2 | `(7, 19, 26)` | 3 | 1 | 3 | 2 |
| **7.0** | **0** | 0 | `(0, 0, 0)` | 2 | 1 | 3 | 2 |
| **8.0** | **0** | 0 | `(0, 0, 0)` | **0** | 0 | 1 | 1 |

### Design Q3: Missing Data — *How do we handle unscored dependencies and incomplete SBOMs?*
- Missing Scorecard data is **not missing at random**: across unique nodes, missing shares are `18.7%` Cargo (95% CI `[13.9%, 24.7%]`), `28.6%` PyPI (`[15.3%, 47.1%]`), and `20.9%` npm (`[13.7%, 30.7%]`), clustering heavily under a few orgs (`11/17` npm under `ljharb`, `13/36` Cargo under `wasm-bindgen` and `rustls`, `3/8` PyPI under `pallets`).
- **Proposal:** Count missing data as a first-class result with explicit reason enums (`scored`, `no_result`, `unmapped_repo`, `not_github`, `inconclusive`), report every low-score metric as `(low, scored, observed)` with `[best_case, worst_case]` bounds, and publish SBOM completeness tables comparing Syft against native package managers.

### Design Q4: Depth — *How far down the dependency tree do we go?*
- **Cumulative depth curve (`data/analysis.json` -> `q2_cumulative_depth_curve`):**
  - In **Cargo**, roots exposed to at least one `< 5.0` runtime dependency jump from **`3 / 8` (`37.5%`, CI `[13.7%, 69.4%]`) at Depth 1** to **`5 / 8` (`62.5%`, CI `[30.6%, 86.3%]`) at Depth 2** (plateauing at Depth 2 on this pilot), while **`44 / 65` (`67.7%`)** of all `< 5.0` dependency instances sit at **Depth 2+** (`25` at Depth 2, `19` at Depth 3+).
  - In **npm**, unknown Scorecard share rises sharply with depth: **`8.8%` (`3/34`) at Depth 1** vs. **`64.1%` (`25/39`) at Depth 3+**.
- **Proposal:** Collect the full runtime closure, record shortest BFS depth on every edge, and report a **cumulative depth curve** alongside Depth 1 direct-only sensitivity (`--max-depth 1`).

### Design Q5: Fair Reporting — *How do we show where help is needed without shaming maintainers?*
- Full policy, "Where Help Is Needed" table (with Q3 concentration metrics: `40` packages shared by `>= 2` roots across `151` weak/vuln packages, top-5 reach share `8.0%`, Gini `0.1863`), right-of-reply workflow, and inclusive coverage note are in **[`docs/REPORTING_PRINCIPLES.md`](./REPORTING_PRINCIPLES.md)**.
- Plain-English 1-minute maintainer cards are in **[`docs/sample_cards/`](./sample_cards/)**.
