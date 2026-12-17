# Multi-Ecosystem Inherited Supply-Chain Risk Prototype (`Cargo` + `PyPI` + `npm` + `Go`)

[![CI Offline Replay & Tests](https://github.com/ashum9/inherited-risk-multi-eco/actions/workflows/ci.yml/badge.svg)](https://github.com/ashum9/inherited-risk-multi-eco/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ashum9/inherited-risk-multi-eco/badge)](https://scorecard.dev/viewer/?uri=github.com/ashum9/inherited-risk-multi-eco)
[![Code License: Apache-2.0](https://img.shields.io/badge/Code-Apache--2.0-blue.svg)](./LICENSE)
[![Data License: CC BY 4.0](https://img.shields.io/badge/Data-CC%20BY%204.0-lightgrey.svg)](./LICENSE-DATA)

**Research question:** *Do open source projects with strong OpenSSF Scorecard scores still inherit risk from weak or vulnerable dependencies — who carries those dependencies (CHAOSS Contributor Absence Factor), and how do toolchain choices (`deps.dev`, lockfiles, Syft SBOMs, GUAC, Scorecard `-1`/case/staleness, and OSV/EPSS/KEV/reachability) change the answer across ecosystems?*

This independent prototype tests the pipeline, open design questions, and non-shaming reporting rules for the OpenSSF **BEAR** (**Belonging, Empowerment, Allyship, and Representation**) Winter–Spring 2027 mentorship project — paired with **two upstream Go fixes across core BEAR tools**:
1. **[`ossf/scorecard#5548`](https://github.com/ossf/scorecard/pull/5548)** (`22/22` CI green): fixes Rust `release-plz` `Packaging: -1` detection (`axum`, `libc`, `hashbrown`).
2. **[`anchore/syft#5706`](https://github.com/anchore/syft/pull/5706)** (`fix/package-lock-scoped-relationships`): resolves npm `package-lock.json` v2/v3 relationships via Node.js `node_modules` ancestor directory scoping — eliminating phantom cross-version direct edges (`express@5.1.0`: `28 -> 27`, `fastify@5.3.2`: `16 -> 15`, `express@4.21.1`: `32 -> 31`, `go test` passing).

- **NEW · Who Carries the Inherited Flood? (CHAOSS CAF, CI Verifiability, Tooling Truth & EPSS/KEV across `291` repos):** **[`docs/CAPACITY_AND_TRUTH_REPORT.md`](./docs/CAPACITY_AND_TRUTH_REPORT.md)**
- **Cross-Tool Truth Matrix (4 ecosystems · 32 roots · 6 verified toolchain distortions + 10 executed SQLite SQL queries):** **[`docs/CROSS_TOOL_TRUTH_MATRIX.md`](./docs/CROSS_TOOL_TRUTH_MATRIX.md)**
- **Interactive Fair Support Card & Threshold Explorer (zero-backend HTML):** **[`docs/explorer.html`](./docs/explorer.html)** (live: https://bear-inherited-risk-explorer.vercel.app)
- **1-page visual summary (1 chart + 10-crate ground-truth table + missing-data sweep):** **[`docs/SUMMARY.md`](./docs/SUMMARY.md)**
- **24-root Lockfile + Syft SBOM Parity & GUAC Order-Invariance Audit:** **[`docs/SBOM_AND_GUAC_AUDIT.md`](./docs/SBOM_AND_GUAC_AUDIT.md)** & **[`docs/guac/`](./docs/guac/README.md)**
- **Research Governance:** **[`CITATION.cff`](./CITATION.cff)** · **[`LICENSE-DATA`](./LICENSE-DATA)** (CC BY 4.0) · **[`docs/DATA_DICTIONARY.md`](./docs/DATA_DICTIONARY.md)** · **New to supply-chain security?** Start with **[`docs/GUIDE.md`](./docs/GUIDE.md)**

---

## Visual Highlights (`2026-12-17` · 32 Roots · 291 Unique GitHub Dependency Repos)

![Inherited Maintainer Capacity (CHAOSS CAF)](./docs/charts/01-inherited-caf-capacity.svg)

![Tooling Distortions and Discovery-vs-Meaning Funnel](./docs/charts/02-tooling-truth-and-meaning-funnel.svg)

![Non-Shaming 4-Quadrant Support Matrix](./docs/charts/03-non-shaming-support-quadrants.svg)

---

## Headline Results (Snapshots `2026-12-07` .. `2026-12-17`, Verified Offline)

| Finding | Measured Result | 95% Wilson CI / Detail | Source File |
| :--- | :--- | :--- | :--- |
| **Pilot runtime graph** | `24` roots (`8` Cargo, `8` PyPI, `8` npm) -> `312` unique package versions, `610` edges | `249` Scorecard records, `58` deduplicated OSV records, **`24` real `Syft v1.57.2` CycloneDX SBOMs** (`Cargo` + `PyPI` + `npm`) | [`data/dataset.json`](./data/dataset.json) |
| **Cargo `deps.dev` errors (`M = 50` crates)** | **`24 / 50` (`48.0%`)** failed (`17` `"no candidates found"`, `7` `HTTP 404`) | CI `[34.8%, 61.5%]`; e.g., `tokio@1.41.0` fails on `bytes/^1.0.0`, `clap@4.5.0` on `snapbox/^0.4.16` (same failure class as [`google/deps.dev#375`](https://github.com/google/deps.dev/issues/375)) | [`data/cargo_audit_50.csv`](./data/cargo_audit_50.csv) |
| **Cargo `deps.dev` dev-dep leakage (`M = 50`)** | **`14 / 26` (`53.8%`)** of `ok` graphs — **`14 / 14` (`100.0%`)** of `ok` crates that declare dev-only deps | CI `[35.5%, 71.2%]` (of ok), `[78.5%, 100.0%]` (of ok w/ dev deps); median **`+15.5`** extra nodes (max `66`, total `380`) | [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) |
| **Runtime-only vs. `deps.dev` all-edges delta (`4` ok Cargo roots)** | OSV exposure flips from **`0 / 4`** roots (runtime) to **`3 / 4`** (`deps.dev`); `<5.0` Scorecard dep instances jump `13x` (`4` -> `52`) | `humantime@2.1.0`: `3` affected packages (`4` raw OSV IDs -> `3` dedup) reached only via dev edges; `pulldown-cmark@0.11.0`: `2` affected packages (`3` IDs) dev-only; `dotenvy@0.15.7`: `1` (`2` dedup) via optional non-default feature | [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) |
| **3-Ecosystem Lockfile + Syft SBOM parity (`24` roots)** | **`24 / 24`** real CycloneDX v1.7 SBOMs (`8` `Cargo.lock`, `8` PyPI `uv.lock`, `8` npm `package-lock.json --omit=dev`) | `100%` dataset recall on `8/8` Cargo & `8/8` PyPI (`+6` build crates on `reqwest`, `+1` marker `exceptiongroup` on `fastapi`/`httpx`); `24/24` emit `1` `type: "file"` lockfile entry that must be filtered | [`data/sbom_audit_summary.json`](./data/sbom_audit_summary.json) |
| **CycloneDX / GUAC `dependencies[]` order sensitivity (`guacsec/guac#3361` check)** | Naive single-pass parser drops **`69.2%`** of indirect edges (`594` -> `183`) on **Syft's default alphabetical order** and **`77.9%`** (`594` -> `131`) reversed | Hits **`10 / 11`** multi-hop SBOMs (`tokio`: `10 -> 0`, `httpx`: `6 -> 0`, `express`: `99 -> 44`); our two-pass BFS recovers **`594 / 594` (`100%`)** identically in both orders (`65` shared GUAC packages `>= 2` roots) | [`docs/SBOM_AND_GUAC_AUDIT.md`](./docs/SBOM_AND_GUAC_AUDIT.md) |
| **Scorecard `-1` (inconclusive) on Cargo** | `Signed-Releases`: **`86 / 87` (`98.9%`)**; `Packaging`: **`85 / 87` (`97.7%`)** | Mirrors Elder et al. (SCORED '25) on Go (`97.8%` `Packaging`); fixed cutoff `7.0` leaves `0/8` Cargo roots; upstream `release-plz` fix submitted in [`ossf/scorecard#5548`](https://github.com/ossf/scorecard/pull/5548) | [`data/analysis.json`](./data/analysis.json) |
| **4-Ecosystem SQLite warehouse + Go cohort (`32` roots)** | `8` Cargo + `8` PyPI + `8` npm + **`8` Go** (`396` unique pkg versions, `32` real `Syft v1.57.2` SBOMs, `10` live SQL queries in [`sql/bear_queries.sql`](./sql/bear_queries.sql)) | Go `?go-get=1` vanity mapping resolved **`25/30` (`83.3%`)** (`90.5%` Scorecard coverage); **`govulncheck@v1.11.0`**: **`101` dep advisories present -> `13` (`12.9%`) symbol-reachable**; Go `-1` `Packaging`/`Signed-Releases` = `73/76` (`96.1%`) | [`docs/CROSS_TOOL_TRUTH_MATRIX.md`](./docs/CROSS_TOOL_TRUTH_MATRIX.md) |
| **Inherited Maintainer Capacity (CHAOSS CAF · `291/291` repos)** | **`109/126` (`86.5%`)** of `< 5.0` weak inherited dependencies sit at **`CAF <= 1`** (`56` dormant [`5` archived] + `53` solo maintainer); **only `2/126` (`1.6%`)** have `CAF >= 3` | Exact Sal Kimmich (`cybersecurity-2026-review`) `2025-12-01..2026-11-30` window excluding bots & AI agents (`7` repos, `277` AI-agent commits); `144/217` (`66.4%`) of active repos have `CAF = 1` | [`docs/CAPACITY_AND_TRUTH_REPORT.md`](./docs/CAPACITY_AND_TRUTH_REPORT.md) |
| **CI Release Verifiability & Inherited Actions (`291` repos)** | Only **`55/238` (`23.1%`)** workflow repos fully SHA-pin actions; **`35/291` (`12.0%`)** use `pull_request_target`; **only `1/291` (`0.3%`, `kjd/idna`)** passes all 3 gates (`pinned + sigstore + provenance`) | Top inherited 3rd-party actions (`#104`): `dtolnay/rust-toolchain` (`65`), `github/codeql-action` (`44`, `404`), `coverallsapp/github-action` (`28`, `4.0`), `obi1kenobi/cargo-semver-checks-action` (`16`, `3.4`) | [`data/repo_capacity_truth.csv`](./data/repo_capacity_truth.csv) |
| **Signal-Join Truth (`#86`, `#94`, `#101`, `#105`)** | Case-404 recovery: **`6/12` (`50.0%`)** uppercase repos (`5/6` weak!); `deps.dev` lag: **`98d` median** flipping **`17/236` (`7.2%`)** across `< 5.0`; `version->HEAD` lag: **`936d` median** | `16/396` packages carry `deps.dev`-verified PyPI PEP 740 / npm SLSA v1 attestations — **`10/16` (`62.5%`)** still score `Signed-Releases: -1/0/unscored` | [`data/capacity_and_truth_raw.json`](./data/capacity_and_truth_raw.json) |
| **Discovery vs. Meaning Funnel (`OSV -> EPSS -> CISA KEV`)** | **`140`** OSV advisories -> **`108`** CVEs -> **`13/101` (`12.9%`)** Go reachable -> **`6` (`4` CVEs, `4.3%`)** `EPSS >= 0.10` -> **`2` (`1.4%`)** in CISA KEV | CISA KEV (`2026.12.16`): `CVE-2026-48710` (`starlette@0.38.6`, EPSS `0.740`) & `CVE-2023-44487` (`golang.org/x/net@v0.10.0`, EPSS `0.99999`) | [`docs/CAPACITY_AND_TRUTH_REPORT.md`](./docs/CAPACITY_AND_TRUTH_REPORT.md) |
| **Non-Shaming 4-Quadrant Support Matrix (`n = 126` weak)** | **`Q3` Downstream (`55`, `43.7%`)**, **`Q2` Solo Stewardship (`48`, `38.1%`)**, **`Q1` 1-PR Hygiene (`17`, `13.5%`)**, **`Q4` Fix OpenSSF Tooling (`6`, `4.8%`)** | Only `13.5%` of weak deps belong in upstream hygiene PRs; `81.8%` need downstream upgrades or solo-maintainer support | [`docs/charts/03-non-shaming-support-quadrants.svg`](./docs/charts/03-non-shaming-support-quadrants.svg) |
| **Live `GUAC v1.1.0` 4-Ecosystem Ingestion (`32` SBOMs)** | Ran live `guacgql` + `guacone` (`--add-vuln-on-ingest --add-depsdev-on-ingest`) across **`32/32`** real Syft SBOMs (`Cargo`, `PyPI`, `npm`, `Go`): **`1,230` `IsDependency`**, **`395` `HasSourceAt`**, **`205` `CertifyScorecard`**, **`215` `CertifyVuln`** (`148` IDs) | Caught **5 live bugs in `v1.1.0`**: (1) CDX 1.7 fails `0/1` with silent `exit 0`; (2) `0` `INDIRECT` / `490` `UNKNOWN` edges; (3) **`205/205` (`100%`)** Scorecards frozen at `2026-08-24`; (4) `13` `git://` errors (`guac#3362`); (5) **new Cargo `/tree/master/crates` monorepo `HasSourceAt` split** (`wasm-bindgen`, `miniz_oxide`) | [`docs/guac/README.md`](./docs/guac/README.md) & [`data/guac_live_v1_1_0_audit.json`](./data/guac_live_v1_1_0_audit.json) |
| **Upstream `anchore/syft` multi-version npm scope bug** | Syft `v1.57.2` strips `node_modules/` paths in `package-lock.json` v2/v3, emitting phantom cross-version direct edges | Patched `syft` fixes `express@5.1.0` (`28 -> 27`, `-4` phantom edges), `fastify@5.3.2` (`16 -> 15`, `-6` phantom edges), and `express@4.21.1` (`32 -> 31`, `-6` phantom edges) — exact npm match | [`data/syft_npm_scope_bug_audit.json`](./data/syft_npm_scope_bug_audit.json) |
| **Tree-size confounder** | `<5.0` dep inheritance: `1/14` (`0–5` deps), `4/7` (`6–25`), `3/3` (`26+`) | `popular_critical` averages `6.58` Scorecard vs. `4.38` `long_tail` but pulls `32x` larger trees (`29.5` vs. `0.92` deps) | [`data/analysis.json`](./data/analysis.json) |

---

## Run It (Offline Replay in < 2 Seconds, Zero Third-Party Packages)

Requires only **Python 3.10+** and `make` (zero `pip` installs, zero network calls):

```bash
make verify-manifest   # verifies SHA-256 checksums across data/ (all 32 Syft SBOMs, SQLite DB, capacity/truth JSON & CSV)
make replay            # replays 4-eco analysis, M=50 Cargo audit, 32-SBOM/GUAC audit, 10 SQL queries, 3 SVG charts & Explorer
make truth-audit       # rebuilds 9-table SQLite warehouse, runs all 10 SQL queries, regenerates Truth & Capacity reports + SVGs
make sbom-audit        # runs standalone 3-ecosystem Syft parity & CycloneDX order-invariance audit
make test              # runs all offline regression tests (CAF, CI workflows, quadrants, SQL warehouse, SVGs, GUAC, Explorer)

# Standalone helper: strip root dev-only edges from a deps.dev Cargo tree using crates.io manifest
PYTHONPATH=src python3 -m inherited_risk.cli filter-depsdev --crate humantime --version 2.1.0
```

To re-run live collection from scratch (requires network, `cargo`, and optionally `syft`):
```bash
make repro
```

---

## What This Pilot Does Not Show

- **Not an ecosystem-wide prevalence estimate:** $n = 24$ pilot roots were hand-picked to stress-test the pipeline (and `M = 50` Cargo crates come from their runtime closure), so Wilson 95% CIs are wide.
- **Not a security verdict on maintainers:** OpenSSF Scorecard checks are automated GitHub heuristics; `-1` means inconclusive, and mature/solo crates naturally score low on `Maintained` or `Code-Review`.
- **Not exploitability / reachability:** We report only vulnerabilities already public in [OSV](https://osv.dev/); presence in a tree does not prove reachability.
- **Live `GUAC v1.1.0` executed on all 32 SBOMs:** Reproducible `guacgql` + `guacone` (`keyvalue` in-memory) results are committed in [`data/guac_live_v1_1_0_audit.json`](./data/guac_live_v1_1_0_audit.json) & [`docs/guac/README.md`](./docs/guac/README.md) (`make replay` stays 100% offline with zero Docker/Go dependency).

Full caveats are in **[`docs/LIMITS.md`](./docs/LIMITS.md)**.

---

## System Architecture (Mapped to BEAR Toolchain)

### 1. End-to-End Multi-Ecosystem Pipeline (Post-Dec 14 Lockfile-First)

```mermaid
flowchart LR
    subgraph Inputs["1. Pinned Corpus & Stratification"]
        S["24 Pinned Roots\n8 Cargo · 8 PyPI · 8 npm"]
        CS["Criticality Score CSV\n2025-07-25 Frozen Snapshot"]
    end

    subgraph Resolvers["2. Native Lockfile Resolution (Survives Dec 14 deps.dev Cutoff)"]
        RC["Cargo\nCargo.lock + cargo metadata\nnormal vs normal+build"]
        RP["PyPI\nuv lock universal markers\nrequires-python >= 3.10"]
        RN["npm\npackage-lock.json --omit=dev\ndevDependencies excluded"]
    end

    subgraph SBOM_GUAC["3. Syft SBOMs & Order-Invariant GUAC Layer"]
        SYFT["Syft v1.57.2\n24 CycloneDX v1.7 SBOMs\nfilter type == library"]
        PARSE["Two-Pass BFS Parser\n100% order-invariant\nguacsec/guac#3361 guard"]
        GUAC["GUAC Ontology & GraphQL\nPURL · IsDependency\n65 shared pkgs >= 2 roots"]
    end

    subgraph Signals["4. Security Signal Joins"]
        SC["OpenSSF Scorecard API\n-1 kept inconclusive\nossf/scorecard#5548 fix"]
        OSV["OSV Batch API\nConnected-Component Dedup\nCVE / GHSA / RUSTSEC / PYSEC"]
    end

    subgraph Outputs["5. Fair Analysis & Zero-Backend Explorer"]
        ANA["Statistical Engine\nlow/scored/observed triplets\nWilson 95% CIs · Tree-Size Control"]
        EXP["Zero-Backend HTML Explorer\ndocs/explorer.html + Maintainer Cards\nFloor vs Missing-Data Ceiling"]
    end

    S --> RC
    S --> RP
    S --> RN
    RC --> SYFT
    RP --> SYFT
    RN --> SYFT
    SYFT --> PARSE
    PARSE --> GUAC
    GUAC --> SC
    GUAC --> OSV
    SC --> ANA
    OSV --> ANA
    CS --> ANA
    ANA --> EXP
```

### 2. Resolver Provenance & Distortion Isolation (`deps.dev` vs. Native Lockfiles)

```mermaid
flowchart TD
    ROOT["Pinned Release (e.g. humantime@2.1.0 or reqwest@0.12.5)"]
    ROOT --> DD["deps.dev v3 Graph API\nNew graphs freeze Dec 14, 2026"]
    ROOT --> LOCK["Native Lockfile + Syft v1.57.2\nCargo.lock · uv.lock · package-lock.json"]

    DD --> DD_ERR["48.0% Cargo Errors (24/50)\nno candidates found / HTTP 404"]
    DD --> DD_LEAK["100% Dev-Dep Leakage (14/14 ok w/ dev)\nFlips OSV 0/4 to 3/4 · below-5.0 hits 13x"]
    DD --> DD_DRIFT["Floating Transitive Drift\nnpm get-intrinsic 1.3.1 vs 1.3.0"]

    LOCK --> FILTER["Filter Synthetic Probe & type: file\nRemoves 1 lockfile artifact in 24/24 SBOMs"]
    FILTER --> KIND["Separate Dependency Kinds\nCargo: normal vs normal+build (+6 on reqwest)\nPyPI: universal env markers (+exceptiongroup)\nnpm: --omit=dev runtime tree"]
    KIND --> CLEAN["Verified Runtime Graph\n312 PURLs · 610 edges · 136 SHA-256 digests"]
```

### 3. CycloneDX Order-Invariance & Fair-Reporting Safeguards

```mermaid
flowchart LR
    CDX["Syft CycloneDX SBOM\ndependencies sorted alphabetically\ne.g. addr2line before tokio"]

    CDX --> BAD["Naive Single-Pass Walker\nPre-patch guacsec/guac#3361 class"]
    BAD --> LOSS1["Natural Order: 594 to 183 edges\n69.2% indirect edges dropped (10/11 SBOMs)"]
    BAD --> LOSS2["Reversed Order: 594 to 131 edges\n77.9% indirect edges dropped (10/11 SBOMs)"]

    CDX --> GOOD["Two-Pass Adjacency-Indexed BFS\nPass 1: index all refs -> Pass 2: BFS"]
    GOOD --> INV["100% Order-Invariant\n594/594 forward == reversed across 24/24 SBOMs"]

    INV --> GUARD1["Preserve Scorecard -1\nNever coerce inconclusive to 0\nUpstream PR ossf/scorecard#5548"]
    GUARD1 --> GUARD2["Explicit Missing-Data Bounds\nOptimistic Floor vs Missing-Data Ceiling"]
    GUARD2 --> CARD["Non-Shaming Support Cards\nAutomatable PR opportunities per shared dep"]
```

---

## Resolver Design Options & Platform Context (`google/deps.dev#427`)

On **Dec 3, 2026 (`google/deps.dev#427`)**, Google announced that `deps.dev` will stop generating new transitive dependency graphs for **newly published** npm, Cargo, Maven, and PyPI versions starting **Dec 14, 2026** (existing graphs remain on the API until May 20, 2027, and in BigQuery indefinitely). Lockfile/SBOM resolution will therefore be needed for versions published after Dec 14, 2026.

Comparing the three candidate approaches on our Cargo data:
- **(a) Keep edge kind in `deps.dev` output:** Cleanest upstream fix, but unavailable for newly published versions after Dec 14.
- **(b) Drop root dev-only edges from `deps.dev` using the crates.io manifest:** Prototyped in `src/inherited_risk/cargo_audit.py`. Fixes pure dev-dep leaks (`humantime@2.1.0`: `56 -> 0`), but still misses `48%` of crates that error on `deps.dev` and still overcounts **optional non-default features** (`dotenvy@0.15.7`: `19` vs. `0`; `pulldown-cmark@0.11.0`: `11` vs. `6`).
- **(c) Resolve runtime trees from lockfiles (`cargo metadata` / `npm` / `uv`) + Syft CycloneDX SBOMs, with `deps.dev` as a cross-check:** Gives exact runtime (`normal` vs. `build`) edges under default features and works for 2027 releases. This is our recommended default for the BEAR pipeline.

---

## Numbers Traceability Table

Every number quoted in this repo maps to a dated file and offline command:

| Number | Date | Source File | Verification Command |
| :--- | :---: | :--- | :--- |
| `24` roots, `312` nodes, `610` edges, `249` Scorecard, `58` OSV | `2026-12-07` | `data/dataset.json`, `data/analysis.json` | `make replay` |
| `24/50` errors, `14/26` & `14/14` dev-dep leaks, median `+15.5` nodes | `2026-12-07` | `data/cargo_audit_50.csv`, `data/cargo_audit_summary.json` | `make replay` |
| `humantime@2.1.0` (`56` vs `0`, `3` affected pkgs / `4` raw IDs -> `3` dedup) | `2026-12-07` | `data/cargo_audit_summary.json` | `make replay` |
| `Syft` 3-eco parity (`24/24` SBOMs, `594` canonical indirect edges -> `183` single-pass natural / `131` reversed, `65` shared pkgs) | `2026-12-09` | `data/sboms/*.cdx.json`, `data/sbom_audit_summary.json` | `make sbom-audit` |
| `Signed-Releases` `86/87` `-1`, `Packaging` `85/87` `-1`, `0/8` Cargo roots `>= 7.0` | `2026-12-07` | `data/analysis.json` | `make replay` |
| `291/291` CHAOSS CAF (`109/126` weak at `CAF <= 1`), CI verifiability (`1/291` all-3), `6/12` case-404, `98d` `deps.dev` lag (`17` flips), `140` OSV -> `2` KEV | `2026-12-17` | `data/capacity_and_truth_raw.json`, `data/repo_capacity_truth.csv`, `data/bear_warehouse.sqlite` | `make truth-audit` |
| Frozen data file SHA-256 digests (`data/manifest.sha256`, including deterministic SQLite DB & `32` Syft SBOMs) | `2026-12-17` | `data/manifest.sha256` | `make verify-manifest` |

---

## Open Decisions for Mentors (Weeks 1–4)

This repo is an exploratory baseline meant for close guidance, not a finished study. Three design choices are deliberately kept open for mentor review:

1. **Decision 1 — Target ecosystems & sampling frame:** Our pilot tests Cargo, PyPI, and npm. For the full study, which ecosystems should be in scope (e.g., adding Go or Maven), and should we stratify by registry downloads + frozen `2025-07-25` Criticality Score deciles? *(Recommended default: 3-stratum sample across Cargo, PyPI, npm, and Go.)*
2. **Decision 2 — Runtime definition (`normal` vs. `normal + build`):** `Syft` on `Cargo.lock` captures `normal + build` (`+6` compile-time crates on `reqwest`), while `cargo metadata` isolates `normal` runtime edges. Should our primary runtime metric include `build` dependencies or report both? *(Recommended default: `normal` primary, `normal + build` side-by-side.)*
3. **Decision 3 — Primary Scorecard threshold & Q3 naming bar:** Fixed aggregate cutoffs (`>= 7.0`) drop all Cargo roots. Should per-check scores (`0..10`, `-1` separated) be the headline metric with a multi-cutoff sensitivity table (`4..8`), and what prior-notice window should we use before publishing any named Q3 support list? *(Recommended default: per-check primary + sensitivity table + 2-week maintainer notice per [`docs/REPORTING_PRINCIPLES.md`](./docs/REPORTING_PRINCIPLES.md).)*

---

## Documentation & Tests

- **[`docs/CAPACITY_AND_TRUTH_REPORT.md`](./docs/CAPACITY_AND_TRUTH_REPORT.md)** — Full CHAOSS CAF capacity audit (`291` repos), CI release verifiability, Scorecard case/staleness/provenance truth, OSV->EPSS->CISA KEV funnel, and 4-Quadrant Support Matrix.
- **[`docs/CROSS_TOOL_TRUTH_MATRIX.md`](./docs/CROSS_TOOL_TRUTH_MATRIX.md)** — 4-ecosystem (`32` roots) unified toolchain distortion matrix + live `anchore/syft` npm patch proof + `govulncheck` reachability.
- **[`docs/DATA_DICTIONARY.md`](./docs/DATA_DICTIONARY.md)** — Complete column & table reference for `data/bear_warehouse.sqlite` (`9` tables) and all CSV datasets (licensed CC BY 4.0 via [`LICENSE-DATA`](./LICENSE-DATA), citable via [`CITATION.cff`](./CITATION.cff)).
- **[`docs/SBOM_AND_GUAC_AUDIT.md`](./docs/SBOM_AND_GUAC_AUDIT.md)** — Full 24-root `Syft v1.57.2` parity table across Cargo/PyPI/npm and CycloneDX/GUAC order-invariance audit.
- **[`docs/guac/`](./docs/guac/README.md)** — Local GUAC ingest quickstart and `shared_dependencies.graphql` query kit.
- **[`docs/GUIDE.md`](./docs/GUIDE.md)** — Plain-English user guide, glossary, and 10-minute quickstart.
- **[`docs/METHOD.md`](./docs/METHOD.md)** — Detailed methodology, M=50 Cargo audit, SBOM completeness, and answers to all 5 open design questions.
- **[`docs/REPORTING_PRINCIPLES.md`](./docs/REPORTING_PRINCIPLES.md)** — Fair reporting policy without shaming maintainers, help-needed table, and coverage note.
- **[`docs/sample_cards/`](./docs/sample_cards/)** — Three 1-minute plain-English "What You Inherit" maintainer cards (`tokio`, `requests`, `express`).
- **[`docs/RELATED.md`](./docs/RELATED.md)** — Literature map (Zahan et al., Elder et al. SCORED '25, Latendresse et al., Zerouali et al.).
- **[`docs/LIMITS.md`](./docs/LIMITS.md)** — Explicit study boundaries and known biases.
- **[`DATA.md`](./DATA.md)** — Data card, common cross-ecosystem schema, and SHA-256 verification.
- **[`CONTRIBUTING.md`](./CONTRIBUTING.md)** — Newcomer onboarding and scoped `good first issue` ideas.
- **[`tests/test_pipeline.py`](./tests/test_pipeline.py)** — Offline regression test suite covering URL normalization, Scorecard `-1`, OSV dedup, coverage triplets, Cargo dev-dep leakage, GUAC order invariance, CHAOSS CAF bot/AI-agent filtering, CI pipeline verifiability, 4-quadrant routing, 10 SQLite queries, 3 SVG charts, and Explorer generation.

---

*AI disclosure: An AI coding assistant helped scaffold code, tests, and documentation structure; all API queries, Cargo/Syft runs, paper checks, and verification runs were executed and checked locally.*
