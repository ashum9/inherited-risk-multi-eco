# Multi-Ecosystem Inherited Supply-Chain Risk Prototype (`Cargo` + `PyPI` + `npm`)

[![CI Offline Replay & Tests](https://github.com/ashum9/inherited-risk-multi-eco/actions/workflows/ci.yml/badge.svg)](https://github.com/ashum9/inherited-risk-multi-eco/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ashum9/inherited-risk-multi-eco/badge)](https://scorecard.dev/viewer/?uri=github.com/ashum9/inherited-risk-multi-eco)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)

**Research question:** *Do open source projects with strong OpenSSF Scorecard scores still inherit risk from weak or vulnerable dependencies — and how do toolchain choices (`deps.dev`, lockfiles, Syft SBOMs, Scorecard `-1`, and OSV aliases) change the answer across ecosystems?*

This independent prototype tests the pipeline and five open design questions for the OpenSSF **BEAR** (**Belonging, Empowerment, Allyship, and Representation**) Winter–Spring 2027 mentorship project.
- **Interactive Fair Support Card & Threshold Explorer (zero-backend HTML):** **[`docs/explorer.html`](./docs/explorer.html)** (open locally or via GitHub Pages `/docs`)
- **1-page visual summary (1 chart + 10-crate ground-truth table + missing-data sweep):** **[`docs/SUMMARY.md`](./docs/SUMMARY.md)**
- **New to supply-chain security or Scorecard?** Start with **[`docs/GUIDE.md`](./docs/GUIDE.md)**

---

## Headline Results (Snapshot `2026-12-07`, Verified Offline)

| Finding | Measured Result | 95% Wilson CI / Detail | Source File |
| :--- | :--- | :--- | :--- |
| **Pilot runtime graph** | `24` roots (`8` Cargo, `8` PyPI, `8` npm) -> `312` unique package versions, `610` edges | `249` Scorecard records, `58` deduplicated OSV records, `8` Syft `v1.57.2` SBOMs | [`data/dataset.json`](./data/dataset.json) |
| **Cargo `deps.dev` errors (`M = 50` crates)** | **`24 / 50` (`48.0%`)** failed (`17` `"no candidates found"`, `7` `HTTP 404`) | CI `[34.8%, 61.5%]`; e.g., `tokio@1.41.0` fails on `bytes/^1.0.0`, `clap@4.5.0` on `snapbox/^0.4.16` (same failure class as [`google/deps.dev#375`](https://github.com/google/deps.dev/issues/375)) | [`data/cargo_audit_50.csv`](./data/cargo_audit_50.csv) |
| **Cargo `deps.dev` dev-dep leakage (`M = 50`)** | **`14 / 26` (`53.8%`)** of `ok` graphs — **`14 / 14` (`100.0%`)** of `ok` crates that declare dev-only deps | CI `[35.5%, 71.2%]` (of ok), `[78.5%, 100.0%]` (of ok w/ dev deps); median **`+15.5`** extra nodes (max `66`, total `380`) | [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) |
| **Runtime-only vs. `deps.dev` all-edges delta (`4` ok Cargo roots)** | OSV exposure flips from **`0 / 4`** roots (runtime) to **`3 / 4`** (`deps.dev`); `<5.0` Scorecard dep instances jump `13x` (`4` -> `52`) | `humantime@2.1.0`: `3` affected packages (`4` raw OSV IDs -> `3` dedup) reached only via dev edges; `pulldown-cmark@0.11.0`: `2` affected packages (`3` IDs) dev-only; `dotenvy@0.15.7`: `1` (`2` dedup) via optional non-default feature | [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) |
| **Syft SBOM completeness (`8` Cargo roots)** | **`100.0%` recall (`0` missed)** on `normal + build` crates (`8/8` match) | `Syft` (`Cargo.lock`) captures `normal + build` (`+6` `build.rs` crates on `reqwest@0.12.5`) plus `1` `type: "file"` entry that must be filtered | [`data/cargo_audit_summary.json`](./data/cargo_audit_summary.json) |
| **Scorecard `-1` (inconclusive) on Cargo** | `Signed-Releases`: **`86 / 87` (`98.9%`)**; `Packaging`: **`85 / 87` (`97.7%`)** | Mirrors Elder et al. (SCORED '25) on Go (`97.8%` `Packaging`); fixed cutoff `7.0` leaves `0/8` Cargo roots | [`data/analysis.json`](./data/analysis.json) |
| **Tree-size confounder** | `<5.0` dep inheritance: `1/14` (`0–5` deps), `4/7` (`6–25`), `3/3` (`26+`) | `popular_critical` averages `6.58` Scorecard vs. `4.38` `long_tail` but pulls `32x` larger trees (`29.5` vs. `0.92` deps) | [`data/analysis.json`](./data/analysis.json) |

---

## Run It (Offline Replay in < 2 Seconds, Zero Third-Party Packages)

Requires only **Python 3.10+** and `make` (zero `pip` installs, zero network calls):

```bash
make verify-manifest   # verifies SHA-256 checksums across data/
make replay            # replays analysis + M=50 Cargo audit; exits non-zero if any of 17 headlines drift
make test              # runs 10 golden & regression tests (dev-edge filter, -1 handling, OSV dedup, negative control)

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
- **GUAC GraphQL ingest is not yet live:** Outputs match GUAC v1 ontology records (`PURL`, `IsDependency`, `CertifyScorecard`, `CertifyVuln`) and real CycloneDX SBOMs; live GUAC ingestion is scheduled for Weeks 1–8.

Full caveats are in **[`docs/LIMITS.md`](./docs/LIMITS.md)**.

---

## Pipeline Architecture (Mapped to BEAR Tools)

```mermaid
flowchart LR
    S["1. Pinned Sample\n24 roots (Cargo/PyPI/npm)\n[Live today]"]
    CS["Criticality Score CSV\n2025-07-25 frozen snapshot\n[Live today]"]
    RES["2. Dependency Resolution\nCargo: Cargo.lock + cargo metadata\nPyPI & npm: deps.dev v3\n[Live today]"]
    SBOM["3. Syft v1.57.2 SBOMs\nCycloneDX JSON (8 Cargo)\n[Live today; PyPI/npm next]"]
    SC["4. OpenSSF Scorecard API\nJSON + text parser\n(-1 kept inconclusive)\n[Live today]"]
    OSV["5. OSV Batch API\nConnected-component alias dedup\n(CVE / RUSTSEC / GHSA / PYSEC)\n[Live today]"]
    GUAC["6. GUAC Graph Ingest\nPURL + IsDependency +\nCertifyScorecard + CertifyVuln\n[Schema live; GraphQL Weeks 1-8]"]
    ANA["7. Analysis & Fair Reporting\nQ1-Q3 tables + Wilson CIs +\nMaintainer Cards\n[Live today]"]

    S --> CS
    S --> RES
    RES --> SBOM
    RES --> SC
    RES --> OSV
    SBOM --> GUAC
    SC --> GUAC
    OSV --> GUAC
    CS --> ANA
    SC --> ANA
    OSV --> ANA
    GUAC -.-> ANA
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
| `Syft` `100%` recall (`8/8` Cargo roots, `+6` build deps on `reqwest`) | `2026-12-07` | `data/sboms/*.cdx.json`, `data/cargo_audit_summary.json` | `make replay` |
| `Signed-Releases` `86/87` `-1`, `Packaging` `85/87` `-1`, `0/8` Cargo roots `>= 7.0` | `2026-12-07` | `data/analysis.json` | `make replay` |
| `118` frozen data file SHA-256 digests | `2026-12-07` | `data/manifest.sha256` | `make verify-manifest` |

---

## Open Decisions for Mentors (Weeks 1–4)

This repo is an exploratory baseline meant for close guidance, not a finished study. Three design choices are deliberately kept open for mentor review:

1. **Decision 1 — Target ecosystems & sampling frame:** Our pilot tests Cargo, PyPI, and npm. For the full study, which ecosystems should be in scope (e.g., adding Go or Maven), and should we stratify by registry downloads + frozen `2025-07-25` Criticality Score deciles? *(Recommended default: 3-stratum sample across Cargo, PyPI, npm, and Go.)*
2. **Decision 2 — Runtime definition (`normal` vs. `normal + build`):** `Syft` on `Cargo.lock` captures `normal + build` (`+6` compile-time crates on `reqwest`), while `cargo metadata` isolates `normal` runtime edges. Should our primary runtime metric include `build` dependencies or report both? *(Recommended default: `normal` primary, `normal + build` side-by-side.)*
3. **Decision 3 — Primary Scorecard threshold & Q3 naming bar:** Fixed aggregate cutoffs (`>= 7.0`) drop all Cargo roots. Should per-check scores (`0..10`, `-1` separated) be the headline metric with a multi-cutoff sensitivity table (`4..8`), and what prior-notice window should we use before publishing any named Q3 support list? *(Recommended default: per-check primary + sensitivity table + 2-week maintainer notice per [`docs/REPORTING_PRINCIPLES.md`](./docs/REPORTING_PRINCIPLES.md).)*

---

## Documentation & Tests

- **[`docs/GUIDE.md`](./docs/GUIDE.md)** — Plain-English user guide, glossary, and 10-minute quickstart.
- **[`docs/METHOD.md`](./docs/METHOD.md)** — Detailed methodology, M=50 Cargo audit, SBOM completeness, and answers to all 5 open design questions.
- **[`docs/REPORTING_PRINCIPLES.md`](./docs/REPORTING_PRINCIPLES.md)** — Fair reporting policy without shaming maintainers, help-needed table, and coverage note.
- **[`docs/sample_cards/`](./docs/sample_cards/)** — Three 1-minute plain-English "What You Inherit" maintainer cards (`tokio`, `requests`, `express`).
- **[`docs/RELATED.md`](./docs/RELATED.md)** — Literature map (Zahan et al., Elder et al. SCORED '25, Latendresse et al., Zerouali et al.).
- **[`docs/LIMITS.md`](./docs/LIMITS.md)** — Explicit study boundaries and known biases.
- **[`DATA.md`](./DATA.md)** — Data card, common cross-ecosystem schema, and SHA-256 verification.
- **[`CONTRIBUTING.md`](./CONTRIBUTING.md)** — Newcomer onboarding and 5 scoped `good first issue` ideas.
- **[`tests/test_pipeline.py`](./tests/test_pipeline.py)** — 9 offline methodology tests (URL normalization, JSON & text Scorecard `-1` preservation, OSV alias deduplication, coverage triplet invariant, `--max-depth 1` filter, zero-dep negative control, Cargo dev-dep leakage & Option (b) filter, Wilson CI & Gini).

---

*AI disclosure: An AI coding assistant helped scaffold code, tests, and documentation structure; all API queries, Cargo/Syft runs, paper checks, and verification runs were executed and checked locally.*
