# Known Limitations (What This Study Cannot Say)

Every number in this repository comes from live runs on `2026-12-07`, but a pilot study cannot support ecosystem-wide generalizations. Below are the explicit boundaries of what this dataset can and cannot claim.

1. **Small, hand-picked pilot sample ($n = 24$ roots):**
   - The 24 roots (8 Cargo, 8 PyPI, 8 npm) were chosen to stress-test the toolchain across popular frameworks and small utilities — not drawn randomly from full registries.
   - Even within our pilot strata, `serde@1.0.200` was placed in the `long_tail` group because of its small runtime tree (`5` deps), even though `serde` is one of the most popular crates in Rust. Wilson 95% confidence intervals are correspondingly wide (for example, `3/8` = `37.5%`, 95% CI `[13.7%, 69.4%]`). In the full study, strata must be assigned strictly by registry downloads/dependents or Criticality Score deciles.

2. **Closure-based Cargo audit sample ($M = 50$ crates):**
   - Our `M = 50` Cargo dev-dependency audit covers the 8 Cargo roots plus 42 evenly spaced unique crates from their alphabetically sorted runtime closure (`179` unique crate names). It is a deterministic closure sample, not a uniform random sample of all of crates.io.

3. **Scorecard measures automated GitHub heuristics, not true security:**
   - OpenSSF Scorecard detects public repository signals (such as workflow YAML files and `SECURITY.md`). A high score does not guarantee zero vulnerabilities, and a low score does not prove a package is unsafe or poorly maintained.
   - As both Zahan et al. (ICSE-SEIP 2023) and Elder et al. (SCORED '25) observed, projects with stronger detection practices (`Fuzzing`, `Code-Review`, `Security-Policy`) often *discover and report more* public advisories.

4. **Weekly public Scorecard API gaps:**
   - `api.scorecard.dev` scans default GitHub branches weekly (not exact release tags), omits three checks (`CI-Tests`, `Contributors`, `Dependency-Update-Tool`), and cannot score non-GitHub repositories (`1/86` npm nodes in our pilot).
   - Missing Scorecard results are not missing at random: `11/17` unscored npm nodes sit under `ljharb`, `13/36` unscored Cargo nodes sit under `wasm-bindgen` (`7`) and `rustls` (`6`), and `3/8` unscored PyPI nodes sit under `pallets`.

5. **Single lockfile resolution per Cargo root:**
   - `cargo generate-lockfile` resolves one valid dependency tree under default features on `2026-12-07`. Applications enabling non-default Cargo features (such as `dotenvy`'s `"cli"` feature) or pinning older lockfiles will observe different trees.

6. **Monorepo granularity:**
   - Multiple crates or packages hosted in one GitHub monorepo (e.g., `tokio-rs/tokio`, `serde-rs/serde`, `wasm-bindgen`) share one repository Scorecard score.

7. **Frozen Criticality Score snapshot age:**
   - OpenSSF Criticality Score's GCP/BigQuery hosting ended on **Aug 29, 2026** (`ossf/criticality_score#833`). Our join uses the frozen `20250725_all.csv.gz` CSV (`22/24` roots matched; `humantime` and `dotenv` absent), which is ~16 months old and misses newer or migrated repositories.

8. **Public OSV advisories only, without reachability analysis:**
   - We count only advisories already published in `osv.dev`. Having an OSV record in a transitive dependency does not prove the vulnerable function is reachable or exploitable in the root project (for example, `express@4.21.1` is an older pinned patch whose advisories in `qs`/`body-parser` may be fixed in newer releases).

9. **GUAC ingestion is schema-aligned, not yet live-queried:**
   - Our outputs emit GUAC-v1-compatible PURLs (`312`), `IsDependency` edges (`610`), `CertifyScorecard` (`249`), and `CertifyVuln` (`58`) records alongside real CycloneDX SBOMs (`data/sboms/`), but full local GUAC GraphQL ingestion is planned for Weeks 1–8 rather than claimed as completed here.
