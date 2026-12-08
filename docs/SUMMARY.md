# One-Page Summary: Why Dependency Graph Provenance Changes Inherited Risk

**Plain-English takeaway:** When we measure whether a well-scored open source project inherits risk from its dependencies, the answer depends heavily on **how the dependency tree is built**. Across **50 sampled Rust (`Cargo`) crates**, Google's `deps.dev` API failed with errors on **`24 / 50` (`48.0%`)** — and on the `26` crates where it returned a tree, it expanded test-only `[dev-dependencies]` on **`14 / 14` (`100.0%`)** of crates that declared them (median **`+15.5` extra packages**, max `66`).

On our pilot roots where `deps.dev` returned a tree, switching from `deps.dev` to true runtime lockfiles flips public **OSV vulnerability exposure from `3 / 4` projects down to `0 / 4`** and reduces `< 5.0` OpenSSF Scorecard dependency hits **13x (`52` down to `4`)**.

![Cargo deps.dev vs runtime dependency counts](./charts/cargo_runtime_vs_depsdev.svg)

## 10-Crate Ground-Truth Comparison (`2026-12-07`)

| Crate | `deps.dev` Tree | Drop Root Dev Edges | `cargo tree --edges normal` (Host) | `cargo metadata` (`normal`, All Targets) | `Cargo.lock` (`normal + build`) | `Syft v1.57.2` SBOM Libraries |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `tokio@1.41.0` | `error` (bytes/^1.0.0) | — | **1** | 12 | 12 | 12 |
| `reqwest@0.12.5` | `error` (bytes/^1.0) | — | **99** | 153 | 159 | 159 |
| `axum@0.7.5` | `error` (bytes/^1.0) | — | **50** | 54 | 54 | 54 |
| `clap@4.5.0` | `error` (snapbox/^0.4.16) | — | **10** | 14 | 14 | 14 |
| `serde@1.0.200` | 5 | 5 | **0** | 5 | 5 | 5 |
| `humantime@2.1.0` | 56 | 0 | **0** | 0 | 0 | 0 |
| `dotenvy@0.15.7` | 29 | 19 | **0** | 0 | 0 | 0 |
| `pulldown-cmark@0.11.0` | 72 | 11 | **6** | 6 | 6 | 6 |
| `proc-macro2@1.0.107` | 15 | 1 | **1** | 1 | 1 | 1 |
| `ring@0.17.14` | 59 | 18 | **4** | 15 | 18 | 18 |

**Where the tools differ (answering BEAR's Depth & Missing-Data questions):**
- **`cargo tree --edges normal` vs. `cargo metadata`:** `cargo tree` filters to the current host OS/arch by default, whereas `cargo metadata` (without `--filter-platform`) and `Cargo.lock` include cross-platform target branches (e.g., Windows/WASI bindings).
- **`Cargo.lock` vs. `Syft` CycloneDX SBOM:** Match **100% (`10/10`)** once Syft's `1` `type: "file"` lockfile entry is excluded; both capture `normal + build` (`+6` `build.rs` crates on `reqwest@0.12.5`, `+13` on `ring@0.17.14`).
- **Fair reporting rule:** Never attribute test-only advisories or inconclusive (`-1`) Scorecard checks to maintainers as security failures. See [`REPORTING_PRINCIPLES.md`](./REPORTING_PRINCIPLES.md).

## Threshold Sweep With Explicit Missing-Data Bounds (`Scorecard >= 5.0`, Runtime Trees)

Unlike analyses that silently count unscored dependencies as safe (optimistic floor only), we show both `[naive_floor, missing_data_ceiling]`. Note: using a higher `>= 7.0` cutoff drops all `8/8` Cargo roots (`tokio` `6.7`, `clap` `6.6`).

| Weak Dependency Definition | Multi-Eco Floor (`n=13`, unknown=safe) | Multi-Eco Ceiling (unknown=unverified) | Cargo-Only Floor -> Ceiling (`n=5` roots `>= 5.0`) |
| :--- | :---: | :---: | :---: |
| `Overall score < 6.0` | `9/13` (`69.2%`) | `10/13` (`76.9%`) | `5/5` (`100%`) -> `5/5` (`100%`) |
| `Code-Review check < 3` | `8/13` (`61.5%`) | `10/13` (`76.9%`) | `5/5` (`100%`) -> `5/5` (`100%`) |
| `Maintained check < 3` | `7/13` (`53.8%`) | `9/13` (`69.2%`) | `3/5` (`60%`) -> `4/5` (`80%`) |
| `Overall score < 5.0` | `7/13` (`53.8%`) | `10/13` (`76.9%`) | `4/5` (`80%`) -> `5/5` (`100%`) |
| `Overall score < 4.0` | `5/13` (`38.5%`) | `9/13` (`69.2%`) | `3/5` (`60%`) -> `4/5` (`80%`) |
| `Known public OSV vuln` | `2/13` (`15.4%`) | `2/13` (`15.4%`) | `1/5` (`20%`) -> `1/5` (`20%`) |
