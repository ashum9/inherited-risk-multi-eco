# BEAR Cross-Tool Truth Matrix (4 Ecosystems · 32 Roots · 6 Verified Toolchain Distortions)

Every number below is **executed offline** from real lockfiles, **`32` real `Syft v1.57.2` CycloneDX SBOMs** (`8` Cargo, `8` PyPI, `8` npm, `8` Go), `M = 50` Cargo crates, `govulncheck@v1.11.0`, and our live SQLite warehouse (`data/bear_warehouse.sqlite` + `sql/bear_queries.sql`).

## 1. Six Verified Toolchain Failure Classes & Concrete Fixes

| Layer | Bug / Distortion Class | Measured Impact in Our Data | Concrete Fix / Upstream Artifact |
| :--- | :--- | :--- | :--- |
| **1. `deps.dev` Graph API** | Cargo resolution errors + `[dev-dependencies]` leakage + Dec 14 graph freeze (`google/deps.dev#427`) | **`24/50` (`48.0%`)** errors; **`14/14` (`100%`)** dev leakage (`+380` test nodes); flips OSV `0/4 -> 3/4` | Native lockfiles (`Cargo.lock`, `uv.lock`, `package-lock.json --omit=dev`, `go.mod`) + `Syft` (`32/32` SBOMs) |
| **2. `anchore/syft` (`v1.57.2`)** | `package-lock.json` v2/v3 drops `node_modules/` path scoping and emits phantom cross-version direct edges (explains `express@5.1.0` `28 vs 27` & `fastify@5.3.2` `16 vs 15`) + `+1` `type: "file"` lockfile artifact (`32/32`) | Eliminated **`4`** phantom edges on `express@5.1.0` (`28 -> 27` direct) and **`6`** on `fastify@5.3.2` (`16 -> 15` direct) | **Upstream PR [`anchore/syft#5706`](https://github.com/anchore/syft/pull/5706)** in `syft/pkg/cataloger/javascript/parse_package_lock.go` (`TestParsePackageLockV3ScopedMultiVersionDependencies`, `go test` PASS) |
| **3. `GUAC` CycloneDX Ingest (`wg-bear#56`)** | Single-pass ordered dependency walker drops indirect links whenever a transitive `ref` appears before its parent (natural in alphabetically sorted Syft SBOMs!) | Drops **`69.2%`** of indirect edges (`594 -> 183`) on **Syft's default order** (`10/11` multi-hop SBOMs) and **`77.9%`** reversed (`-> 131`) | Two-pass adjacency-indexed BFS (`parse_cyclonedx_graph_two_pass`): **`100%`** order-invariant across all `32/32` SBOMs (supports `guacsec/guac#3361`) |
| **4. OpenSSF Scorecard `-1` (`wg-bear#60`)** | Automated heuristics return `-1` (`N/A` / inconclusive) for `Packaging` & `Signed-Releases` across Cargo (`97.7%`/`98.9%`) and Go (`96.1%`/`96.1%`) | Fixed `>= 7.0` cutoff drops **`8/8` Cargo roots (`0/8`)**; naive `-1 -> 0` coercion corrupts Q1 | Preserve `-1` separately + report `[optimistic floor, missing-data ceiling]` + **upstream PR [`ossf/scorecard#5548`](https://github.com/ossf/scorecard/pull/5548)** (`22/22` CI green) |
| **5. OSV Presence vs. Call Reachability (`Go`)** | Version-matched OSV advisories in transitive modules are often never invoked by the root's call graph | Across `8` pinned Go roots (`84` modules): **`101`** third-party dep advisories present, only **`13` (`12.9%`)** symbol-reachable via `govulncheck@v1.11.0` | Separate `osv_present` vs `govulncheck_reachable` + `?go-get=1` vanity repo mapping (`25/30` vanity Go modules resolved to GitHub) |
| **6. Q3 Version Splits & Owner Clustering (`wg-bear#38`, `#45`)** | Grouping solely by `PkgVersion` hides shared packages with version splits; dropping unscored repos hides owner clusters (`ljharb`, `pallets`, `wasm-bindgen`) | SQL warehouse tracks `roots_depending` at `PkgName` + `COUNT(DISTINCT version)` alongside pinned-version OSV | Executed live in `sql/bear_queries.sql` (`q3_shared_packages_and_version_splits`) |

## 2. Live Upstream `anchore/syft` Patch Proof (`package-lock.json` v2/v3 Scoped Resolution)

| npm Package | `npm` Direct Ground Truth | Upstream `syft v1.57.2` Direct (Total Edges) | Patched `syft` Direct (Total Edges) | Phantom Edges Eliminated | Duplicate Direct Names Fixed |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `express@5.1.0` | `27` | `28` (`128`) | **`27`** (`124`) | **`-4`** | `content-type` (x2) |
| `fastify@5.3.2` | `15` | `16` (`73`) | **`15`** (`67`) | **`-6`** | `fast-json-stringify` (x2) |
| `axios@1.13.2` | `3` | `3` (`35`) | **`3`** (`35`) | **`-0`** | None |
| `express@4.21.1` | `31` | `32` (`132`) | **`31`** (`126`) | **`-6`** | `encodeurl` (x2) |
| `axios@1.7.7` | `3` | `3` (`35`) | **`3`** (`35`) | **`-0`** | None |

## 3. Executed SQL Warehouse Results (`data/bear_warehouse.sqlite` · 4 Ecosystems · 32 Roots)

### Coverage by Ecosystem (`coverage_by_ecosystem`)

| Ecosystem | Observed Unique Packages | Mapped to GitHub | Scored by Scorecard | Coverage % |
| :--- | :---: | :---: | :---: | :---: |
| `CARGO` | `198` | `197` | `161` | **`81.3%`** |
| `GO` | `84` | `79` | `76` | **`90.5%`** |
| `NPM` | `86` | `85` | `68` | **`79.1%`** |
| `PYPI` | `28` | `28` | `20` | **`71.4%`** |

### Q2 Depth & Missing-Data Bounds at Cutoff `>= 5.0` (`q2_depth_and_missing_bounds_cutoff_5`)

| Ecosystem | Qualified Roots (`>= 5.0`) | Depth-1 Low (`< 5.0`) | Full Tree Floor (`< 5.0`) | Full Tree Ceiling (`< 5.0` or Unscored) | Full Tree Public OSV |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `CARGO` | `5` | `2` | `4` | `5` | `1` |
| `GO` | `6` | `0` | `6` | `6` | `5` |
| `NPM` | `4` | `2` | `2` | `2` | `1` |
| `PYPI` | `4` | `1` | `1` | `3` | `0` |

### Go `govulncheck@v1.11.0` Symbol Reachability & `go.mod` vs. `Syft` (`go_reachability_summary`)

| Go Root Module | `go list -m` Deps | `Syft` (`go.mod`) Libs | Third-Party Dep Advisories Present | Symbol-Reachable (`govulncheck`) | Reachable % |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `github.com/gin-gonic/gin@v1.9.1` | `38` | `25` | `49` | **`5`** | `10.2%` |
| `golang.org/x/crypto@v0.21.0` | `4` | `1` | `21` | **`0`** | `0.0%` |
| `golang.org/x/net@v0.23.0` | `4` | `1` | `20` | **`0`** | `0.0%` |
| `github.com/prometheus/client_golang@v1.18.0` | `32` | `9` | `6` | **`4`** | `66.7%` |
| `github.com/gorilla/mux@v1.8.1` | `0` | `1` | `4` | **`4`** | `100.0%` |
| `github.com/sirupsen/logrus@v1.9.3` | `7` | `2` | `1` | **`0`** | `0.0%` |
| `github.com/spf13/cobra@v1.8.0` | `6` | `3` | `0` | **`0`** | `0.0%` |
| `gopkg.in/yaml.v3@v3.0.1` | `1` | `1` | `0` | **`0`** | `0.0%` |

### Top Shared Packages & Version Splits Across 4 Ecosystems (`q3_shared_packages_and_version_splits`)

| Ecosystem | Package (`PkgName`) | Roots Depending | Distinct Versions (`#45` Split) | Min Scorecard | Max OSV (Any Ver) | Min OSV (Any Ver) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `GO` | `golang.org/x/sys` | `5` | `4` | `5.5` | `1` | `1` |
| `GO` | `gopkg.in/check.v1` | `5` | `2` | `unscored` | `0` | `0` |
| `GO` | `golang.org/x/text` | `4` | `3` | `4.4` | `2` | `2` |
| `CARGO` | `windows-link` | `4` | `2` | `5.0` | `0` | `0` |
| `CARGO` | `memchr` | `4` | `1` | `unscored` | `0` | `0` |
| `CARGO` | `windows-sys` | `3` | `4` | `5.0` | `0` | `0` |
| `GO` | `golang.org/x/net` | `3` | `3` | `5.5` | `30` | `25` |
| `CARGO` | `serde_derive` | `3` | `2` | `5.2` | `0` | `0` |
| `CARGO` | `syn` | `3` | `2` | `5.8` | `0` | `0` |
| `GO` | `golang.org/x/term` | `3` | `2` | `3.8` | `0` | `0` |
| `GO` | `gopkg.in/yaml.v3` | `3` | `2` | `unscored` | `2` | `0` |
| `CARGO` | `libc` | `3` | `1` | `7.7` | `0` | `0` |
| `CARGO` | `pin-project-lite` | `3` | `1` | `7.3` | `0` | `0` |
| `CARGO` | `proc-macro2` | `3` | `1` | `5.1` | `0` | `0` |
| `CARGO` | `quote` | `3` | `1` | `4.3` | `0` | `0` |
