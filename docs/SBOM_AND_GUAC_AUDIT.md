# Multi-Ecosystem Lockfile + Syft SBOM Parity & GUAC Order-Invariance Audit

Generated offline from all **24 real `Syft v1.57.2` CycloneDX JSON SBOMs** in `data/sboms/` (8 `Cargo.lock`, 8 PyPI `uv.lock`, 8 npm `package-lock.json --omit=dev`).

## 1. Headline Findings (Post-Dec 14 `deps.dev#427` Readiness + `guacsec/guac#3361` Check)

- **3-ecosystem lockfile + Syft coverage:** **`24 / 24` roots** have real CycloneDX v1.7 SBOMs requiring zero `deps.dev` transitive graph API calls.
- **`type: "file"` lockfile artifact across all ecosystems:** **`24 / 24` (`100.0%`)** of `Syft` lockfile SBOMs emit `1` `type: "file"` component representing the lockfile itself (`Cargo.lock`, `uv.lock`, `package-lock.json`); pipelines must filter strictly to `type == "library"`.
- **CycloneDX `dependencies[]` array-order sensitivity (`guacsec/guac#3361` class check):** Across the **`11`** SBOMs that contain indirect dependencies (**`594`** canonical indirect edges):
  - A naive single-pass ordered parser drops indirect edges on **`10 / 11`** SBOMs **even on Syft's default alphabetical output**, losing **`69.2%`** of indirect edges (`594` -> `183` — e.g., `tokio@1.41.0`: `10 -> 0`, `httpx@0.27.2`: `6 -> 0`).
  - Reversing `dependencies[]` drops edges on **`10 / 11`** SBOMs, losing **`77.9%`** (`594` -> `131`).
  - Our two-pass adjacency-indexed BFS parser (`parse_cyclonedx_graph_two_pass`) is **100% order-invariant** (`forward == reversed` on **`24 / 24`** SBOMs).
- **GUAC cross-root shared dependencies:** **`65`** unique packages appear across `>= 2` roots in the canonical `IsDependency` graph.

## 2. Ecosystem Summary Table

| Ecosystem | Lockfile + Syft SBOMs | `100%` Dataset Recall | `type: file` Artifact | Multi-Hop SBOMs | Canonical Indirect Edges | Single-Pass Natural (Syft Default) | Single-Pass Reversed | Two-Pass Invariant |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `CARGO` | `8/8` | `8/8` | `8/8` | `6` | `445` | `124` | `109` | PASS |
| `PYPI` | `8/8` | `8/8` | `8/8` | `3` | `19` | `8` | `5` | PASS |
| `NPM` | `8/8` | `6/8` | `8/8` | `2` | `130` | `51` | `17` | PASS |

## 3. Per-Root SBOM Parity & Order-Invariance Breakdown (`24` Roots)

| Root (`Ecosystem`) | Dataset Unique Dep Names | Syft Library Deps | Dataset Recall | Canonical Indirect Edges | Single-Pass (Natural) | Single-Pass (Reversed) | Two-Pass Invariant | Notable Delta |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `tokio@1.41.0` (`CARGO`) | `12` | `12` | `100.0%` | `10` | `0` | `8` | PASS | Exact match |
| `reqwest@0.12.5` (`CARGO`) | `139` | `159` | `100.0%` | `309` | `46` | `84` | PASS | +6 in Syft: cc, find-msvc-tools, pkg-config (+3 more) |
| `axum@0.7.5` (`CARGO`) | `54` | `54` | `100.0%` | `100` | `68` | `16` | PASS | Exact match |
| `clap@4.5.0` (`CARGO`) | `14` | `14` | `100.0%` | `17` | `4` | `0` | PASS | Exact match |
| `serde@1.0.200` (`CARGO`) | `5` | `5` | `100.0%` | `8` | `6` | `0` | PASS | Exact match |
| `humantime@2.1.0` (`CARGO`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `dotenvy@0.15.7` (`CARGO`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `pulldown-cmark@0.11.0` (`CARGO`) | `6` | `6` | `100.0%` | `1` | `0` | `1` | PASS | Exact match |
| `requests@2.32.3` (`PYPI`) | `4` | `4` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `flask@3.1.0` (`PYPI`) | `6` | `6` | `100.0%` | `2` | `2` | `0` | PASS | Exact match |
| `fastapi@0.115.0` (`PYPI`) | `8` | `9` | `100.0%` | `11` | `6` | `0` | PASS | +1 in Syft: exceptiongroup |
| `httpx@0.27.2` (`PYPI`) | `7` | `8` | `100.0%` | `6` | `0` | `5` | PASS | +1 in Syft: exceptiongroup |
| `python-dotenv@1.0.1` (`PYPI`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `toml@0.10.2` (`PYPI`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `schedule@1.2.2` (`PYPI`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `validators@0.34.0` (`PYPI`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `express@4.21.1` (`NPM`) | `69` | `68` | `95.7%` | `99` | `44` | `17` | PASS | -3 semver drift: async-function, async-generator-function, generator-function |
| `axios@1.7.7` (`NPM`) | `25` | `22` | `88.0%` | `31` | `7` | `0` | PASS | -3 semver drift: async-function, async-generator-function, generator-function |
| `commander@12.1.0` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `chalk@5.3.0` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `dotenv@16.4.5` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `kleur@4.1.5` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `ms@2.1.3` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |
| `slugify@1.6.6` (`NPM`) | `0` | `0` | `100.0%` | `0` | `0` | `0` | PASS | Exact match |

### Why Small Deltas Occur Between `deps.dev` and Fresh Lockfiles
- **Cargo (`reqwest@0.12.5`):** `Cargo.lock` + `Syft` includes `+6` compile-time `build.rs` crates (`cc`, `find-msvc-tools`, `pkg-config`, `rustversion`, `shlex`, `vcpkg`) alongside `normal` runtime dependencies.
- **PyPI (`fastapi@0.115.0`, `httpx@0.27.2`):** `uv.lock` resolves universal cross-Python markers (`requires-python >= 3.10`), preserving `exceptiongroup` for Python 3.10 runtimes where `deps.dev` resolved only Python 3.11+.
- **npm (`express@4.21.1`, `axios@1.7.7`):** Floating transitive semver drift between `deps.dev` (`get-intrinsic@1.3.1`, which pulled `async-function`, `async-generator-function`, `generator-function`) and live `npm install --package-lock-only --omit=dev` (`get-intrinsic@1.3.0`) illustrates why pinned lockfiles + snapshot timestamps are mandatory for reproducible BEAR runs.
