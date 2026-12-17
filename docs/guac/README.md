# Live GUAC v1.1.0 Multi-Ecosystem Audit & CycloneDX Order-Invariance Check

All **32 pinned roots** (`8` Cargo, `8` PyPI, `8` npm, `8` Go) have real `Syft v1.57.2` CycloneDX SBOMs under [`data/sboms/`](../../data/sboms/), and were **ingested live into a real `GUAC v1.1.0` (`guacgql` + `guacone`) server** with `--add-vuln-on-ingest --add-depsdev-on-ingest` (committed output: [`data/guac_live_v1_1_0_audit.json`](../../data/guac_live_v1_1_0_audit.json)).

## 1. Live `GUAC v1.1.0` Execution Results (`2026-12-17` · 32 SBOMs · 4 Ecosystems)

Running `PYTHONPATH=src python3 -m inherited_risk.guac_live` against `github.com/guacsec/guac@v1.1.0` (`keyvalue` in-memory `memmap` backend, `19.6s` total ingestion) exposed **five concrete live ingestion bugs** across Cargo, PyPI, npm, and Go:

| Finding | Measured Live Inside `GUAC v1.1.0` | Impact on BEAR Measurements |
| :--- | :--- | :--- |
| **1. Silent `exit 0` on CycloneDX 1.7** | `Syft v1.57.2` defaults to CycloneDX `1.7`; `guacone v1.1.0` failed **`0 of 1`** across all `4/4` tested ecosystems (`0` `HasSBOM` nodes created) while still exiting with **`returncode = 0`**! | CI pipelines that don't pin CycloneDX `1.6` or verify GraphQL `HasSBOM` counts silently ingest an empty graph. |
| **2. `INDIRECT` Edges Lost (`guac#3361` / `#116`)** | After pinning to CycloneDX `1.6`: **`32/32` `HasSBOM`** ingested -> **`1,230` `IsDependency` edges**: **`740` `DIRECT`**, **`0` `INDIRECT`**, and **`490` `UNKNOWN`** (and `0` Go `IsDependency` edges from `syft file:go.mod`). | Released `v1.1.0` loses transitive depth classification (`0` `INDIRECT` across all 4 ecosystems) and requires `guacsec/guac#3361` + native `go list -m` graph fallback. |
| **3. `100%` Stale Scorecards (`2026-08-24`)** | `--add-depsdev-on-ingest` populated **`205` `CertifyScorecard`** repos — **every single one (`205/205`)** had `timeScanned = 2026-08-24` (`~3.5` months stale!). | Matches our independent `deps.dev` audit (`98`-day median lag flipping **`17/236`** repos across `< 5.0`). Live `api.scorecard.dev` reconciliation is mandatory. |
| **4. Legacy `git://` Drops (`guac#3362`)** | **`13`** live `depsdevclient` `git://` scheme errors logged during ingestion + **`11`** Go packages mapped to `go.googlesource.com` (zero Scorecards). | Drops `HasSourceAt` and `CertifyScorecard` for legacy npm packages and vanity Go modules unless normalized. |
| **5. Cargo `/tree/` Monorepo Namespace Split** | Live `HasSourceAt` created broken monorepo subpath namespaces: `github.com/wasm-bindgen/wasm-bindgen/tree/master/crates` (`5`), `.../tree/main/crates` (`1`), and `github.com/Frommi/miniz_oxide/tree/master` (`1`). | Splits Cargo workspace crates away from their real GitHub repository's Scorecard record inside GUAC! |

### Live GraphQL Entity Totals (`data/guac_live_v1_1_0_audit.json`)
- **`HasSBOM`:** `32` (`8` Cargo, `8` PyPI, `8` npm, `8` Go)
- **`packages` versions:** `cargo: 203`, `npm: 84`, `golang: 42`, `pypi: 30`, `guac: 37`
- **`IsDependency`:** `1,230` (`cargo: 515 DIRECT`, `npm: 173 DIRECT`, `pypi: 44 DIRECT`, `guac: 8 DIRECT / 490 UNKNOWN`)
- **`HasSourceAt`:** `395` (`cargo: 237`, `npm: 83`, `golang: 40`, `pypi: 35`)
- **`scorecards` (`CertifyScorecard`):** `205` unique repos (`100%` dated `2026-08-24`)
- **`CertifyVuln` (`--add-vuln-on-ingest`):** `215` edges (`148` unique advisory IDs: `golang: 144`, `npm: 42`, `pypi: 24`, `cargo: 5`)

## 2. Offline CycloneDX Order-Invariance Check (No GUAC Binary Required)

```bash
PYTHONPATH=src python3 -m inherited_risk.cli sbom-audit
```

- **Single-pass ordered walker (Syft default alphabetical order):** loses **`69.2%`** of indirect edges (`594 -> 183`, hitting `10/11` multi-hop SBOMs).
- **Single-pass ordered walker (reversed):** loses **`77.9%`** (`594 -> 131`).
- **Two-pass adjacency-indexed BFS (`parse_cyclonedx_graph_two_pass`):** recovers **`594/594` (`100.0%`)** identically in both orders across all `24/24` SBOMs.

## 3. Re-Run Live GUAC v1.1.0 Locally

```bash
# Install native guacgql + guacone v1.1.0
GOBIN=/tmp/guac-v1.1.0 go install github.com/guacsec/guac/cmd/guacgql@v1.1.0
GOBIN=/tmp/guac-v1.1.0 go install github.com/guacsec/guac/cmd/guacone@v1.1.0

# Execute automated CycloneDX 1.7 vs 1.6 test + 32-SBOM live ingestion + GraphQL audit
PYTHONPATH=src python3 -m inherited_risk.guac_live
```
