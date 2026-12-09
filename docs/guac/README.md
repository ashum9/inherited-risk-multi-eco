# Local GUAC Quickstart & CycloneDX Order-Invariance Check

All **24 pinned pilot roots** (`8` Cargo, `8` PyPI, `8` npm) have real `Syft v1.57.2` CycloneDX v1.7 SBOMs under [`data/sboms/`](../../data/sboms/).

## 1. Offline Order-Invariance Check (No Docker / GUAC Required)

Before ingesting CycloneDX SBOMs into GUAC (see [`guacsec/guac#3361`](https://github.com/guacsec/guac/pull/3361)), verify that `dependencies[]` array ordering does not silently drop transitive links:

```bash
PYTHONPATH=src python3 -m inherited_risk.cli sbom-audit
```

On our 24 real `Syft v1.57.2` SBOMs:
- **Single-pass ordered walker (natural Syft alphabetical order):** loses **`69.2%`** of indirect edges (`594 -> 183`, affecting `10/11` multi-hop SBOMs — e.g., `tokio@1.41.0` drops `10 -> 0`, `httpx@0.27.2` drops `6 -> 0`).
- **Single-pass ordered walker (reversed `dependencies[]`):** loses **`77.9%`** of indirect edges (`594 -> 131`, affecting `10/11` multi-hop SBOMs).
- **Two-pass adjacency-indexed BFS (`parse_cyclonedx_graph_two_pass`):** recovers **`594 / 594` (`100.0%`)** identically in both forward and reversed orders across all `24 / 24` SBOMs.

## 2. Live Local GUAC Ingest & Shared-Dependency Query

With a local GUAC stack running (using a GUAC build that includes the `dependencies[]` order-invariance fix from `guacsec/guac#3361`):

```bash
# 1. Start local GUAC GraphQL server + in-memory backend (from a guacsec/guac checkout or release binary)
guacgql --gql-backend=keyvalue --gql-addr=localhost:8080

# 2. Ingest all 24 real Syft CycloneDX SBOMs (Cargo + PyPI + npm)
guacone collect files data/sboms/

# 3. Query IsDependency edges for Cargo, PyPI, or npm
curl -s http://localhost:8080/query \
  -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json; print(json.dumps({"query": open("docs/guac/shared_dependencies.graphql").read(), "variables": {"pkgType": "cargo"}}))')" \
  | python3 -m json.tool | head -n 40
```

Expected cross-root shared dependencies (`>= 2` roots) match `data/sbom_audit_summary.json` (`guac_top_shared_packages`), led by `cargo:memchr` (`4` roots), `cargo:windows-link` (`4` roots), `cargo:libc` (`3` roots), and `pypi:idna` (`3` roots).
