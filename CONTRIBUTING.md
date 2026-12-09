# Contributing

Contributions, bug reports, and methodological critiques are welcome — especially from first-time open source contributors and security newcomers.

Please read the [Code of Conduct](./CODE_OF_CONDUCT.md) and our [Fair Reporting Principles](./docs/REPORTING_PRINCIPLES.md) before opening a PR.

---

## Local Setup (Under 2 Minutes)

No third-party `pip` packages are needed (pure Python 3.10+ standard library):

```bash
git clone https://github.com/ashum9/inherited-risk-multi-eco.git
cd inherited-risk-multi-eco
make test
make replay
make verify-manifest
```

All commits should include a Developer Certificate of Origin sign-off (`git commit -s`).

---

## Good First Issues (Ready for New Contributors)

Each item below is scoped for a small, verifiable PR with a clear acceptance check:

1. **Extend lockfile + Syft SBOM resolution to Go (`go.sum`) and Maven (`pom.xml`)**
   - *Why:* Cargo (`Cargo.lock`), PyPI (`uv.lock`), and npm (`package-lock.json --omit=dev`) are now live in `src/inherited_risk/sbom_audit.py` (`24/24` SBOMs under `data/sboms/`), surviving the Dec 14 `deps.dev` cutoff (`google/deps.dev#427`). Extending to Go and Maven widens ecosystem coverage.
   - *Acceptance check:* Generate CycloneDX SBOMs for 5+ pinned Go or Maven roots, run `make sbom-audit`, and verify `two_pass_order_invariant == True` and `type: "file"` filtering.

2. **Add an automated live GUAC CI job (`guacgql` + `guacone`)**
   - *Why:* `docs/guac/shared_dependencies.graphql` and offline order-invariance tests (`guacsec/guac#3361` guard) ship today; wiring a live `guacone collect files data/sboms/` integration job validates end-to-end GraphQL ingestion on every PR.
   - *Acceptance check:* GitHub Actions job ingests all 24 `data/sboms/*.cdx.json` files and verifies `cargo:memchr` and `cargo:windows-link` appear with `>= 4` inbound roots.

3. **Add npm optional-dependency vs. `deps.dev` version-drift diff helper**
   - *Why:* Our audit detected floating semver drift on `express@4.21.1` and `axios@1.7.7` (`get-intrinsic@1.3.1` vs `1.3.0`).
   - *Acceptance check:* Add a `--diff-versions` mode to `sbom-audit` reporting exact version-range drift between `dataset.json` and freshly resolved lockfiles.

4. **Plot SVG charts from `data/analysis.json` (zero-dependency SVG or matplotlib optional script)**
   - *Why:* Visual depth curves (Q2) and Scorecard check-coverage heatmaps (Q1) make findings accessible to non-specialists.
   - *Acceptance check:* Script reads `data/analysis.json` offline and writes deterministic SVG charts for the cumulative depth curve and cutoff sensitivity table.

5. **Expand the glossary and plain-English examples in `docs/GUIDE.md`**
   - *Why:* Documentation accessibility is a core goal of the BEAR working group.
   - *Acceptance check:* Have a reader unfamiliar with Scorecard or SBOMs follow `docs/GUIDE.md` end-to-end and fix any unclear step or undefined acronym.
