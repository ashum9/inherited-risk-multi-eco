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

1. **Add PyPI lockfile + Syft SBOM resolution (`uv pip compile` or `pip-compile`)**
   - *Why:* `deps.dev` stops generating transitive graphs for newly published PyPI versions on Dec 14, 2026 (`google/deps.dev#427`).
   - *Acceptance check:* Generate CycloneDX SBOMs for all 8 PyPI roots in `seeds/seed.csv` and compare component counts against `data/dataset.json` in an SBOM completeness table.

2. **Add npm lockfile + Syft SBOM resolution (`npm install --package-lock-only --omit=dev`)**
   - *Why:* Mirrors our Cargo runtime-only resolution for npm and checks whether `deps.dev` agrees with `package-lock.json` on production dependencies.
   - *Acceptance check:* Output `data/sboms/npm_*.cdx.json` for all 8 npm roots and add a unit test verifying `devDependencies` are excluded.

3. **Add a local GUAC quickstart & one GraphQL query script**
   - *Why:* The BEAR Week 8 milestone links SBOMs, Scorecard, and OSV records in GUAC.
   - *Acceptance check:* Ingest `data/sboms/cargo_*.cdx.json` into a local GUAC instance, run a query listing packages depended on by `>= 2` roots, and document any setup issues hit.

4. **Plot SVG charts from `data/analysis.json` (zero-dependency SVG or matplotlib optional script)**
   - *Why:* Visual depth curves (Q2) and Scorecard check-coverage heatmaps (Q1) make findings accessible to non-specialists.
   - *Acceptance check:* Script reads `data/analysis.json` offline and writes deterministic SVG charts for the cumulative depth curve and cutoff sensitivity table.

5. **Expand the glossary and plain-English examples in `docs/GUIDE.md`**
   - *Why:* Documentation accessibility is a core goal of the BEAR working group.
   - *Acceptance check:* Have a reader unfamiliar with Scorecard or SBOMs follow `docs/GUIDE.md` end-to-end and fix any unclear step or undefined acronym.
