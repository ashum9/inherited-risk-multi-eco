# Fair Reporting Principles (Without Shaming Maintainers)

One of the five open design questions on the OpenSSF BEAR mentorship page asks:

> *How do we show where help is needed without shaming maintainers?*

Because this research sits inside the **BEAR Working Group** (**Belonging, Empowerment, Allyship, and Representation**), how we frame and publish dependency-risk findings matters as much as the code that collects them. Most shared open source packages are maintained by small teams or unpaid volunteers. Publishing a "worst packages" leaderboard creates stress, drives maintainers away, and misrepresents what automated tools actually measure.

This document is our proposed reporting policy for the study (open to revision with mentors in Weeks 1–4).

---

## 1. Five Core Rules

1. **Report at the ecosystem and package-practice level, never by maintainer name.**
   - Never publish a ranked list of individual GitHub handles or personal profiles.
   - Never collect or publish personal or geographic data about maintainers.
   - Lead every report with **ecosystem-wide check gaps** (e.g., among 87 scored Cargo repos in this pilot, `SAST` scored `< 5` on `83/87` and `Pinned-Dependencies` scored `< 5` on `67/80`).

2. **Separate inconclusive (`-1`) and solo-maintainer structural checks from actionable gaps.**
   - Never coerce OpenSSF Scorecard `-1` (`inconclusive`) to `0`. On Cargo, `Signed-Releases` returns `-1` on `86/87` (`98.9%`) and `Packaging` returns `-1` on `85/87` (`97.7%`) — treating `-1` as `0` would unfairly label well-run Rust projects as weak.
   - Clearly note checks that naturally score low on small, mature, or single-maintainer packages (`Maintained` on feature-complete utilities like `cfg-if`; `Code-Review` or `Branch-Protection` on solo-maintainer repos) — a concern also highlighted by practitioners in Elder et al. (SCORED '25).

3. **Frame Q3 ("shared weak points") as a community support list.**
   - Name an individual package in a public support table **only** when it is a shared transitive building block (`downstream_roots_reached >= 2`).
   - Pair every named package with **concrete, low-friction ways the community can help** (for example, opening a PR to pin GitHub Actions by SHA, adding `SECURITY.md`, or setting `permissions: contents: read`) rather than a bare score.
   - Where possible in the full study, include **maintainer-load context** (number of active maintainers, open issue/PR volume, and whether the crate is feature-complete) alongside check scores.

4. **Publish only public OSV advisories, and never inflate risk with dev-only edges.**
   - Only vulnerabilities already published in [OSV](https://osv.dev/) appear in the dataset. Any newly discovered issue goes privately to the affected maintainers.
   - Exclude dev-only and test-only dependencies from runtime risk headlines. In our pilot, including `deps.dev` dev-only edges falsely attributed 3 real OSV affected packages (`chrono`, `rand_os`, `time`) to `humantime@2.1.0` and 2 (`bincode`, `serde_json`) to `pulldown-cmark@0.11.0`, even though downstream users never ship them.

5. **Provide prior notice and a clear right of reply before any named list is published.**
   - Before publishing a final report that names shared packages in a support table, notify the affected project channels (respecting their `SECURITY.md` / contribution guidelines) with their exact data row so maintainers can flag repo-mapping mistakes, stale versions, or context (e.g., off-GitHub CI or signing).
   - Keep a permanent dispute/correction path in `SECURITY.md` and `DATA.md`, and display OpenSSF Scorecard's heuristic disclaimer prominently alongside every table.

---

## 2. Example "Where Help Is Needed" Table (Pilot Data, 2026-12-07)

Instead of ranking packages as "weakest", Q3 maps shared runtime dependencies (`>= 2` roots reached in our 24-root pilot) to concrete automatable contributions:

| Shared Package (`Ecosystem`) | Roots Reached (Direct / Transitive) | Scorecard Aggregate | Structural Checks to Interpret Carefully | Automatable Help Opportunities (`< 5` checks) |
| :--- | :---: | :---: | :--- | :--- |
| `windows-link` (`CARGO`) | 4 (`0` / `4`) | `5.0` | `Code-Review` (generated bindings) | `Token-Permissions` (`contents: read`), `SAST` workflow |
| `proc-macro2` (`CARGO`) | 3 (`0` / `3`) | `5.1` | `Maintained` (mature crate), `Code-Review`, `Branch-Protection` | `Pinned-Dependencies` (SHA-pin CI), `Security-Policy` (`SECURITY.md`), `SAST` |
| `quote` (`CARGO`) | 3 (`0` / `3`) | `4.3` | `Maintained` (mature crate), `Code-Review`, `Branch-Protection` | `Pinned-Dependencies` (SHA-pin CI), `Security-Policy` (`SECURITY.md`), `SAST` |
| `serde_derive` (`CARGO`) | 3 (`1` / `2`) | `5.2` | `Code-Review` | `Pinned-Dependencies`, `Security-Policy`, `SAST` |
| `syn` (`CARGO`) | 3 (`0` / `3`) | `5.8` | `Code-Review`, `Branch-Protection` | `Pinned-Dependencies`, `Security-Policy`, `SAST` |
| `unicode-ident` (`CARGO`) | 3 (`0` / `3`) | `5.0` | `Code-Review`, `Branch-Protection` | `Pinned-Dependencies`, `Security-Policy`, `SAST` |
| `windows-sys` (`CARGO`) | 3 (`0` / `3`) | `5.0` | `Code-Review` (generated bindings) | `Token-Permissions`, `SAST` workflow |

*Source: `data/analysis.json` (`q3_shared_support_opportunities`), snapshot `2026-12-07T14:19:00Z`. Note: Scorecard checks are automated GitHub heuristics, not a security audit or a judgment on maintainers.*

---

## 3. Maintainer-Friendly "What You Inherit" Cards

To make the dataset useful to the maintainers whose projects it describes, `make replay` generates plain-English, 1-minute summary cards (`docs/sample_cards/`):
- [`cargo_tokio_1.41.0.md`](./sample_cards/cargo_tokio_1.41.0.md)
- [`pypi_requests_2.32.3.md`](./sample_cards/pypi_requests_2.32.3.md)
- [`npm_express_4.21.1.md`](./sample_cards/npm_express_4.21.1.md)

---

## 4. Ecosystem and Project-Size Coverage Note (Inclusive Sampling)

Fair sampling is both a methodology question and a belonging question:
- **What our pilot covers:** 24 projects across Cargo (8), PyPI (8), and npm (8), all hosted on GitHub.
- **What is systematically missing today:**
  1. **Non-GitHub hosts (GitLab, Codeberg, self-hosted Git):** OpenSSF Scorecard's weekly public API (`api.scorecard.dev`) only covers GitHub repositories, and Elder et al. (SCORED '25) noted only 2 of 14 checks are fully supported on GitLab. Projects outside GitHub appear as `not_github` (`1/86` npm nodes in this pilot) rather than scored.
  2. **Smaller and newer projects:** Both the weekly Scorecard scan and the frozen `2025-07-25` Criticality Score snapshot (`22/24` roots matched) skew toward older, heavily starred repositories. Smaller community packages show higher `no_result` rates (`18.7%` Cargo, `28.6%` PyPI, `20.9%` npm across unique nodes in our pilot).
  3. **Other major ecosystems:** Go, Maven, RubyGems, PHP/Packagist, and NuGet are outside this pilot.

In the full study (Weeks 1–4), we propose keeping **every non-GitHub and unscored package visible** in the coverage table rather than silently filtering them out, and stratifying by ecosystem and project-size/download bands (never by personal maintainer attributes).
