# Who Carries the Inherited Flood? Maintainer Capacity, CI Verifiability & Tooling Truth Across 4 Ecosystems

**Snapshot date:** `2026-12-17` · **CHAOSS CAF window:** `2025-12-01` to `2026-11-30` · **Corpus:** `32` pinned roots (`Cargo`, `PyPI`, `npm`, `Go`) -> `396` package versions -> **`291` unique mapped GitHub repositories** (`100%` `git log` coverage).

> **Fair-reporting premise:** A low Scorecard score or a solo maintainer (`CAF = 1`) is **not** a moral failure — it is a **capacity and verifiability signal**. This audit joins the exact CHAOSS Contributor Absence Factor (CAF) and CI release-pipeline signals from Sal Kimmich's December 2026 study (`Salkimmich/cybersecurity-2026-review`, *"The Year Discovery Outran Meaning"*) onto transitive dependency graphs so BEAR outputs route interventions to the **right actor** (tooling fix vs. downstream upgrade vs. solo-maintainer stewardship vs. 1-PR hygiene) instead of shaming volunteers.

---

## 1. Inherited Maintainer Capacity (CHAOSS CAF Across 291 Dependency Repos)

![Inherited Maintainer Capacity (CHAOSS CAF)](./charts/01-inherited-caf-capacity.svg)

- **Dormant or archived (`CAF = 0`):** **`74/291` (`25.4%`)** had zero non-bot, non-AI-agent commits in `2025-12-01..2026-11-30` (`7` explicitly archived on GitHub: `chronotope/humantime`, `google/gofuzz`, `jonathanong/ee-first`, `json-iterator/go`, `rsc/pdf`, `rust-lang/cfg-if`, `rustls/pemfile`).
- **Solo maintainers dominate active dependencies (`CAF = 1`):** **`144/217` (`66.4%`)** of active repos (`144/291` = `49.5%` of all) rely on **one human** for ≥50% of commits — closely tracking Sal Kimmich's `61.4%` across 2,658 CVE-affected repositories. **`180/217` (`82.9%`)** of active repos sit at `CAF <= 2`.
- **Headline on "weak" dependencies (`live Scorecard < 5.0`, `n = 126`):** **`109/126` (`86.5%`)** have `CAF <= 1` (`56` dormant [`5` archived] + `53` solo maintainer), `15` have `CAF = 2`, and **only `2/126` (`1.6%`)** have a `CAF >= 3` team!
- **AI coding agent commits already appear in transitive deps:** `7` repos recorded **`277`** AI-agent-attributed commits excluded from human CAF (`microsoft/windows-rs`: `265`, `motdotla/dotenv`: `4`, `axios/axios`: `3`, `serde-rs/json`: `2`, `Stebalien/tempfile`: `1`, `rust-openssl/rust-openssl`: `1`, `rustls/webpki`: `1`).

### CHAOSS CAF by Ecosystem (`caf_capacity_by_weakness_and_ecosystem`)

| Ecosystem | Mapped Repos | Weak (`< 5.0`) | `CAF = 0` (Dormant) | `CAF = 1` (Solo) | `CAF = 2` | `CAF >= 3` | Weak at `CAF <= 1` | Archived | AI Agent Commits |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `CARGO` | `116` | `48` | `15` | `64` | `19` | `18` | **`38/48` (`79.2%`)** | `3` | `270` |
| `GO` | `64` | `40` | `24` | `17` | `8` | `15` | **`34/40` (`85.0%`)** | `3` | `0` |
| `NPM` | `84` | `33` | `28` | `49` | `4` | `3` | **`32/33` (`97.0%`)** | `1` | `7` |
| `PYPI` | `27` | `5` | `7` | `14` | `5` | `1` | **`5/5` (`100.0%`)** | `0` | `0` |

---

## 2. Tooling Truth & Discovery-vs-Meaning Funnel (`#86`, `#94`, `#101`, `#105`)

![Tooling Distortions and Discovery-vs-Meaning Funnel](./charts/02-tooling-truth-and-meaning-funnel.svg)

### 2A. Four Measured Signal-Join Distortions (Unifying Active `#wg-bear` Issues)

| Distortion & BEAR Issue | Measured Across 4 Ecosystems | Concrete Impact on BEAR Findings |
| :--- | :--- | :--- |
| **Scorecard URL case sensitivity (`#101`)** | **`6/12` (`50.0%`)** uppercase-slug repos return `HTTP 404` when queried in lowercase and recover live scores on canonical GitHub casing | **`5/6`** recovered repos are `< 5.0` weak deps (`ChALkeR/safer-buffer` `2.1`, `Rob--W/proxy-from-env` `2.9`, `Frommi/miniz_oxide` `4.5`, `Raynos/function-bind` `4.5`, `RustCrypto/utils` `4.8`) — lowercase normalization silently hides them! |
| **`deps.dev` / GUAC Scorecard staleness (`#94`)** | Across `236` repos with both dates, median lag is **`98` days** (`225/236` > 30 days stale, frozen around `2026-08-24`) | **`17/236` (`7.2%`)** repos **flip across the `< 5.0` threshold** depending on whether you read `deps.dev` or live `api.scorecard.dev`! |
| **Pinned version vs. `HEAD` Scorecard lag (`#86`)** | Across `327` packages with registry publish dates, median release-to-`HEAD` lag is **`936` days (~2.6 years)** (`216/327` = `66.1%` > 1 yr; `195` > 2 yrs) | Current-`HEAD` Scorecard evaluates today's CI practices, not the historical artifact pinned in a lockfile. |
| **Verified registry attestations vs. `Signed-Releases` (`#105`)** | `16/396` packages (`14` PyPI PEP 740, `2` npm SLSA v1) carry `deps.dev`-verified cryptographic attestations | **`10/16` (`62.5%`)** still score `Signed-Releases: -1/0/unscored` (and `2` score `Packaging: -1`), e.g. `pkg:npm/axios@1.7.7`, `pkg:npm/proxy-addr@2.0.8`, `pkg:pypi/anyio@4.16.0`, `pkg:pypi/click@8.5.1`. |

#### Sample `deps.dev` Staleness Threshold Flips (`< 5.0` vs. `>= 5.0`)

| Repository | `deps.dev` Cached Score (Date) | Live `api.scorecard.dev` (Date) | Lag (Days) | Direction |
| :--- | :---: | :---: | :---: | :--- |
| `stretchr/objx` | `3.8` (`2026-08-24`) | **`6.8`** (`2026-11-30`) | `98` | Weak -> Passing |
| `goccy/go-json` | `3.8` (`2026-08-24`) | **`6.2`** (`2026-11-30`) | `98` | Weak -> Passing |
| `form-data/form-data` | `5.4` (`2026-08-24`) | **`4.2`** (`2026-11-30`) | `98` | Passing -> Weak |
| `inspect-js/object-inspect` | `4` (`2026-08-24`) | **`5.1`** (`2026-11-23`) | `91` | Weak -> Passing |
| `annotated-types/annotated-types` | `4.2` (`2026-08-24`) | **`5.2`** (`2026-11-30`) | `98` | Weak -> Passing |
| `pelletier/go-toml` | `5.8` (`2026-08-24`) | **`4.8`** (`2026-11-30`) | `98` | Passing -> Weak |
| `dtolnay/unicode-ident` | `4.1` (`2026-08-24`) | **`5`** (`2026-12-07`) | `105` | Weak -> Passing |
| `dtolnay/async-trait` | `5` (`2026-08-24`) | **`4.2`** (`2026-12-14`) | `112` | Passing -> Weak |
| `encode/httpx` | `4.9` (`2026-08-24`) | **`5.7`** (`2026-12-14`) | `112` | Weak -> Passing |
| `golang/arch` | `4.2` (`2026-08-24`) | **`5`** (`2026-11-30`) | `98` | Weak -> Passing |

### 2B. Discovery vs. Meaning Funnel (`OSV -> CVE -> govulncheck -> FIRST.org EPSS -> CISA KEV`)

- **Raw public OSV advisories across all 4 ecosystems:** **`140`** unique OSV IDs -> **`108`** mapped CVEs (`134` scored by FIRST.org EPSS).
- **Call-graph reachability (Go `govulncheck@v1.11.0`):** **`101`** third-party dep advisories present -> only **`13` (`12.9%`)** symbol-reachable.
- **High exploitation probability (`EPSS >= 0.10`, in fact all `>= 0.50`):** only **`6/140` (`4.3%`)** advisories (**`4`** deduplicated CVEs).
- **Known exploited in the wild (`CISA KEV 2026.12.16`, `1849` entries):** **`2/140` (`1.4%`)** — `CVE-2026-48710` (CVE-2026-48710, `PYPI`, EPSS `0.74037`), `GHSA-qppj-fm5r-hxr3` (CVE-2023-44487, `GO`, EPSS `0.99999`).

| OSV Advisory | Mapped CVE | Ecosystem | FIRST.org EPSS | EPSS Percentile | In CISA KEV |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `GHSA-qppj-fm5r-hxr3` | `CVE-2023-44487` | `GO` | **`0.99999`** | `0.99998` | **YES** |
| `CVE-2026-48710` | `CVE-2026-48710` | `PYPI` | **`0.74037`** | `0.99496` | **YES** |
| `GHSA-45x7-px36-x8w8` | `CVE-2023-48795` | `GO` | **`0.94451`** | `0.99854` | no |
| `GO-2023-2402` | `CVE-2023-48795` | `GO` | **`0.94451`** | `0.99854` | no |
| `GHSA-4v7x-pqxf-cx7m` | `CVE-2023-45288` | `GO` | **`0.89455`** | `0.9979` | no |
| `GO-2024-2687` | `CVE-2023-45288` | `GO` | **`0.89455`** | `0.9979` | no |

---

## 3. Inherited CI Release-Pipeline Verifiability & Third-Party Actions (`#104`)

- Across **`238/291`** dependency repos with `.github/workflows/`: only **`55/238` (`23.1%`)** SHA-pin every third-party action reference.
- Release verifiability signals across all `291` repos: `provenance`: **`25`**, `sigstore_sign`: **`4`**, `sbom`: **`1`**, `harden_runner`: **`0`**, `pull_request_target`: **`35` (`12.0%`)**.
- **All three verifiability gates (`fully_pinned + sigstore_sign + provenance`):** only **`1/291` (`0.3%`)** — `kjd/idna`.

### Top Inherited Third-Party GitHub Actions Across 4 Ecosystems (`inherited_actions`)

| Third-Party GitHub Action Repo | Dependency Repos Using It | Live Scorecard Status | Live Scorecard Score |
| :--- | :---: | :---: | :---: |
| `dtolnay/rust-toolchain` | `65` | `200` | `5.7` |
| `github/codeql-action` | `44` | `404` | unscored (`404`) |
| `taiki-e/install-action` | `36` | `200` | `7.3` |
| `codecov/codecov-action` | `34` | `200` | `7.6` |
| `ossf/scorecard-action` | `34` | `200` | `7.7` |
| `coverallsapp/github-action` | `28` | `200` | `4` |
| `ljharb/actions` | `25` | `404` | unscored (`404`) |
| `ljharb/require-allow-edits` | `25` | `404` | unscored (`404`) |
| `Swatinem/rust-cache` | `20` | `200` | `6.5` |
| `pypa/gh-action-pypi-publish` | `18` | `200` | `6.1` |
| `astral-sh/setup-uv` | `17` | `404` | unscored (`404`) |
| `obi1kenobi/cargo-semver-checks-action` | `16` | `200` | `3.4` |

---

## 4. Non-Shaming 4-Quadrant Support Matrix (`support_quadrant_action_matrix`)

![Non-Shaming 4-Quadrant Support Matrix](./charts/03-non-shaming-support-quadrants.svg)

Rather than ranking dependencies as "good" or "bad", every repository is routed into one of four **actionable, non-shaming support quadrants**:

| Support Quadrant | All `291` Repos | Weak (`< 5.0`, `n=126`) | Share of Weak | Recommended Non-Shaming Action |
| :--- | :---: | :---: | :---: | :--- |
| `Q3_DOWNSTREAM_UPGRADE_OR_REPLACE` | `72` | **`55`** | **`43.7%`** | Dormant (`CAF = 0`) or archived — do **not** open nag PRs upstream; upgrade or replace downstream. |
| `Q2_SOLO_MAINTAINER_STEWARDSHIP` | `137` | **`48`** | **`38.1%`** | Active solo human (`CAF = 1`) — offer funding, co-maintainers, or low-friction opt-in automation; never drive-by badge PRs. |
| `Q1_MULTI_MAINTAINER_HYGIENE_PR` | `71` | **`17`** | **`13.5%`** | Active team (`CAF >= 2`) — appropriate for respectful, scoped 1-PR CI hygiene (`permissions:`, SHA pinning, `SECURITY.md`). |
| `Q4_FIX_OPENSSF_TOOLING` | `11` | **`6`** | **`4.8%`** | Measurement blind spot (case-404 recovery or verified registry attestation scoring `Signed-Releases: -1/0`) — **fix OpenSSF tooling**, not the maintainer. |

---

*Reproducibility:* Built 100% offline from [`data/capacity_and_truth_raw.json`](../data/capacity_and_truth_raw.json), [`data/repo_capacity_truth.csv`](../data/repo_capacity_truth.csv), [`data/bear_warehouse.sqlite`](../data/bear_warehouse.sqlite), and [`sql/bear_queries.sql`](../sql/bear_queries.sql) via `make replay`.
