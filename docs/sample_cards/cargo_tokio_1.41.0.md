# What You Inherit: `tokio@1.41.0` (CARGO)

- **Snapshot date:** `2026-12-07T14:19:00Z` (pinned release `1.41.0`)
- **Root OpenSSF Scorecard:** `6.7` (`scored`)
- **Runtime dependencies observed:** `12` (`2` direct, `10` transitive; dev-only edges excluded)
- **Dependencies scored by Scorecard:** `8 / 12` (`4` have no public Scorecard result yet)
- **Runtime dependencies with Scorecard `< 5.0`:** `3`
- **Runtime dependencies with public OSV advisories:** `0`

## Top Inherited Areas to Check (Runtime Tree Only)

| Package | Hops from Root | Scorecard | Public OSV IDs | Practical Next Step |
| :--- | :---: | :---: | :--- | :--- |
| `addr2line@0.27.1` | 2 | `3.2` | None | Upstream help opportunity (Maintained): Confirm if the package is simply stable/feature-complete; if backlog is growing, offer PR triage or co-maintainer help |
| `cfg-if@1.0.5` | 2 | `3.9` | None | Upstream help opportunity (Maintained): Confirm if the package is simply stable/feature-complete; if backlog is growing, offer PR triage or co-maintainer help |
| `object@0.40.0` | 2 | `4.2` | None | Upstream help opportunity (Code-Review): Enable PR review expectations for non-trivial changes (where >1 maintainer is active) |

## How to Read This Card

- **Runtime only:** Development and test-only dependencies are excluded so you see packages shipped to downstream users.
- **Heuristics, not blame:** OpenSSF Scorecard checks detect public GitHub configuration signals. A low score or `-1` (inconclusive) does not mean a maintainer is careless or that a package is insecure.
- **Only public OSV advisories:** This card lists advisories already published in `osv.dev`.
