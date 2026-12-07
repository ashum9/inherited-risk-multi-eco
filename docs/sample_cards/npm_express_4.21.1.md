# What You Inherit: `express@4.21.1` (NPM)

- **Snapshot date:** `2026-12-07T14:19:00Z` (pinned release `4.21.1`)
- **Root OpenSSF Scorecard:** `8.9` (`scored`)
- **Runtime dependencies observed:** `71` (`31` direct, `40` transitive; dev-only edges excluded)
- **Dependencies scored by Scorecard:** `55 / 71` (`16` have no public Scorecard result yet)
- **Runtime dependencies with Scorecard `< 5.0`:** `22`
- **Runtime dependencies with public OSV advisories:** `3`

## Top Inherited Areas to Check (Runtime Tree Only)

| Package | Hops from Root | Scorecard | Public OSV IDs | Practical Next Step |
| :--- | :---: | :---: | :--- | :--- |
| `qs@6.13.0` | 1 | `5.8` | CVE-2025-15284, CVE-2026-110816, CVE-2026-2391, CVE-2026-82417, CVE-2026-8723 | Check if advisory applies to your usage and bump to a fixed release (CVE-2025-15284, CVE-2026-110816, CVE-2026-2391, CVE-2026-82417, CVE-2026-8723) |
| `path-to-regexp@0.1.10` | 1 | `7.1` | CVE-2024-45296, CVE-2024-52798 | Check if advisory applies to your usage and bump to a fixed release (CVE-2024-45296, CVE-2024-52798) |
| `body-parser@1.20.3` | 1 | `7.9` | CVE-2026-111181, CVE-2026-12590 | Check if advisory applies to your usage and bump to a fixed release (CVE-2026-111181, CVE-2026-12590) |

## How to Read This Card

- **Runtime only:** Development and test-only dependencies are excluded so you see packages shipped to downstream users.
- **Heuristics, not blame:** OpenSSF Scorecard checks detect public GitHub configuration signals. A low score or `-1` (inconclusive) does not mean a maintainer is careless or that a package is insecure.
- **Only public OSV advisories:** This card lists advisories already published in `osv.dev`.
