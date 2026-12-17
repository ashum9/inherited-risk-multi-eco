"""Inherited Maintainer Capacity (CHAOSS CAF), CI/Release Verifiability, Scorecard Truth,
and Discovery-vs-Meaning (OSV -> govulncheck -> EPSS -> CISA KEV) audit across 4 ecosystems.

Zero third-party Python dependencies (pure stdlib + `git` + optional `gh` token for GraphQL).
Follows the exact CHAOSS Contributor Absence Factor (CAF) window (`2025-12-01`..`2026-11-30`),
bot/AI-agent commit exclusion rules, and CI release-pipeline signals from Sal Kimmich's
`Salkimmich/cybersecurity-2026-review` (Dec 14, 2026), extended to transitive dependency trees
across Cargo, PyPI, npm, and Go.
"""

from __future__ import annotations

import collections
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

# Exact 12-month window & bot/AI-agent filters aligned with Salkimmich/cybersecurity-2026-review
CAF_WINDOW = ("2025-12-01", "2026-11-30")

BOT_RE = re.compile(
    r"(\[bot\]|bot@|dependabot|renovate|github-actions|greenkeeper|snyk-bot|pre-commit-ci|mergify|"
    r"allcontributors|weblate|transifex|crowdin|semantic-release|^copilot$|copilot-swe-agent|^claude$|"
    r"claude\[bot\]|noreply@anthropic\.com|devin-ai|^cursor agent$|cursoragent@cursor\.com|actions-user|"
    r"noreply@github\.com>?$|^bot$|-bot$|_bot$)",
    re.I,
)
AI_AGENT_RE = re.compile(r"copilot|^claude$|claude\[bot\]|anthropic|devin|cursor", re.I)

# Exact CI release-pipeline signals aligned with Salkimmich/cybersecurity-2026-review
USES_RE = re.compile(r"^\s*-?\s*uses:\s*[\"']?([^\s\"'#]+)", re.M)
SHA_RE = re.compile(r"@[0-9a-f]{40}$")
SIGSTORE_RE = re.compile(r"cosign|sigstore/|gitsign|actions/attest", re.I)
PROVENANCE_RE = re.compile(
    r"slsa-github-generator|actions/attest-build-provenance|actions/attest@|"
    r"provenance:\s*(true|mode=max|mode=min)|provenance=(true|mode)|"
    r"release-plz/action|pypa/gh-action-pypi-publish|npm\s+publish[^\n]*--provenance",
    re.I,
)
PROVENANCE_OFF_RE = re.compile(r"provenance:\s*false|provenance=false", re.I)
SBOM_RE = re.compile(r"\bsbom|syft|cyclonedx|spdx", re.I)

USER_AGENT = "openssf-bear-inherited-risk-research/1.0"


def is_bot_author(name: str, email: str) -> bool:
    return bool(BOT_RE.search(name) or (BOT_RE.search(email) and "users.noreply" not in email))


def compute_caf_from_log_lines(
    lines: list[str],
    window: tuple[str, str] = CAF_WINDOW,
) -> dict[str, Any]:
    """Compute CHAOSS Contributor Absence Factor (CAF) + bot/AI-agent commit counts."""
    authors: collections.Counter[str] = collections.Counter()
    bot_commits = 0
    agent_commits = 0
    for line in lines:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        name, email, date_str = parts[0], parts[1], parts[2][:10]
        if not (window[0] <= date_str <= window[1]):
            continue
        if is_bot_author(name, email):
            bot_commits += 1
            if AI_AGENT_RE.search(f"{name} {email}"):
                agent_commits += 1
            continue
        norm = name.strip().lower()
        if norm:
            authors[norm] += 1

    total = sum(authors.values())
    caf = 0
    covered = 0
    for _, count in authors.most_common():
        if covered >= total / 2:
            break
        covered += count
        caf += 1
    top_share = round(authors.most_common(1)[0][1] / total, 4) if total else None
    return {
        "human_commits": total,
        "bot_commits": bot_commits,
        "agent_commits": agent_commits,
        "authors": len(authors),
        "authors_5plus": sum(1 for c in authors.values() if c >= 5),
        "caf": caf,
        "top1_share": top_share,
    }


def audit_workflow_texts(workflow_texts: list[str], goreleaser_text: str = "") -> dict[str, Any]:
    """Extract CI release-pipeline & third-party GitHub Action inheritance signals."""
    wf_text = "\n".join(workflow_texts)
    all_text = wf_text + ("\n" + goreleaser_text if goreleaser_text else "")
    raw_uses = [u for u in USES_RE.findall(wf_text) if not u.startswith(("./", "docker://"))]
    pinned = [u for u in raw_uses if SHA_RE.search(u)]
    pin_share = round(len(pinned) / len(raw_uses), 4) if raw_uses else 0.0

    # Extract distinct third-party action repositories (owner/repo)
    third_party_actions: set[str] = set()
    for ref in raw_uses:
        base = ref.split("@", 1)[0]
        segs = base.split("/")
        if len(segs) >= 2:
            owner_repo = f"{segs[0]}/{segs[1]}"
            if segs[0].lower() != "actions":
                third_party_actions.add(owner_repo)

    return {
        "workflows": len(workflow_texts),
        "uses_refs": len(raw_uses),
        "sha_pinned": len(pinned),
        "pin_share": pin_share,
        "fully_pinned": int(bool(raw_uses) and len(pinned) == len(raw_uses)),
        "sigstore_sign": int(bool(SIGSTORE_RE.search(all_text))),
        "provenance": int(bool(PROVENANCE_RE.search(all_text))),
        "provenance_disabled": int(bool(PROVENANCE_OFF_RE.search(all_text))),
        "sbom": int(bool(SBOM_RE.search(all_text))),
        "pull_request_target": int("pull_request_target" in wf_text),
        "harden_runner": int("harden-runner" in all_text.lower()),
        "third_party_action_repos": sorted(third_party_actions),
    }


def _http_get_json(url: str, timeout: float = 12.0, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except Exception:
        return 0, None


def _get_gh_token() -> str | None:
    env_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env_tok:
        return env_tok.strip()
    try:
        r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    return None


def fetch_github_repo_metadata_and_workflows(repos: list[str]) -> dict[str, dict[str, Any]]:
    """Batch-fetch canonical casing, archived flag, stars, and `.github/workflows` via GitHub GraphQL."""
    token = _get_gh_token()
    results: dict[str, dict[str, Any]] = {}
    if not token:
        return results

    batch_size = 20
    for i in range(0, len(repos), batch_size):
        chunk = repos[i : i + batch_size]
        parts = []
        alias_map: dict[str, str] = {}
        for idx, repo_key in enumerate(chunk):
            # repo_key format: "github.com/owner/repo"
            slug = repo_key.removeprefix("github.com/")
            if "/" not in slug:
                continue
            owner, name = slug.split("/", 1)
            alias = f"r{idx}"
            alias_map[alias] = repo_key
            o_esc = owner.replace('"', '\\"')
            n_esc = name.replace('"', '\\"')
            parts.append(
                f'{alias}: repository(owner: "{o_esc}", name: "{n_esc}") {{\n'
                "  nameWithOwner\n"
                "  isArchived\n"
                "  isFork\n"
                "  stargazerCount\n"
                "  pushedAt\n"
                "  defaultBranchRef { name }\n"
                '  workflows: object(expression: "HEAD:.github/workflows") {\n'
                "    ... on Tree { entries { name object { ... on Blob { text byteSize } } } }\n"
                "  }\n"
                '  goreleaserYml: object(expression: "HEAD:.goreleaser.yml") { ... on Blob { text } }\n'
                '  goreleaserYaml: object(expression: "HEAD:.goreleaser.yaml") { ... on Blob { text } }\n'
                "}"
            )
        query = "query {\n" + "\n".join(parts) + "\n}"
        payload = json.dumps({"query": query}).encode("utf-8")
        req = urllib.request.Request(
            "https://api.github.com/graphql",
            data=payload,
            headers={
                "Authorization": f"bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            data = {}
        nodes = (data.get("data") or {}) if isinstance(data, dict) else {}
        for alias, repo_key in alias_map.items():
            node = nodes.get(alias)
            if not node:
                results[repo_key] = {"github_found": False}
                continue
            wf_entries = ((node.get("workflows") or {}).get("entries")) or []
            wf_texts = [
                (e.get("object") or {}).get("text") or ""
                for e in wf_entries
                if str(e.get("name", "")).endswith((".yml", ".yaml"))
                and (e.get("object") or {}).get("text")
            ]
            gr_text = (
                ((node.get("goreleaserYml") or {}).get("text") or "")
                + "\n"
                + ((node.get("goreleaserYaml") or {}).get("text") or "")
            )
            pipe = audit_workflow_texts(wf_texts, gr_text)
            results[repo_key] = {
                "github_found": True,
                "canonical_name": node.get("nameWithOwner") or repo_key.removeprefix("github.com/"),
                "is_archived": bool(node.get("isArchived")),
                "is_fork": bool(node.get("isFork")),
                "stars": int(node.get("stargazerCount") or 0),
                "pushed_at": node.get("pushedAt") or "",
                "default_branch": (node.get("defaultBranchRef") or {}).get("name") or "",
                **pipe,
            }
    return results


def fetch_git_caf_for_repo(canonical_slug: str) -> dict[str, Any]:
    """Bare blobless shallow clone + `git log --no-merges` for exact CHAOSS CAF."""
    url = f"https://github.com/{canonical_slug}.git"
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    with tempfile.TemporaryDirectory(prefix="bear-caf-") as tmp:
        dest = Path(tmp) / "repo.git"
        try:
            c1 = subprocess.run(
                [
                    "git",
                    "clone",
                    "--bare",
                    "--filter=tree:0",
                    "--shallow-since=2025-11-28",
                    "--quiet",
                    url,
                    str(dest),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=22,
            )
            if c1.returncode != 0:
                # Some repos have 0 commits since 2025-11-28 so --shallow-since errors; check depth=1!
                c2 = subprocess.run(
                    ["git", "clone", "--bare", "--filter=tree:0", "--depth=1", "--quiet", url, str(dest)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=18,
                )
                if c2.returncode != 0:
                    return {"git_fetched": 0, "human_commits": 0, "bot_commits": 0, "agent_commits": 0, "authors": 0, "authors_5plus": 0, "caf": 0, "top1_share": None}
            log_proc = subprocess.run(
                ["git", "-C", str(dest), "log", "HEAD", "--no-merges", "--format=%an\t%ae\t%ad", "--date=short"],
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=12,
            )
            lines = log_proc.stdout.splitlines() if log_proc.returncode == 0 else []
            caf_data = compute_caf_from_log_lines(lines)
            return {"git_fetched": 1, **caf_data}
        except Exception:
            return {"git_fetched": 0, "human_commits": 0, "bot_commits": 0, "agent_commits": 0, "authors": 0, "authors_5plus": 0, "caf": 0, "top1_share": None}


def audit_scorecard_case_and_staleness(repo_key: str, canonical_slug: str) -> dict[str, Any]:
    """Compare lowercase Scorecard API lookup vs canonical casing AND deps.dev cached Scorecard."""
    lower_slug = canonical_slug.lower()
    st_low, d_low = _http_get_json(f"https://api.scorecard.dev/projects/github.com/{lower_slug}", timeout=10.0)
    if lower_slug != canonical_slug:
        st_can, d_can = _http_get_json(f"https://api.scorecard.dev/projects/github.com/{canonical_slug}", timeout=10.0)
    else:
        st_can, d_can = st_low, d_low

    enc = urllib.parse.quote(f"github.com/{lower_slug}", safe="")
    st_dd, d_dd = _http_get_json(f"https://api.deps.dev/v3/projects/{enc}", timeout=10.0)
    dd_sc = (d_dd or {}).get("scorecard") if isinstance(d_dd, dict) else None

    low_score = d_low.get("score") if isinstance(d_low, dict) else None
    low_date = str(d_low.get("date", ""))[:10] if isinstance(d_low, dict) else ""
    can_score = d_can.get("score") if isinstance(d_can, dict) else None
    can_date = str(d_can.get("date", ""))[:10] if isinstance(d_can, dict) else ""
    dd_score = dd_sc.get("overallScore") if isinstance(dd_sc, dict) else None
    dd_date = str(dd_sc.get("date", ""))[:10] if isinstance(dd_sc, dict) else ""

    case_404_recovered = bool(lower_slug != canonical_slug and st_low != 200 and st_can == 200)
    case_stale_flip = bool(
        lower_slug != canonical_slug
        and st_low == 200
        and st_can == 200
        and low_date
        and can_date
        and low_date != can_date
    )

    staleness_days = None
    if can_date and dd_date:
        try:
            d1 = datetime.strptime(can_date, "%Y-%m-%d")
            d2 = datetime.strptime(dd_date, "%Y-%m-%d")
            staleness_days = (d1 - d2).days
        except ValueError:
            pass

    threshold_5_flip = bool(
        can_score is not None
        and dd_score is not None
        and ((can_score < 5.0) != (dd_score < 5.0))
    )

    # Extract Signed-Releases / Packaging live check scores from canonical result
    checks_map = {}
    if isinstance(d_can, dict):
        for ch in d_can.get("checks") or []:
            checks_map[ch.get("name")] = ch.get("score")

    return {
        "repo_url": repo_key,
        "canonical_slug": canonical_slug,
        "has_uppercase": int(lower_slug != canonical_slug),
        "lower_status": st_low,
        "lower_score": low_score,
        "lower_date": low_date,
        "canonical_status": st_can,
        "canonical_score": can_score,
        "canonical_date": can_date,
        "case_404_recovered": int(case_404_recovered),
        "case_stale_flip": int(case_stale_flip),
        "depsdev_status": st_dd,
        "depsdev_score": dd_score,
        "depsdev_date": dd_date,
        "depsdev_staleness_days": staleness_days,
        "threshold_5_flip": int(threshold_5_flip),
        "live_signed_releases": checks_map.get("Signed-Releases"),
        "live_packaging": checks_map.get("Packaging"),
        "live_pinned_deps": checks_map.get("Pinned-Dependencies"),
        "live_security_policy": checks_map.get("Security-Policy"),
        "live_token_permissions": checks_map.get("Token-Permissions"),
    }


def fetch_depsdev_version_provenance(ecosystem: str, pkg_name: str, version: str) -> dict[str, Any]:
    """Check verified registry attestations (npm provenance, PyPI PEP 740, etc.) & publishedAt on deps.dev."""
    sys_map = {"CARGO": "CARGO", "PYPI": "PYPI", "NPM": "NPM", "GO": "GO"}
    sys_name = sys_map.get(ecosystem.upper(), ecosystem.upper())
    enc_pkg = urllib.parse.quote(pkg_name, safe="")
    enc_ver = urllib.parse.quote(version, safe="")
    url = f"https://api.deps.dev/v3/systems/{sys_name}/packages/{enc_pkg}/versions/{enc_ver}"
    st, data = _http_get_json(url, timeout=10.0)
    if st != 200 or not isinstance(data, dict):
        return {"depsdev_ver_status": st, "published_at": "", "verified_attestations": 0, "attestation_types": []}
    atts = data.get("attestations") or []
    verified = [a for a in atts if a.get("verified")]
    att_types = sorted({str(a.get("type", "unknown")) for a in verified})
    return {
        "depsdev_ver_status": 200,
        "published_at": str(data.get("publishedAt", ""))[:10],
        "verified_attestations": len(verified),
        "attestation_types": att_types,
    }


def collect_osv_epss_kev_funnel(dataset_path: Path, go_cohort_path: Path) -> dict[str, Any]:
    """Join all OSV advisories across 4 ecosystems to canonical CVEs, FIRST.org EPSS, and CISA KEV."""
    ds = json.loads(dataset_path.read_text(encoding="utf-8"))
    go = json.loads(go_cohort_path.read_text(encoding="utf-8")) if go_cohort_path.exists() else {}

    osv_by_eco: dict[str, set[str]] = collections.defaultdict(set)
    pkg_osv_pairs: list[dict[str, str]] = []
    for n in ds.get("nodes", []):
        eco = n["ecosystem"]
        for oid in n.get("osv_primary_ids") or []:
            osv_by_eco[eco].add(oid)
            pkg_osv_pairs.append({"ecosystem": eco, "purl": n["purl"], "osv_id": oid})
    for n in go.get("nodes", []):
        eco = "GO"
        for oid in n.get("osv_primary_ids") or []:
            osv_by_eco[eco].add(oid)
            pkg_osv_pairs.append({"ecosystem": eco, "purl": n["purl"], "osv_id": oid})

    all_osv_ids = sorted({oid for s in osv_by_eco.values() for oid in s})

    # Resolve each OSV ID -> CVE aliases via api.osv.dev/v1/vulns/<id>
    osv_to_cves: dict[str, list[str]] = {}
    def _resolve_osv(oid: str) -> tuple[str, list[str]]:
        if oid.startswith("CVE-"):
            return oid, [oid]
        st, data = _http_get_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(oid, safe='')}", timeout=10.0)
        cves = []
        if st == 200 and isinstance(data, dict):
            for a in data.get("aliases") or []:
                if str(a).startswith("CVE-"):
                    cves.append(str(a))
        return oid, sorted(set(cves))

    with ThreadPoolExecutor(max_workers=16) as pool:
        for oid, cves in pool.map(_resolve_osv, all_osv_ids):
            osv_to_cves[oid] = cves

    all_cves = sorted({c for cves in osv_to_cves.values() for c in cves})

    # Fetch live CISA KEV catalog
    st_kev, kev_json = _http_get_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        timeout=15.0,
    )
    kev_set: set[str] = set()
    kev_catalog_version = ""
    if st_kev == 200 and isinstance(kev_json, dict):
        kev_catalog_version = str(kev_json.get("catalogVersion", ""))
        for v in kev_json.get("vulnerabilities") or []:
            if v.get("cveID"):
                kev_set.add(str(v["cveID"]))

    # Fetch live FIRST.org EPSS scores in batches of 40 CVEs
    epss_map: dict[str, dict[str, float]] = {}
    for i in range(0, len(all_cves), 40):
        batch = all_cves[i : i + 40]
        q = ",".join(batch)
        st_e, e_json = _http_get_json(f"https://api.first.org/data/v1/epss?cve={q}", timeout=12.0)
        if st_e == 200 and isinstance(e_json, dict):
            for row in e_json.get("data") or []:
                cve = str(row.get("cve", ""))
                if cve:
                    epss_map[cve] = {
                        "epss": round(float(row.get("epss", 0.0)), 6),
                        "percentile": round(float(row.get("percentile", 0.0)), 5),
                    }

    advisory_rows: list[dict[str, Any]] = []
    for oid in all_osv_ids:
        cves = osv_to_cves.get(oid, [])
        max_epss = max((epss_map[c]["epss"] for c in cves if c in epss_map), default=None)
        max_pct = max((epss_map[c]["percentile"] for c in cves if c in epss_map), default=None)
        in_kev = any(c in kev_set for c in cves)
        ecos = sorted([e for e, s in osv_by_eco.items() if oid in s])
        advisory_rows.append(
            {
                "osv_id": oid,
                "ecosystems": ",".join(ecos),
                "cves": cves,
                "max_epss": max_epss,
                "max_percentile": max_pct,
                "in_cisa_kev": int(in_kev),
            }
        )

    return {
        "snapshot_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cisa_kev_catalog_version": kev_catalog_version,
        "cisa_kev_total_entries": len(kev_set),
        "unique_osv_advisories": len(all_osv_ids),
        "unique_cves_mapped": len(all_cves),
        "advisories_with_epss": sum(1 for r in advisory_rows if r["max_epss"] is not None),
        "advisories_epss_ge_0_10": sum(1 for r in advisory_rows if (r["max_epss"] or 0.0) >= 0.10),
        "advisories_epss_ge_0_50": sum(1 for r in advisory_rows if (r["max_epss"] or 0.0) >= 0.50),
        "advisories_in_cisa_kev": sum(1 for r in advisory_rows if r["in_cisa_kev"] == 1),
        "go_osv_dep_vulns_total": int(go.get("govulncheck_dep_vulns_total", 0)),
        "go_osv_dep_vulns_reachable": int(go.get("govulncheck_dep_vulns_reachable", 0)),
        "advisories": advisory_rows,
    }


def classify_support_quadrant(
    *,
    is_archived: bool,
    human_commits: int,
    caf: int,
    scorecard_score: float | None,
    has_verified_provenance_or_signing: bool,
    scorecard_signed_or_pkg_minus1: bool,
    case_404_recovered: bool,
    osv_count: int,
) -> str:
    """Assign each dependency repo into a non-shaming 4-quadrant intervention bucket."""
    # Q4: Tooling/Measurement False Negative (fix OpenSSF tooling, don't nag maintainer!)
    if case_404_recovered or (has_verified_provenance_or_signing and scorecard_signed_or_pkg_minus1 and (scorecard_score is None or scorecard_score < 6.0)):
        return "Q4_FIX_OPENSSF_TOOLING"
    # Q3: Archived or Dormant (0 human commits in 12 months) -> Action belongs downstream!
    if is_archived or human_commits == 0:
        return "Q3_DOWNSTREAM_UPGRADE_OR_REPLACE"
    # Q2: Solo-Maintainer Stewardship (CAF == 1, active) -> Support/funding, NEVER spam!
    if caf == 1:
        return "Q2_SOLO_MAINTAINER_STEWARDSHIP"
    # Q1: Active Multi-Maintainer (CAF >= 2) -> Safe for respectful 1-PR hygiene or patch!
    return "Q1_MULTI_MAINTAINER_HYGIENE_PR"


def collect_full_capacity_and_truth(
    *,
    db_path: Path,
    dataset_path: Path,
    go_cohort_path: Path,
    out_dir: Path,
    workers: int = 16,
) -> dict[str, Any]:
    """Run live collection across all mapped GitHub repos & package versions in the 4-eco warehouse."""
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    repo_rows = cur.execute(
        "SELECT DISTINCT repo_url FROM package_version WHERE repo_url IS NOT NULL AND repo_url != '' ORDER BY repo_url"
    ).fetchall()
    repos = [r[0] for r in repo_rows]

    pkg_rows = cur.execute(
        "SELECT purl, ecosystem, name, version, repo_url, scorecard_status, scorecard_aggregate, osv_vuln_count FROM package_version ORDER BY purl"
    ).fetchall()
    conn.close()

    print(f"[bear-truth] Step 1/5: GraphQL metadata + workflows for {len(repos)} unique GitHub repos...", flush=True)
    gh_meta = fetch_github_repo_metadata_and_workflows(repos)
    found_gh = sum(1 for v in gh_meta.values() if v.get("github_found"))
    print(f"  -> GitHub GraphQL resolved {found_gh}/{len(repos)} repos", flush=True)

    print(f"[bear-truth] Step 2/5: Computing CHAOSS CAF (window {CAF_WINDOW[0]}..{CAF_WINDOW[1]}) via parallel blobless git log...", flush=True)
    caf_by_repo: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {}
        for rk in repos:
            slug = (gh_meta.get(rk) or {}).get("canonical_name") or rk.removeprefix("github.com/")
            futs[pool.submit(fetch_git_caf_for_repo, slug)] = rk
        done_cnt = 0
        for fut in as_completed(futs):
            rk = futs[fut]
            caf_by_repo[rk] = fut.result()
            done_cnt += 1
            if done_cnt % 60 == 0 or done_cnt == len(repos):
                print(f"  -> git CAF progress: {done_cnt}/{len(repos)}", flush=True)

    print(f"[bear-truth] Step 3/5: Auditing Scorecard case-sensitivity & deps.dev staleness for {len(repos)} repos...", flush=True)
    sc_truth: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs2 = {}
        for rk in repos:
            slug = (gh_meta.get(rk) or {}).get("canonical_name") or rk.removeprefix("github.com/")
            futs2[pool.submit(audit_scorecard_case_and_staleness, rk, slug)] = rk
        for fut in as_completed(futs2):
            rk = futs2[fut]
            sc_truth[rk] = fut.result()

    print(f"[bear-truth] Step 4/5: Checking deps.dev verified registry attestations & release dates for {len(pkg_rows)} pkg versions...", flush=True)
    pkg_prov: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs3 = {
            pool.submit(fetch_depsdev_version_provenance, r[1], r[2], r[3]): r[0]
            for r in pkg_rows
        }
        for fut in as_completed(futs3):
            purl = futs3[fut]
            pkg_prov[purl] = fut.result()

    print("[bear-truth] Step 5/5: Building Discovery-vs-Meaning funnel (OSV -> CVE -> FIRST.org EPSS -> CISA KEV)...", flush=True)
    funnel = collect_osv_epss_kev_funnel(dataset_path, go_cohort_path)

    # Also score top third-party GitHub Actions inherited by roots (#104)!
    action_counts: collections.Counter[str] = collections.Counter()
    for rk, meta in gh_meta.items():
        for act in meta.get("third_party_action_repos") or []:
            action_counts[act] += 1
    top_actions = action_counts.most_common(25)
    top_action_scores: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs4 = {
            pool.submit(_http_get_json, f"https://api.scorecard.dev/projects/github.com/{act}", 8.0): (act, cnt)
            for act, cnt in top_actions
        }
        for fut in as_completed(futs4):
            act, cnt = futs4[fut]
            st, d = fut.result()
            top_action_scores.append(
                {
                    "action_repo": act,
                    "used_by_repos": cnt,
                    "scorecard_status": st,
                    "scorecard_score": d.get("score") if isinstance(d, dict) else None,
                    "scorecard_date": str(d.get("date", ""))[:10] if isinstance(d, dict) else "",
                }
            )
    top_action_scores.sort(key=lambda x: (-x["used_by_repos"], x["action_repo"]))

    # Assemble per-repo consolidated records
    repo_records: list[dict[str, Any]] = []
    # Map repo -> whether any package in that repo has verified registry attestation
    repo_has_reg_att: set[str] = set()
    for purl, eco, name, ver, rurl, sc_st, sc_agg, osv_c in pkg_rows:
        if rurl and (pkg_prov.get(purl) or {}).get("verified_attestations", 0) > 0:
            repo_has_reg_att.add(rurl)

    for rk in repos:
        m = gh_meta.get(rk) or {}
        c = caf_by_repo.get(rk) or {}
        t = sc_truth.get(rk) or {}
        has_prov = bool(m.get("sigstore_sign") or m.get("provenance") or rk in repo_has_reg_att)
        sr_or_pkg_m1 = (t.get("live_signed_releases") in (-1, 0)) or (t.get("live_packaging") == -1)
        quad = classify_support_quadrant(
            is_archived=bool(m.get("is_archived")),
            human_commits=int(c.get("human_commits", 0)),
            caf=int(c.get("caf", 0)),
            scorecard_score=t.get("canonical_score"),
            has_verified_provenance_or_signing=has_prov,
            scorecard_signed_or_pkg_minus1=sr_or_pkg_m1,
            case_404_recovered=bool(t.get("case_404_recovered")),
            osv_count=0,
        )
        repo_records.append(
            {
                "repo_url": rk,
                "canonical_slug": m.get("canonical_name") or rk.removeprefix("github.com/"),
                "github_found": int(bool(m.get("github_found"))),
                "is_archived": int(bool(m.get("is_archived"))),
                "stars": int(m.get("stars", 0)),
                "pushed_at": str(m.get("pushed_at", ""))[:10],
                "git_fetched": int(c.get("git_fetched", 0)),
                "human_commits": int(c.get("human_commits", 0)),
                "bot_commits": int(c.get("bot_commits", 0)),
                "agent_commits": int(c.get("agent_commits", 0)),
                "authors": int(c.get("authors", 0)),
                "authors_5plus": int(c.get("authors_5plus", 0)),
                "caf": int(c.get("caf", 0)),
                "top1_share": c.get("top1_share"),
                "workflows": int(m.get("workflows", 0)),
                "uses_refs": int(m.get("uses_refs", 0)),
                "sha_pinned": int(m.get("sha_pinned", 0)),
                "pin_share": float(m.get("pin_share", 0.0)),
                "fully_pinned": int(m.get("fully_pinned", 0)),
                "sigstore_sign": int(m.get("sigstore_sign", 0)),
                "provenance": int(m.get("provenance", 0)),
                "provenance_disabled": int(m.get("provenance_disabled", 0)),
                "sbom": int(m.get("sbom", 0)),
                "pull_request_target": int(m.get("pull_request_target", 0)),
                "harden_runner": int(m.get("harden_runner", 0)),
                "third_party_action_count": len(m.get("third_party_action_repos") or []),
                "has_registry_attestation": int(rk in repo_has_reg_att),
                "has_uppercase": int(t.get("has_uppercase", 0)),
                "lower_score": t.get("lower_score"),
                "lower_date": t.get("lower_date", ""),
                "canonical_score": t.get("canonical_score"),
                "canonical_date": t.get("canonical_date", ""),
                "case_404_recovered": int(t.get("case_404_recovered", 0)),
                "case_stale_flip": int(t.get("case_stale_flip", 0)),
                "depsdev_score": t.get("depsdev_score"),
                "depsdev_date": t.get("depsdev_date", ""),
                "depsdev_staleness_days": t.get("depsdev_staleness_days"),
                "threshold_5_flip": int(t.get("threshold_5_flip", 0)),
                "live_signed_releases": t.get("live_signed_releases"),
                "live_packaging": t.get("live_packaging"),
                "support_quadrant": quad,
            }
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    # Write repo_capacity_truth.csv
    csv_path = out_dir / "repo_capacity_truth.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(repo_records[0].keys()))
        w.writeheader()
        w.writerows(repo_records)

    # Write package_provenance_audit.json
    pkg_prov_rows = []
    for purl, eco, name, ver, rurl, sc_st, sc_agg, osv_c in pkg_rows:
        pv = pkg_prov.get(purl) or {}
        tr = sc_truth.get(rurl) or {} if rurl else {}
        ver_lag_days = None
        if pv.get("published_at") and tr.get("canonical_date"):
            try:
                d_sc = datetime.strptime(tr["canonical_date"], "%Y-%m-%d")
                d_pub = datetime.strptime(pv["published_at"], "%Y-%m-%d")
                ver_lag_days = (d_sc - d_pub).days
            except ValueError:
                pass
        pkg_prov_rows.append(
            {
                "purl": purl,
                "ecosystem": eco,
                "package": name,
                "version": ver,
                "repo_url": rurl or "",
                "published_at": pv.get("published_at", ""),
                "scorecard_date_live": tr.get("canonical_date", ""),
                "version_lag_days": ver_lag_days,
                "verified_attestations": int(pv.get("verified_attestations", 0)),
                "attestation_types": pv.get("attestation_types", []),
                "live_signed_releases": tr.get("live_signed_releases"),
                "live_packaging": tr.get("live_packaging"),
            }
        )

    payload = {
        "schema_version": "1.0.0",
        "snapshot_date": "2026-12-17",
        "caf_window": list(CAF_WINDOW),
        "total_repos": len(repo_records),
        "repo_records": repo_records,
        "package_provenance": pkg_prov_rows,
        "top_inherited_actions": top_action_scores,
        "vuln_meaning_funnel": funnel,
    }
    (out_dir / "capacity_and_truth_raw.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"[bear-truth] Done! Wrote {csv_path} and capacity_and_truth_raw.json", flush=True)
    return payload


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    collect_full_capacity_and_truth(
        db_path=root / "data" / "bear_warehouse.sqlite",
        dataset_path=root / "data" / "dataset.json",
        go_cohort_path=root / "data" / "go_cohort_8.json",
        out_dir=root / "data",
    )
