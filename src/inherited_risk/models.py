"""Core schemas, Scorecard payload parser, and OSV alias deduplication."""

from __future__ import annotations

import json
import math
import re
from typing import Any

WEEKLY_OMITTED_CHECKS: tuple[str, ...] = (
    "CI-Tests",
    "Contributors",
    "Dependency-Update-Tool",
)


def normalize_github_repo(url: str | None) -> str | None:
    """Normalize any GitHub URL or host/owner/repo string to 'github.com/owner/repo' (lowercase)."""
    if not url:
        return None
    cleaned = url.strip()
    cleaned = re.sub(r"^git\+", "", cleaned)
    cleaned = re.sub(r"^(https?|git|ssh)://", "", cleaned)
    cleaned = re.sub(r"^git@github\.com:", "github.com/", cleaned)
    cleaned = re.sub(r"^www\.github\.com/", "github.com/", cleaned)
    if not cleaned.lower().startswith("github.com/"):
        return None
    parts = cleaned.split("/")
    if len(parts) < 3:
        return None
    owner = parts[1].strip().lower()
    repo = parts[2].strip().lower()
    repo = repo.split("#")[0].split("?")[0]
    repo = re.sub(r"\.git$", "", repo)
    if not owner or not repo:
        return None
    return f"github.com/{owner}/{repo}"


def make_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a standard Package URL (PURL) for GUAC/SBOM joining."""
    eco = ecosystem.lower()
    if eco == "pypi":
        norm_name = re.sub(r"[-_.]+", "-", name).lower()
        return f"pkg:pypi/{norm_name}@{version}"
    if eco == "npm":
        # Scoped npm packages keep %40 encoding in strict PURLs
        if name.startswith("@") and "/" in name:
            scope, pkg = name[1:].split("/", 1)
            return f"pkg:npm/%40{scope}/{pkg}@{version}"
        return f"pkg:npm/{name}@{version}"
    if eco == "cargo":
        return f"pkg:cargo/{name}@{version}"
    return f"pkg:{eco}/{name}@{version}"


def parse_scorecard_payload(raw_text: str) -> dict[str, Any]:
    """Parse an api.scorecard.dev response (JSON or tabular/text fallback).

    Preserves -1 ('inconclusive') as a distinct state rather than coercing it to 0.
    """
    text = (raw_text or "").strip()
    if not text:
        return {
            "status": "no_result",
            "aggregate": None,
            "date": None,
            "scorecard_version": None,
            "checks": {},
            "format": "empty",
        }

    # 1. Standard JSON payload
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if "score" not in data and "checks" not in data:
                # Error JSON payload such as {"code":404,"message":"..."}
                return {
                    "status": "no_result",
                    "aggregate": None,
                    "date": None,
                    "scorecard_version": None,
                    "checks": {},
                    "format": "error_json",
                }
            checks: dict[str, int] = {}
            for chk in data.get("checks") or []:
                cname = chk.get("name")
                cscore = chk.get("score")
                if cname is not None:
                    checks[cname] = -1 if cscore is None else int(cscore)
            agg = data.get("score")
            agg_val = float(agg) if agg is not None and float(agg) >= 0 else None
            return {
                "status": "scored" if agg_val is not None else "inconclusive",
                "aggregate": agg_val,
                "date": data.get("date"),
                "scorecard_version": (data.get("scorecard") or {}).get("version"),
                "checks": checks,
                "format": "json",
            }
        except json.JSONDecodeError:
            pass

    # 2. Plain-text / table fallback (observed on occasional api.scorecard.dev responses)
    agg_match = re.search(r"Aggregate score:\s*([0-9]+(?:\.[0-9]+)?)\s*/\s*10", text)
    checks = {}
    # Table rows look like: "8 / 10  | Code-Review | ..." or "?       | Packaging | ..."
    for line in text.splitlines():
        if "|" not in line:
            continue
        cols = [c.strip() for c in line.split("|")]
        if len(cols) < 2:
            continue
        score_col, name_col = cols[0], cols[1]
        if not name_col or name_col.lower() in ("name", "check", "---"):
            continue
        if score_col.startswith("?") or score_col == "-1":
            checks[name_col] = -1
        else:
            m = re.match(r"^(-?[0-9]+)\s*(?:/\s*10)?$", score_col)
            if m:
                checks[name_col] = int(m.group(1))

    if agg_match or checks:
        agg_val = float(agg_match.group(1)) if agg_match else None
        return {
            "status": "scored" if agg_val is not None else "inconclusive",
            "aggregate": agg_val,
            "date": None,
            "scorecard_version": None,
            "checks": checks,
            "format": "text",
        }

    return {
        "status": "no_result",
        "aggregate": None,
        "date": None,
        "scorecard_version": None,
        "checks": {},
        "format": "unrecognized",
    }


def deduplicate_osv_vulns(vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge cross-database duplicate OSV advisories (e.g. RUSTSEC + GHSA + CVE).

    Uses connected components across `id`, `aliases`, and `upstream` identifiers so
    one underlying defect published in multiple feeds is counted once.
    """
    if not vulns:
        return []

    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            # Prefer canonical IDs reproducibly by lexicographic order
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    records_by_primary: list[tuple[str, set[str], str | None]] = []
    for v in vulns:
        vid = v.get("id")
        if not vid:
            continue
        all_ids = {vid}
        for alias in v.get("aliases") or []:
            if alias:
                all_ids.add(alias)
        for up in v.get("upstream") or []:
            if up:
                all_ids.add(up)
        for ident in all_ids:
            parent.setdefault(ident, ident)
        first = next(iter(all_ids))
        for ident in all_ids:
            union(first, ident)
        records_by_primary.append((vid, all_ids, v.get("published")))

    grouped: dict[str, dict[str, Any]] = {}
    for vid, all_ids, published in records_by_primary:
        comp = find(vid)
        entry = grouped.setdefault(
            comp,
            {"ids": set(), "published_dates": []},
        )
        entry["ids"].update(all_ids)
        if published:
            entry["published_dates"].append(published)

    merged: list[dict[str, Any]] = []
    for comp in sorted(grouped):
        ids_sorted = sorted(grouped[comp]["ids"])
        # Prefer CVE > RUSTSEC > GHSA > PYSEC as display primary ID
        primary = sorted(
            ids_sorted,
            key=lambda s: (
                0 if s.startswith("CVE-") else
                1 if s.startswith("RUSTSEC-") else
                2 if s.startswith("PYSEC-") else
                3 if s.startswith("GHSA-") else 4,
                s,
            ),
        )[0]
        dates = sorted(grouped[comp]["published_dates"])
        merged.append(
            {
                "primary_id": primary,
                "all_ids": ids_sorted,
                "earliest_published": dates[0] if dates else None,
            }
        )
    return sorted(merged, key=lambda r: r["primary_id"])


def coverage_triplet(scores: list[float | None], cutoff: float) -> tuple[int, int, int]:
    """Return (low, scored, observed) where None represents missing/inconclusive score."""
    observed = len(scores)
    scored_vals = [s for s in scores if s is not None and s >= 0]
    low = sum(1 for s in scored_vals if s < cutoff)
    return low, len(scored_vals), observed


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float] | None:
    """Return a 95% Wilson score confidence interval [lo, hi] for proportion k / n."""
    if n <= 0:
        return None
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)


def gini_coefficient(values: list[int | float]) -> float | None:
    """Compute the Gini concentration index over non-negative counts (0 = uniform, ->1 = concentrated)."""
    nums = sorted(float(v) for v in values if v >= 0)
    n = len(nums)
    if n == 0:
        return None
    total = sum(nums)
    if total == 0:
        return 0.0
    weighted = sum((2 * (i + 1) - n - 1) * x for i, x in enumerate(nums))
    return round(weighted / (n * total), 4)
