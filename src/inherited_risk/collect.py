"""Live data collector across deps.dev, Cargo/Syft fallback, Criticality Score, Scorecard, and OSV."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .models import (
    deduplicate_osv_vulns,
    make_purl,
    normalize_github_repo,
    parse_scorecard_payload,
)

USER_AGENT = "openssf-bear-inherited-risk-pilot/0.1 (research prototype)"


def _http_get(url: str, timeout: float = 12.0, retries: int = 2) -> tuple[int, str]:
    """Fetch a URL with retry, returning (http_status, text_or_error)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace") if e.fp else str(e)
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            return e.code, body
        except Exception as e:
            if attempt < retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            return 0, f"network_error:{type(e).__name__}:{e}"
    return 0, "max_retries_exceeded"


def _http_post_json(url: str, payload: dict[str, Any], timeout: float = 20.0) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
        method="POST",
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            return e.code, {"error": str(e)}
        except Exception as e:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            return 0, {"error": str(e)}
    return 0, {"error": "max_retries_exceeded"}


def load_criticality_snapshot(gz_path: Path | None) -> dict[str, float]:
    """Load frozen OpenSSF Criticality Score CSV (20250725_all.csv.gz) keyed by normalized repo."""
    if not gz_path or not gz_path.exists():
        return {}
    scores: dict[str, float] = {}
    with gzip.open(gz_path, "rt", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            repo = normalize_github_repo(row.get("url") or row.get("repo.url"))
            raw_score = row.get("default_score") or row.get("criticality_score")
            if repo and raw_score:
                try:
                    scores[repo] = float(raw_score)
                except ValueError:
                    continue
    return scores


def fetch_depsdev_graph(ecosystem: str, name: str, version: str) -> dict[str, Any]:
    """Query deps.dev v3 GetDependencies and compute shortest non-dev dependency depths."""
    sys_enc = urllib.parse.quote(ecosystem.lower(), safe="")
    pkg_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"https://api.deps.dev/v3/systems/{sys_enc}/packages/{pkg_enc}/versions/{ver_enc}:dependencies"
    status, body = _http_get(url)
    if status != 200:
        return {
            "ok": False,
            "http_status": status,
            "error": f"http_{status}:{body[:140].strip()}",
            "nodes": [],
            "edges": [],
        }
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return {
            "ok": False,
            "http_status": status,
            "error": "invalid_json",
            "nodes": [],
            "edges": [],
        }

    graph_err = (payload.get("error") or "").strip()
    raw_nodes = payload.get("nodes") or []
    if graph_err or len(raw_nodes) == 0:
        return {
            "ok": False,
            "http_status": status,
            "error": graph_err or "empty_nodes",
            "nodes": [],
            "edges": [],
        }

    # Build adjacency over non-dev edges and BFS shortest depths from root index 0
    adj: dict[int, list[tuple[int, str]]] = {}
    for edge in payload.get("edges") or []:
        u = int(edge.get("fromNode", 0))
        v = int(edge.get("toNode", 0))
        req = edge.get("requirement") or ""
        adj.setdefault(u, []).append((v, req))

    depths: dict[int, int] = {0: 0}
    queue: deque[int] = deque([0])
    while queue:
        curr = queue.popleft()
        for nxt, _ in adj.get(curr, []):
            if nxt not in depths:
                depths[nxt] = depths[curr] + 1
                queue.append(nxt)

    parsed_nodes: list[dict[str, Any]] = []
    idx_to_key: dict[int, tuple[str, str]] = {}
    for idx, n in enumerate(raw_nodes):
        if idx not in depths:
            continue
        vk = n.get("versionKey") or {}
        n_name = vk.get("name") or ""
        n_ver = vk.get("version") or ""
        if not n_name or not n_ver:
            continue
        idx_to_key[idx] = (n_name, n_ver)
        parsed_nodes.append(
            {
                "ecosystem": ecosystem.upper(),
                "name": n_name,
                "version": n_ver,
                "depth": depths[idx],
                "dep_kind": "self" if idx == 0 else ("direct" if depths[idx] == 1 else "transitive"),
            }
        )

    parsed_edges: list[dict[str, str]] = []
    for u, targets in adj.items():
        if u not in idx_to_key:
            continue
        src_name, src_ver = idx_to_key[u]
        for v, _ in targets:
            if v in idx_to_key:
                dst_name, dst_ver = idx_to_key[v]
                parsed_edges.append(
                    {
                        "from": make_purl(ecosystem, src_name, src_ver),
                        "to": make_purl(ecosystem, dst_name, dst_ver),
                    }
                )

    return {
        "ok": True,
        "http_status": status,
        "error": "",
        "nodes": parsed_nodes,
        "edges": parsed_edges,
    }


def resolve_cargo_fallback(
    name: str,
    version: str,
    sbom_out_dir: Path | None = None,
) -> dict[str, Any]:
    """First-party Rust fallback when deps.dev fails on Cargo:

    1. Creates a minimal synthetic crate pinning `<name> = "=<version>"` under [dependencies]
       (runtime dependencies only; excludes target crate's [dev-dependencies]).
    2. Resolves Cargo.lock via `cargo generate-lockfile` + `cargo metadata --format-version 1`.
    3. Extracts runtime ('normal') transitive graph with exact BFS shortest depths and repository URLs.
    4. Runs `syft` (`rust-cargo-lock-cataloger`) on Cargo.lock if installed, emitting a CycloneDX SBOM.
    """
    cargo_bin = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
    if not Path(cargo_bin).exists():
        return {"ok": False, "error": "cargo_not_installed", "nodes": [], "edges": [], "repo_map": {}}

    with tempfile.TemporaryDirectory(prefix="bear_cargo_") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "lib.rs").write_text("// synthetic wrapper\n", encoding="utf-8")
        cargo_toml = (
            '[package]\n'
            'name = "bear-synthetic-probe"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n\n'
            '[dependencies]\n'
            f'{name} = "={version}"\n'
        )
        (tmp_path / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")

        gen = subprocess.run(
            [cargo_bin, "generate-lockfile"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if gen.returncode != 0:
            return {
                "ok": False,
                "error": f"cargo_lockfile_failed:{gen.stderr.strip()[:140]}",
                "nodes": [],
                "edges": [],
                "repo_map": {},
            }

        meta_proc = subprocess.run(
            [cargo_bin, "metadata", "--format-version", "1", "--locked"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if meta_proc.returncode != 0:
            return {
                "ok": False,
                "error": f"cargo_metadata_failed:{meta_proc.stderr.strip()[:140]}",
                "nodes": [],
                "edges": [],
                "repo_map": {},
            }

        meta = json.loads(meta_proc.stdout)
        pkgs_by_id: dict[str, dict[str, Any]] = {p["id"]: p for p in meta.get("packages") or []}
        target_id: str | None = None
        repo_map: dict[tuple[str, str], str] = {}
        for pid, pkg in pkgs_by_id.items():
            pname, pver = pkg.get("name"), pkg.get("version")
            if pname == name and pver == version:
                target_id = pid
            norm_repo = normalize_github_repo(pkg.get("repository"))
            if pname and pver and norm_repo:
                repo_map[(pname, pver)] = norm_repo

        if not target_id:
            return {
                "ok": False,
                "error": "target_crate_not_found_in_metadata",
                "nodes": [],
                "edges": [],
                "repo_map": repo_map,
            }

        # Runtime ('normal') adjacency from cargo resolve
        adj_normal: dict[str, list[str]] = {}
        for rnode in (meta.get("resolve") or {}).get("nodes") or []:
            nid = rnode["id"]
            targets: list[str] = []
            for dep in rnode.get("deps") or []:
                dep_kinds = dep.get("dep_kinds") or []
                is_normal = any((dk.get("kind") is None) for dk in dep_kinds) or not dep_kinds
                if is_normal:
                    targets.append(dep["pkg"])
            adj_normal[nid] = targets

        depths: dict[str, int] = {target_id: 0}
        queue: deque[str] = deque([target_id])
        while queue:
            curr = queue.popleft()
            for nxt in adj_normal.get(curr, []):
                if nxt not in depths:
                    depths[nxt] = depths[curr] + 1
                    queue.append(nxt)

        nodes: list[dict[str, Any]] = []
        for pid, d in sorted(depths.items(), key=lambda kv: (kv[1], kv[0])):
            pkg = pkgs_by_id[pid]
            nodes.append(
                {
                    "ecosystem": "CARGO",
                    "name": pkg["name"],
                    "version": pkg["version"],
                    "depth": d,
                    "dep_kind": "self" if d == 0 else ("direct" if d == 1 else "transitive"),
                }
            )

        edges: list[dict[str, str]] = []
        for pid, targets in adj_normal.items():
            if pid not in depths:
                continue
            sp = pkgs_by_id[pid]
            for tid in targets:
                if tid in depths:
                    dp = pkgs_by_id[tid]
                    edges.append(
                        {
                            "from": make_purl("CARGO", sp["name"], sp["version"]),
                            "to": make_purl("CARGO", dp["name"], dp["version"]),
                        }
                    )

        # Optional Syft CycloneDX SBOM generation from Cargo.lock
        syft_info: dict[str, Any] = {"ran": False, "component_count": None}
        syft_bin = os.environ.get("SYFT_BIN") or shutil.which("syft")
        if syft_bin and Path(syft_bin).exists():
            lock_file = tmp_path / "Cargo.lock"
            syft_proc = subprocess.run(
                [syft_bin, f"file:{lock_file}", "-o", "cyclonedx-json", "-q"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if syft_proc.returncode == 0 and syft_proc.stdout.strip().startswith("{"):
                cdx = json.loads(syft_proc.stdout)
                comps = [
                    c for c in (cdx.get("components") or [])
                    if c.get("name") != "bear-synthetic-probe"
                ]
                syft_info = {
                    "ran": True,
                    "component_count": len(comps),
                    "bom_format": cdx.get("bomFormat"),
                    "spec_version": cdx.get("specVersion"),
                }
                if sbom_out_dir:
                    sbom_out_dir.mkdir(parents=True, exist_ok=True)
                    out_file = sbom_out_dir / f"cargo_{name}_{version}.cdx.json"
                    out_file.write_text(json.dumps(cdx, indent=2), encoding="utf-8")

        return {
            "ok": True,
            "error": "",
            "nodes": nodes,
            "edges": edges,
            "repo_map": repo_map,
            "syft": syft_info,
        }


def resolve_repo_url(ecosystem: str, name: str, version: str) -> tuple[str | None, str]:
    """Map (ecosystem, package, version) to normalized github.com/owner/repo + provenance."""
    eco = ecosystem.lower()
    sys_enc = urllib.parse.quote(eco, safe="")
    pkg_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")

    # 1. deps.dev version metadata links
    st, body = _http_get(f"https://api.deps.dev/v3/systems/{sys_enc}/packages/{pkg_enc}/versions/{ver_enc}")
    if st == 200:
        try:
            d = json.loads(body)
            for link in d.get("links") or []:
                if link.get("label") == "SOURCE_REPO":
                    norm = normalize_github_repo(link.get("url"))
                    if norm:
                        return norm, "depsdev"
                    if link.get("url"):
                        return None, "non_github_repo"
        except json.JSONDecodeError:
            pass

    # 2. First-party registry fallback
    if eco == "cargo":
        st, body = _http_get(f"https://crates.io/api/v1/crates/{pkg_enc}")
        if st == 200:
            try:
                cr = (json.loads(body).get("crate") or {})
                norm = normalize_github_repo(cr.get("repository") or cr.get("homepage"))
                if norm:
                    return norm, "crates_io"
            except json.JSONDecodeError:
                pass
    elif eco == "pypi":
        st, body = _http_get(f"https://pypi.org/pypi/{pkg_enc}/{ver_enc}/json")
        if st == 200:
            try:
                info = json.loads(body).get("info") or {}
                candidates = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
                for cand in candidates:
                    norm = normalize_github_repo(cand)
                    if norm:
                        return norm, "pypi_json"
            except json.JSONDecodeError:
                pass
    elif eco == "npm":
        st, body = _http_get(f"https://registry.npmjs.org/{pkg_enc}/{ver_enc}")
        if st == 200:
            try:
                info = json.loads(body)
                repo_field = info.get("repository")
                rurl = repo_field.get("url") if isinstance(repo_field, dict) else repo_field
                norm = normalize_github_repo(rurl or info.get("homepage"))
                if norm:
                    return norm, "npm_registry"
            except json.JSONDecodeError:
                pass

    return None, "unmapped"


def fetch_scorecard(repo: str, cache_dir: Path | None = None) -> dict[str, Any]:
    """Query api.scorecard.dev for a normalized github.com/owner/repo with optional disk cache."""
    cache_file: Path | None = None
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(repo.encode("utf-8")).hexdigest()[:16]
        safe = repo.replace("/", "__")
        cache_file = cache_dir / f"sc_{safe}_{key}.json"
        if cache_file.exists():
            return json.loads(cache_file.read_text(encoding="utf-8"))

    status, raw = _http_get(f"https://api.scorecard.dev/projects/{repo}")
    if status == 404:
        parsed = {
            "status": "no_result",
            "http_status": 404,
            "aggregate": None,
            "date": None,
            "scorecard_version": None,
            "checks": {},
            "format": "http_404",
        }
    elif status != 200:
        parsed = {
            "status": "error",
            "http_status": status,
            "aggregate": None,
            "date": None,
            "scorecard_version": None,
            "checks": {},
            "format": f"http_{status}",
        }
    else:
        parsed = parse_scorecard_payload(raw)
        parsed["http_status"] = 200

    if cache_file and parsed["status"] != "error":
        cache_file.write_text(json.dumps(parsed), encoding="utf-8")
    return parsed


def fetch_osv_batch(nodes: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    """Batch query api.osv.dev/v1/querybatch and return deduplicated advisories per (eco, name, ver)."""
    osv_eco_map = {"CARGO": "crates.io", "PYPI": "PyPI", "NPM": "npm"}
    unique_nodes = sorted(set(nodes))
    results: dict[tuple[str, str, str], list[dict[str, Any]]] = {n: [] for n in unique_nodes}

    # OSV querybatch returns minimal {id, modified}; follow up unique vuln IDs for aliases/published dates
    vuln_ids_by_node: dict[tuple[str, str, str], list[str]] = {n: [] for n in unique_nodes}
    all_vuln_ids: set[str] = set()

    chunk_size = 400
    for start in range(0, len(unique_nodes), chunk_size):
        chunk = unique_nodes[start : start + chunk_size]
        queries = [
            {"package": {"ecosystem": osv_eco_map[eco], "name": name}, "version": ver}
            for eco, name, ver in chunk
        ]
        st, resp = _http_post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
        if st == 200 and isinstance(resp, dict):
            batch_res = resp.get("results") or []
            for node_key, item in zip(chunk, batch_res):
                vids = [v["id"] for v in (item.get("vulns") or []) if v.get("id")]
                vuln_ids_by_node[node_key] = vids
                all_vuln_ids.update(vids)

    # Fetch full advisory details concurrently so alias deduplication has aliases/published dates
    vuln_details: dict[str, dict[str, Any]] = {}
    if all_vuln_ids:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {
                pool.submit(_http_get, f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid, safe='')}"): vid
                for vid in sorted(all_vuln_ids)
            }
            for fut in as_completed(futs):
                vid = futs[fut]
                st, body = fut.result()
                if st == 200:
                    try:
                        vuln_details[vid] = json.loads(body)
                    except json.JSONDecodeError:
                        vuln_details[vid] = {"id": vid}
                else:
                    vuln_details[vid] = {"id": vid}

    for node_key, vids in vuln_ids_by_node.items():
        raw_records = [vuln_details.get(vid, {"id": vid}) for vid in vids]
        results[node_key] = deduplicate_osv_vulns(raw_records)

    return results


def run_collection(
    sample_path: Path,
    out_dir: Path,
    criticality_gz: Path | None = None,
) -> dict[str, Any]:
    """Execute end-to-end multi-ecosystem collection and write tidy CSV/JSON dataset."""
    sample = json.loads(sample_path.read_text(encoding="utf-8"))
    projects = sample["projects"]
    retrieved_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    crit_map = load_criticality_snapshot(criticality_gz)
    cache_dir = out_dir / "raw_cache"
    sbom_dir = out_dir / "sboms"
    out_dir.mkdir(parents=True, exist_ok=True)

    root_records: list[dict[str, Any]] = []
    all_edges: list[dict[str, str]] = []
    pre_mapped_repos: dict[tuple[str, str, str], tuple[str, str]] = {}
    observed_nodes_set: set[tuple[str, str, str]] = set()

    for proj in projects:
        eco = proj["ecosystem"].upper()
        name = proj["name"]
        ver = proj["version"]
        stratum = proj["stratum"]
        hint = normalize_github_repo(proj.get("repo_hint"))
        if hint:
            pre_mapped_repos[(eco, name, ver)] = (hint, "sample_verified_hint")

        dd = fetch_depsdev_graph(eco, name, ver)
        depsdev_status = "ok" if dd["ok"] else f"error:{dd['error']}"
        depsdev_dep_count = max(0, len(dd["nodes"]) - 1) if dd["ok"] else None
        graph_source = "depsdev"
        final_status = depsdev_status
        nodes = dd["nodes"]
        edges = dd["edges"]
        syft_meta: dict[str, Any] = {"ran": False, "component_count": None}

        # For CARGO, always resolve runtime-only closure via Cargo.lock + cargo metadata + Syft:
        # 1) deps.dev fails on 4/8 crates ("no candidates found"), and
        # 2) where deps.dev succeeds (e.g. humantime@2.1.0), its :dependencies graph expands root
        #    [dev-dependencies] without edge-kind labels, inflating runtime inherited risk.
        if eco == "CARGO":
            fb = resolve_cargo_fallback(name, ver, sbom_out_dir=sbom_dir)
            if fb["ok"]:
                graph_source = "cargo_lock_syft"
                final_status = "ok" if dd["ok"] else "ok_via_fallback"
                nodes = fb["nodes"]
                edges = fb["edges"]
                syft_meta = fb.get("syft") or syft_meta
                for (cname, cver), crepo in fb["repo_map"].items():
                    pre_mapped_repos.setdefault(("CARGO", cname, cver), (crepo, "cargo_metadata"))
            elif not dd["ok"]:
                graph_source = "none"
                final_status = f"fallback_error:{fb['error']}"

        if not nodes:
            nodes = [{"ecosystem": eco, "name": name, "version": ver, "depth": 0, "dep_kind": "self"}]

        for n in nodes:
            observed_nodes_set.add((n["ecosystem"], n["name"], n["version"]))
        all_edges.extend(edges)

        root_records.append(
            {
                "project_id": f"{eco.lower()}:{name}@{ver}",
                "ecosystem": eco,
                "name": name,
                "version": ver,
                "stratum": stratum,
                "retrieved_at": retrieved_at,
                "depsdev_graph_status": depsdev_status,
                "depsdev_reported_deps": depsdev_dep_count,
                "dep_graph_source": graph_source,
                "dep_graph_status": final_status,
                "syft_ran": syft_meta["ran"],
                "syft_component_count": syft_meta["component_count"],
                "nodes": nodes,
            }
        )

    # Resolve GitHub repositories for all unique (eco, name, ver)
    repo_lookup: dict[tuple[str, str, str], tuple[str | None, str]] = dict(pre_mapped_repos)
    to_resolve = [nk for nk in sorted(observed_nodes_set) if nk not in repo_lookup]
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(resolve_repo_url, eco, nm, vr): (eco, nm, vr) for eco, nm, vr in to_resolve}
        for fut in as_completed(futs):
            nk = futs[fut]
            repo_lookup[nk] = fut.result()

    # Fetch Scorecard for all unique normalized GitHub repos
    unique_repos = sorted({r for r, _ in repo_lookup.values() if r})
    scorecard_by_repo: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(fetch_scorecard, repo, cache_dir): repo for repo in unique_repos}
        for fut in as_completed(futs):
            repo = futs[fut]
            scorecard_by_repo[repo] = fut.result()

    # Batch query OSV across all unique package versions
    osv_by_node = fetch_osv_batch(sorted(observed_nodes_set))

    # Assemble tidy node table & root table
    node_rows: list[dict[str, Any]] = []
    for eco, nm, vr in sorted(observed_nodes_set):
        repo, repo_src = repo_lookup.get((eco, nm, vr), (None, "unmapped"))
        if not repo:
            sc_status = "not_github" if repo_src == "non_github_repo" else "unmapped_repo"
            sc_agg = None
            sc_checks: dict[str, int] = {}
            sc_ver = None
            sc_date = None
            sc_fmt = "none"
        else:
            sc = scorecard_by_repo[repo]
            sc_status = sc["status"]
            sc_agg = sc["aggregate"]
            sc_checks = sc["checks"]
            sc_ver = sc["scorecard_version"]
            sc_date = sc["date"]
            sc_fmt = sc["format"]

        crit_score = crit_map.get(repo) if repo else None
        vulns = osv_by_node.get((eco, nm, vr), [])
        owner = repo.split("/")[1] if repo and "/" in repo else None

        node_rows.append(
            {
                "purl": make_purl(eco, nm, vr),
                "ecosystem": eco,
                "package": nm,
                "version": vr,
                "repo_url": repo or "",
                "repo_owner": owner or "",
                "repo_mapping_source": repo_src,
                "in_criticality_snapshot": bool(crit_score is not None),
                "criticality_score_202507": crit_score,
                "scorecard_status": sc_status,
                "scorecard_aggregate": sc_agg,
                "scorecard_checks": sc_checks,
                "scorecard_version": sc_ver,
                "scorecard_date": sc_date,
                "scorecard_format": sc_fmt,
                "osv_vuln_count": len(vulns),
                "osv_primary_ids": [v["primary_id"] for v in vulns],
                "osv_all_merged_ids": [aid for v in vulns for aid in v["all_ids"]],
            }
        )

    dataset = {
        "schema_version": "0.1.0",
        "retrieved_at": retrieved_at,
        "criticality_snapshot_loaded": bool(crit_map),
        "criticality_snapshot_repo_count": len(crit_map),
        "roots": root_records,
        "nodes": node_rows,
        "edges": sorted({(e["from"], e["to"]) for e in all_edges}),
    }
    (out_dir / "dataset.json").write_text(json.dumps(dataset, indent=2), encoding="utf-8")
    return dataset
