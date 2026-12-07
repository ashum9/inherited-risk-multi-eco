"""Defined-sample Cargo dev-dependency leakage audit, ground-truth table, and SBOM completeness check.

Implements:
- Measured dev-dependency leakage rate over a deterministic M=50 Cargo sample (crates.io ground truth vs deps.dev).
- Ground-truth comparison per Cargo root: deps.dev transitive count, count after dropping root dev edges,
  cargo metadata runtime counts (normal vs normal+build), and Syft CycloneDX library component count.
- Side-by-side runtime-only vs deps.dev all-edges OSV & Scorecard delta on Cargo roots where deps.dev succeeds.
- Full raw response caching under data/raw/cargo_audit/ so offline replay needs zero network calls.
"""

from __future__ import annotations

from collections import deque
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time
from typing import Any
import urllib.parse

from .collect import _http_get, fetch_osv_batch, fetch_scorecard, resolve_repo_url
from .models import make_purl, wilson_ci


def select_cargo_audit_sample(dataset: dict[str, Any], target_size: int = 50) -> list[dict[str, str]]:
    """Deterministically select M unique Cargo crates (all Cargo roots + evenly spaced closure crates).

    Selection rule (reproducible, zero cherry-picking):
    1. Include all Cargo roots from dataset['roots'] (8 crates).
    2. From the remaining unique Cargo crate names in dataset['nodes'], keep one version per crate
       (lexicographically highest version string) sorted alphabetically by crate name.
    3. Pick evenly spaced indices across the sorted pool to reach target_size.
    """
    selected: list[dict[str, str]] = []
    seen_names: set[str] = set()

    for r in dataset["roots"]:
        if r["ecosystem"] == "CARGO":
            selected.append({"name": r["name"], "version": r["version"], "source_group": "pilot_root"})
            seen_names.add(r["name"])

    pool_by_name: dict[str, str] = {}
    for n in dataset["nodes"]:
        if n["ecosystem"] != "CARGO":
            continue
        pkg, ver = n["package"], n["version"]
        if pkg in seen_names:
            continue
        if pkg not in pool_by_name or ver > pool_by_name[pkg]:
            pool_by_name[pkg] = ver

    sorted_pool = sorted(pool_by_name.items())
    need = max(0, target_size - len(selected))
    if need >= len(sorted_pool):
        chosen = sorted_pool
    elif need == 1:
        chosen = [sorted_pool[0]]
    else:
        chosen = [
            sorted_pool[round(i * (len(sorted_pool) - 1) / (need - 1))]
            for i in range(need)
        ]

    for pkg, ver in chosen:
        selected.append({"name": pkg, "version": ver, "source_group": "closure_sample"})
    return selected


def _safe_key(name: str, version: str) -> str:
    return f"{name}__{version}".replace("/", "_")


def fetch_or_load_crates_io_deps(
    name: str,
    version: str,
    cache_dir: Path,
    offline: bool = False,
) -> dict[str, Any]:
    """Fetch crates.io declared dependencies (normal, build, dev) with disk cache and 1.05s rate limit."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"{_safe_key(name, version)}.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    if offline:
        raise FileNotFoundError(f"Offline replay missing cached crates.io manifest: {path}")

    pkg_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"https://crates.io/api/v1/crates/{pkg_enc}/{ver_enc}/dependencies"
    status, body = _http_get(url, timeout=15.0)
    time.sleep(1.05)  # Respect crates.io 1 req/sec crawler policy
    record = {
        "source": "crates.io",
        "url": url,
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "http_status": status,
        "body": json.loads(body) if status == 200 and body.strip().startswith("{") else {"raw": body[:300]},
    }
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def fetch_or_load_depsdev_graph(
    name: str,
    version: str,
    cache_dir: Path,
    offline: bool = False,
) -> dict[str, Any]:
    """Fetch raw deps.dev v3 :dependencies payload with disk cache."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"{_safe_key(name, version)}.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    if offline:
        raise FileNotFoundError(f"Offline replay missing cached deps.dev graph: {path}")

    pkg_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    url = f"https://api.deps.dev/v3/systems/cargo/packages/{pkg_enc}/versions/{ver_enc}:dependencies"
    status, body = _http_get(url, timeout=15.0)
    record = {
        "source": "deps.dev",
        "url": url,
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "http_status": status,
        "body": json.loads(body) if status == 200 and body.strip().startswith("{") else {"raw": body[:300]},
    }
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def parse_crates_io_manifest(record: dict[str, Any]) -> dict[str, Any]:
    """Partition crates.io declared dependencies into normal, build, dev, and strictly dev-only sets."""
    deps = (record.get("body") or {}).get("dependencies") or []
    normal_req: set[str] = set()
    normal_opt: set[str] = set()
    build_req: set[str] = set()
    build_opt: set[str] = set()
    dev_all: set[str] = set()

    for d in deps:
        cid = d.get("crate_id")
        if not cid:
            continue
        kind = (d.get("kind") or "normal").lower()
        opt = bool(d.get("optional"))
        if kind == "dev":
            dev_all.add(cid)
        elif kind == "build":
            (build_opt if opt else build_req).add(cid)
        else:
            (normal_opt if opt else normal_req).add(cid)

    non_dev = normal_req | normal_opt | build_req | build_opt
    dev_only = dev_all - non_dev
    return {
        "normal_required": sorted(normal_req),
        "normal_optional": sorted(normal_opt),
        "build_required": sorted(build_req),
        "build_optional": sorted(build_opt),
        "dev_declared": sorted(dev_all),
        "dev_only": sorted(dev_only),
    }


def inspect_depsdev_against_manifest(
    dd_record: dict[str, Any],
    manifest: dict[str, Any],
) -> dict[str, Any]:
    """Compare deps.dev :dependencies graph against crates.io ground truth and simulate Option (b) filtering."""
    body = dd_record.get("body") or {}
    if dd_record.get("http_status") != 200:
        return {
            "depsdev_status": "error",
            "depsdev_error": f"http_{dd_record.get('http_status')}",
            "depsdev_transitive_count": None,
            "depsdev_direct_count": None,
            "depsdev_direct_names": [],
            "leaked_direct_dev_names": [],
            "leaks_dev_deps": False,
            "depsdev_after_dropping_root_dev_count": None,
            "extra_nodes_from_dev_leak": None,
            "all_dep_pairs": [],
        }

    err = (body.get("error") or "").strip()
    raw_nodes = body.get("nodes") or []
    raw_edges = body.get("edges") or []
    if err or not raw_nodes:
        return {
            "depsdev_status": "error",
            "depsdev_error": err or "empty_nodes",
            "depsdev_transitive_count": None,
            "depsdev_direct_count": None,
            "depsdev_direct_names": [],
            "leaked_direct_dev_names": [],
            "leaks_dev_deps": False,
            "depsdev_after_dropping_root_dev_count": None,
            "extra_nodes_from_dev_leak": None,
            "all_dep_pairs": [],
        }

    idx_to_pair: dict[int, tuple[str, str]] = {}
    for idx, node in enumerate(raw_nodes):
        vk = node.get("versionKey") or {}
        idx_to_pair[idx] = (vk.get("name") or "", vk.get("version") or "")

    adj: dict[int, list[int]] = {}
    direct_idxs: set[int] = set()
    for edge in raw_edges:
        u = int(edge.get("fromNode", 0))
        v = int(edge.get("toNode", 0))
        adj.setdefault(u, []).append(v)
        if u == 0:
            direct_idxs.add(v)

    for idx, node in enumerate(raw_nodes):
        if idx != 0 and node.get("relation") == "DIRECT":
            direct_idxs.add(idx)

    # Full reachable count from node 0
    seen_all: set[int] = {0}
    q: deque[int] = deque([0])
    while q:
        curr = q.popleft()
        for nxt in adj.get(curr, []):
            if nxt not in seen_all:
                seen_all.add(nxt)
                q.append(nxt)

    direct_names = sorted({idx_to_pair[i][0] for i in direct_idxs if i in idx_to_pair and idx_to_pair[i][0]})
    dev_only_set = set(manifest["dev_only"])
    leaked_direct = sorted(n for n in direct_names if n in dev_only_set)

    # Option (b): drop first-hop edges from root 0 whose target crate name is dev-only in crates.io
    seen_filtered: set[int] = {0}
    qf: deque[int] = deque([0])
    while qf:
        curr = qf.popleft()
        for nxt in adj.get(curr, []):
            if curr == 0 and idx_to_pair.get(nxt, ("", ""))[0] in dev_only_set:
                continue
            if nxt not in seen_filtered:
                seen_filtered.add(nxt)
                qf.append(nxt)

    total_deps = max(0, len(seen_all) - 1)
    filtered_deps = max(0, len(seen_filtered) - 1)
    all_dep_pairs = sorted({idx_to_pair[i] for i in seen_all if i != 0 and idx_to_pair[i][0]})
    filtered_dep_pairs = sorted({idx_to_pair[i] for i in seen_filtered if i != 0 and idx_to_pair[i][0]})

    return {
        "depsdev_status": "ok",
        "depsdev_error": "",
        "depsdev_transitive_count": total_deps,
        "depsdev_direct_count": len(direct_names),
        "depsdev_direct_names": direct_names,
        "leaked_direct_dev_names": leaked_direct,
        "leaks_dev_deps": bool(leaked_direct),
        "depsdev_after_dropping_root_dev_count": filtered_deps,
        "extra_nodes_from_dev_leak": total_deps - filtered_deps,
        "all_dep_pairs": all_dep_pairs,
        "filtered_dep_pairs": filtered_dep_pairs,
    }


def filter_depsdev_cargo_tree(
    name: str,
    version: str,
    out_dir: Path,
    live: bool = False,
) -> dict[str, Any]:
    """Standalone helper & CLI backend: strip root dev-only edges from a deps.dev Cargo tree."""
    raw_base = out_dir / "raw" / "cargo_audit"
    offline = not live
    cio_rec = fetch_or_load_crates_io_deps(name, version, raw_base / "crates_io", offline=offline)
    dd_rec = fetch_or_load_depsdev_graph(name, version, raw_base / "depsdev", offline=offline)
    manifest = parse_crates_io_manifest(cio_rec)
    cmp = inspect_depsdev_against_manifest(dd_rec, manifest)
    return {
        "crate": f"{name}@{version}",
        "depsdev_status": cmp["depsdev_status"],
        "depsdev_error": cmp["depsdev_error"],
        "crates_io_dev_only": manifest["dev_only"],
        "crates_io_optional_normal": manifest["normal_optional"],
        "depsdev_transitive_count": cmp["depsdev_transitive_count"],
        "leaked_direct_dev_names": cmp["leaked_direct_dev_names"],
        "depsdev_after_dropping_root_dev_count": cmp["depsdev_after_dropping_root_dev_count"],
        "extra_nodes_removed": cmp["extra_nodes_from_dev_leak"],
        "filtered_dependencies": [f"{n}@{v}" for n, v in (cmp.get("filtered_dep_pairs") or [])],
    }


def inspect_cargo_metadata_normal_and_build(
    name: str,
    version: str,
    sbom_dir: Path | None = None,
) -> dict[str, Any]:
    """Resolve runtime counts via cargo tree --edges normal, cargo metadata, Cargo.lock, and Syft."""
    cargo_bin = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
    if not Path(cargo_bin).exists():
        return {"ok": False, "error": "cargo_not_installed"}

    with tempfile.TemporaryDirectory(prefix="bear_audit_") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "lib.rs").write_text("// probe\n", encoding="utf-8")
        (tmp_path / "Cargo.toml").write_text(
            '[package]\nname = "bear-synthetic-probe"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[dependencies]\n{name} = "={version}"\n',
            encoding="utf-8",
        )
        gen = subprocess.run([cargo_bin, "generate-lockfile"], cwd=tmp_path, capture_output=True, text=True, timeout=90)
        if gen.returncode != 0:
            return {"ok": False, "error": gen.stderr.strip()[:140]}

        # 1. cargo tree --edges normal --prefix none --locked (host platform normal edges)
        tree_proc = subprocess.run(
            [cargo_bin, "tree", "--edges", "normal", "--prefix", "none", "--locked", "--format", "{p}"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        cargo_tree_normal_count: int | None = None
        if tree_proc.returncode == 0:
            tree_pkgs: set[tuple[str, str]] = set()
            for raw_line in tree_proc.stdout.splitlines():
                parts = raw_line.strip().split()
                if len(parts) >= 2:
                    p_nm, p_vr = parts[0], parts[1].lstrip("v")
                    if p_nm != "bear-synthetic-probe" and not (p_nm == name and p_vr == version):
                        tree_pkgs.add((p_nm, p_vr))
            cargo_tree_normal_count = len(tree_pkgs)

        # 2. Cargo.lock [[package]] count (excludes synthetic wrapper and root crate)
        lock_text = (tmp_path / "Cargo.lock").read_text(encoding="utf-8")
        lock_pkg_blocks = lock_text.count("[[package]]")
        cargo_lock_dep_count = max(0, lock_pkg_blocks - 2)

        # 3. cargo metadata --format-version 1 --locked (target-agnostic normal & normal+build)
        meta_proc = subprocess.run(
            [cargo_bin, "metadata", "--format-version", "1", "--locked"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if meta_proc.returncode != 0:
            return {"ok": False, "error": meta_proc.stderr.strip()[:140]}

        meta = json.loads(meta_proc.stdout)
        pkgs_by_id = {p["id"]: p for p in meta.get("packages") or []}
        target_id = next(
            (pid for pid, p in pkgs_by_id.items() if p["name"] == name and p["version"] == version),
            None,
        )
        if not target_id:
            return {"ok": False, "error": "target_not_found"}

        def reachable(include_build: bool) -> set[tuple[str, str]]:
            adj: dict[str, list[str]] = {}
            for rn in (meta.get("resolve") or {}).get("nodes") or []:
                targets: list[str] = []
                for dep in rn.get("deps") or []:
                    kinds = [dk.get("kind") for dk in (dep.get("dep_kinds") or [])]
                    ok_edge = (not kinds) or (None in kinds) or (include_build and "build" in kinds)
                    if ok_edge:
                        targets.append(dep["pkg"])
                adj[rn["id"]] = targets
            seen = {target_id}
            q: deque[str] = deque([target_id])
            while q:
                curr = q.popleft()
                for nxt in adj.get(curr, []):
                    if nxt not in seen:
                        seen.add(nxt)
                        q.append(nxt)
            return {(pkgs_by_id[pid]["name"], pkgs_by_id[pid]["version"]) for pid in seen if pid != target_id}

        normal_deps = reachable(include_build=False)
        normal_build_deps = reachable(include_build=True)

        # 4. Syft CycloneDX SBOM library dep count (read existing SBOM or invoke syft on Cargo.lock)
        syft_dep_count: int | None = None
        sbom_file = sbom_dir / f"cargo_{name}_{version}.cdx.json" if sbom_dir else None
        if sbom_file and sbom_file.exists():
            cdx = json.loads(sbom_file.read_text(encoding="utf-8"))
            libs = {
                (c.get("name"), c.get("version"))
                for c in (cdx.get("components") or [])
                if c.get("type") == "library" and c.get("name") != "bear-synthetic-probe"
            }
            syft_dep_count = max(0, len(libs) - 1)
        else:
            syft_bin = os.environ.get("SYFT_BIN") or shutil.which("syft")
            if syft_bin and Path(syft_bin).exists():
                sp = subprocess.run(
                    [syft_bin, f"file:{tmp_path / 'Cargo.lock'}", "-o", "cyclonedx-json", "-q"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if sp.returncode == 0 and sp.stdout.strip().startswith("{"):
                    cdx = json.loads(sp.stdout)
                    libs = {
                        (c.get("name"), c.get("version"))
                        for c in (cdx.get("components") or [])
                        if c.get("type") == "library" and c.get("name") != "bear-synthetic-probe"
                    }
                    syft_dep_count = max(0, len(libs) - 1)

        return {
            "ok": True,
            "cargo_tree_edges_normal_host_count": cargo_tree_normal_count,
            "normal_dep_count": len(normal_deps),
            "normal_plus_build_dep_count": len(normal_build_deps),
            "cargo_lock_dep_count": cargo_lock_dep_count,
            "syft_library_dep_count": syft_dep_count,
            "build_only_deps": sorted(f"{n}@{v}" for n, v in (normal_build_deps - normal_deps)),
        }


def audit_sbom_completeness(dataset: dict[str, Any], sbom_dir: Path, meta_by_root: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare Syft CycloneDX library components against cargo metadata runtime sets for all Cargo roots."""
    rows: list[dict[str, Any]] = []
    for r in dataset["roots"]:
        if r["ecosystem"] != "CARGO":
            continue
        name, ver = r["name"], r["version"]
        sbom_file = sbom_dir / f"cargo_{name}_{ver}.cdx.json"
        if not sbom_file.exists():
            continue
        cdx = json.loads(sbom_file.read_text(encoding="utf-8"))
        raw_comps = cdx.get("components") or []
        file_comps = [c for c in raw_comps if c.get("type") == "file"]
        lib_comps = [
            c for c in raw_comps
            if c.get("type") == "library" and c.get("name") != "bear-synthetic-probe"
        ]
        syft_libs = {(c.get("name"), c.get("version")) for c in lib_comps}
        meta_normal_with_root = {(n["name"], n["version"]) for n in r["nodes"]}
        extra_in_syft = sorted(f"{n}@{v}" for n, v in (syft_libs - meta_normal_with_root))
        missed_by_syft = sorted(f"{n}@{v}" for n, v in (meta_normal_with_root - syft_libs))
        m_info = meta_by_root.get(f"{name}@{ver}") or {}
        expected_normal_plus_build = (
            1 + m_info["normal_plus_build_dep_count"]
            if m_info.get("ok")
            else len(meta_normal_with_root)
        )
        rows.append(
            {
                "crate": f"{name}@{ver}",
                "cargo_metadata_normal_with_root": len(meta_normal_with_root),
                "cargo_metadata_normal_plus_build_with_root": expected_normal_plus_build,
                "syft_library_components": len(syft_libs),
                "syft_file_components": len(file_comps),
                "syft_cyclonedx_dep_entries": len(cdx.get("dependencies") or []),
                "recall_vs_runtime_normal": round(
                    len(syft_libs & meta_normal_with_root) / len(meta_normal_with_root), 4
                ),
                "missed_runtime_crates": missed_by_syft,
                "extra_crates_in_syft_lockfile": extra_in_syft,
                "extra_reason": "build-dependencies in Cargo.lock (not labeled by kind in lockfile)" if extra_in_syft else "none",
            }
        )
    return rows


def run_cargo_audit(
    dataset_path: Path,
    out_dir: Path,
    offline: bool = False,
    target_size: int = 50,
) -> dict[str, Any]:
    """Execute or replay the M=50 Cargo dev-dependency audit, 8-root ground truth, and OSV/Scorecard delta."""
    ds = json.loads(dataset_path.read_text(encoding="utf-8"))
    raw_base = out_dir / "raw" / "cargo_audit"
    crates_cache = raw_base / "crates_io"
    dd_cache = raw_base / "depsdev"
    meta_cache_file = raw_base / "roots_cargo_metadata.json"
    delta_cache_file = raw_base / "roots_depsdev_risk_delta.json"

    sample = select_cargo_audit_sample(ds, target_size=target_size)
    per_crate_rows: list[dict[str, Any]] = []
    depsdev_trees_for_roots: dict[str, list[tuple[str, str]]] = {}

    for item in sample:
        name, ver, grp = item["name"], item["version"], item["source_group"]
        cio_rec = fetch_or_load_crates_io_deps(name, ver, crates_cache, offline=offline)
        dd_rec = fetch_or_load_depsdev_graph(name, ver, dd_cache, offline=offline)
        manifest = parse_crates_io_manifest(cio_rec)
        cmp = inspect_depsdev_against_manifest(dd_rec, manifest)

        if grp == "pilot_root" and cmp["depsdev_status"] == "ok":
            depsdev_trees_for_roots[f"{name}@{ver}"] = {
                "pairs": cmp["all_dep_pairs"],
                "dd_body": dd_rec.get("body") or {},
                "manifest": manifest,
            }

        per_crate_rows.append(
            {
                "crate": f"{name}@{ver}",
                "name": name,
                "version": ver,
                "source_group": grp,
                "crates_io_normal_required": len(manifest["normal_required"]),
                "crates_io_normal_optional": len(manifest["normal_optional"]),
                "crates_io_build_required": len(manifest["build_required"]),
                "crates_io_build_optional": len(manifest["build_optional"]),
                "crates_io_dev_declared": len(manifest["dev_declared"]),
                "crates_io_dev_only": len(manifest["dev_only"]),
                "depsdev_status": cmp["depsdev_status"],
                "depsdev_error": cmp["depsdev_error"],
                "depsdev_transitive_count": cmp["depsdev_transitive_count"],
                "depsdev_direct_count": cmp["depsdev_direct_count"],
                "leaks_dev_deps": cmp["leaks_dev_deps"],
                "leaked_direct_dev_count": len(cmp["leaked_direct_dev_names"]),
                "leaked_direct_dev_names": ";".join(cmp["leaked_direct_dev_names"]),
                "depsdev_after_dropping_root_dev_count": cmp["depsdev_after_dropping_root_dev_count"],
                "extra_nodes_from_dev_leak": cmp["extra_nodes_from_dev_leak"],
            }
        )

    # 10-crate cargo ground truth (8 pilot roots + proc-macro2@1.0.107 + ring@0.17.14) cached for offline replay
    ten_crate_specs = [
        (r["name"], r["version"])
        for r in ds["roots"]
        if r["ecosystem"] == "CARGO"
    ] + [("proc-macro2", "1.0.107"), ("ring", "0.17.14")]

    if meta_cache_file.exists():
        meta_by_root = json.loads(meta_cache_file.read_text(encoding="utf-8"))
    else:
        if offline:
            raise FileNotFoundError(f"Offline replay missing cached root cargo metadata: {meta_cache_file}")
        meta_by_root = {}
        for c_nm, c_vr in ten_crate_specs:
            key = f"{c_nm}@{c_vr}"
            meta_by_root[key] = inspect_cargo_metadata_normal_and_build(
                c_nm, c_vr, sbom_dir=out_dir / "sboms"
            )
        raw_base.mkdir(parents=True, exist_ok=True)
        meta_cache_file.write_text(json.dumps(meta_by_root, indent=2), encoding="utf-8")

    # Side-by-side OSV & Scorecard delta on Cargo roots where deps.dev succeeded (cached for offline replay)
    nodes_by_purl = {n["purl"]: n for n in ds["nodes"]}
    if delta_cache_file.exists():
        root_risk_deltas = json.loads(delta_cache_file.read_text(encoding="utf-8"))
    else:
        if offline:
            raise FileNotFoundError(f"Offline replay missing cached risk delta: {delta_cache_file}")
        all_dd_nodes = sorted({
            ("CARGO", n, v)
            for info in depsdev_trees_for_roots.values()
            for n, v in info["pairs"]
        })
        osv_dd = fetch_osv_batch(all_dd_nodes)
        scorecard_cache = out_dir / "raw_cache"
        repo_by_pair: dict[tuple[str, str], str | None] = {}
        sc_by_repo: dict[str, dict[str, Any]] = {}
        for _, n, v in all_dd_nodes:
            purl = make_purl("CARGO", n, v)
            if purl in nodes_by_purl:
                repo = nodes_by_purl[purl]["repo_url"] or None
                repo_by_pair[(n, v)] = repo
                if repo and repo not in sc_by_repo:
                    sc_by_repo[repo] = {
                        "status": nodes_by_purl[purl]["scorecard_status"],
                        "aggregate": nodes_by_purl[purl]["scorecard_aggregate"],
                    }
            else:
                repo, _ = resolve_repo_url("CARGO", n, v)
                repo_by_pair[(n, v)] = repo
                if repo and repo not in sc_by_repo:
                    sc_by_repo[repo] = fetch_scorecard(repo, scorecard_cache)

        def _classify_reach(
            target_pair: tuple[str, str],
            runtime_pairs: set[tuple[str, str]],
            dd_body: dict[str, Any],
            manifest: dict[str, Any],
        ) -> str:
            if target_pair in runtime_pairs:
                return "runtime"
            raw_nodes = dd_body.get("nodes") or []
            adj: dict[int, list[int]] = {}
            for edge in dd_body.get("edges") or []:
                adj.setdefault(int(edge.get("fromNode", 0)), []).append(int(edge.get("toNode", 0)))
            dev_only_set = set(manifest["dev_only"])
            opt_set = set(manifest["normal_optional"]) | set(manifest["build_optional"])

            def _reachable_without(skip_first_hops: set[str]) -> bool:
                seen = {0}
                q: deque[int] = deque([0])
                while q:
                    curr = q.popleft()
                    for nxt in adj.get(curr, []):
                        vk = (raw_nodes[nxt].get("versionKey") or {})
                        pair = (vk.get("name") or "", vk.get("version") or "")
                        if curr == 0 and pair[0] in skip_first_hops:
                            continue
                        if pair == target_pair:
                            return True
                        if nxt not in seen:
                            seen.add(nxt)
                            q.append(nxt)
                return False

            if not _reachable_without(dev_only_set):
                return "dev-only"
            if not _reachable_without(opt_set):
                return "optional-non-default"
            return "non-runtime-other"

        root_risk_deltas = []
        for r in ds["roots"]:
            if r["ecosystem"] != "CARGO":
                continue
            rkey = f"{r['name']}@{r['version']}"
            if rkey not in depsdev_trees_for_roots:
                continue
            runtime_pairs = {(n["name"], n["version"]) for n in r["nodes"] if int(n["depth"]) > 0}
            dd_info = depsdev_trees_for_roots[rkey]
            dd_pairs = dd_info["pairs"]

            runtime_osv_pkgs = 0
            runtime_osv_ids = 0
            runtime_low5 = 0
            runtime_scored = 0
            for pn, pv in sorted(runtime_pairs):
                nd = nodes_by_purl[make_purl("CARGO", pn, pv)]
                if nd["osv_vuln_count"] > 0:
                    runtime_osv_pkgs += 1
                    runtime_osv_ids += nd["osv_vuln_count"]
                if nd["scorecard_status"] == "scored" and nd["scorecard_aggregate"] is not None:
                    runtime_scored += 1
                    if nd["scorecard_aggregate"] < 5.0:
                        runtime_low5 += 1

            dd_osv_pkgs = 0
            dd_osv_ids = 0
            dd_low5 = 0
            dd_scored = 0
            advisory_rows = []
            for pn, pv in dd_pairs:
                vulns = osv_dd.get(("CARGO", pn, pv), [])
                reached_via = _classify_reach(
                    (pn, pv), runtime_pairs, dd_info["dd_body"], dd_info["manifest"]
                )
                if vulns:
                    dd_osv_pkgs += 1
                    dd_osv_ids += len(vulns)
                    for vrec in vulns:
                        advisory_rows.append(
                            {
                                "package": f"{pn}@{pv}",
                                "primary_id": vrec["primary_id"],
                                "all_ids": vrec["all_ids"],
                                "reached_via": reached_via,
                            }
                        )
                repo = repo_by_pair.get((pn, pv))
                sc = sc_by_repo.get(repo, {}) if repo else {}
                if sc.get("status") == "scored" and sc.get("aggregate") is not None:
                    dd_scored += 1
                    if sc["aggregate"] < 5.0:
                        dd_low5 += 1

            root_risk_deltas.append(
                {
                    "crate": rkey,
                    "runtime_dep_count": len(runtime_pairs),
                    "depsdev_dep_count": len(dd_pairs),
                    "runtime_low5_scored_obs": [runtime_low5, runtime_scored, len(runtime_pairs)],
                    "depsdev_low5_scored_obs": [dd_low5, dd_scored, len(dd_pairs)],
                    "runtime_osv_affected_packages": runtime_osv_pkgs,
                    "runtime_osv_dedup_advisories": runtime_osv_ids,
                    "depsdev_osv_affected_packages": dd_osv_pkgs,
                    "depsdev_osv_dedup_advisories": dd_osv_ids,
                    "advisories_detail": advisory_rows,
                }
            )
        delta_cache_file.write_text(json.dumps(root_risk_deltas, indent=2), encoding="utf-8")

    # Summary statistics + Wilson 95% CIs
    m_total = len(per_crate_rows)
    err_rows = [row for row in per_crate_rows if row["depsdev_status"] != "ok"]
    ok_rows = [row for row in per_crate_rows if row["depsdev_status"] == "ok"]
    ok_with_dev = [row for row in ok_rows if row["crates_io_dev_only"] > 0]
    leaking_rows = [row for row in ok_rows if row["leaks_dev_deps"]]
    extra_counts = [int(row["extra_nodes_from_dev_leak"]) for row in leaking_rows]

    # Build 8-root ground truth table
    row_by_crate = {row["crate"]: row for row in per_crate_rows}
    sbom_rows = audit_sbom_completeness(ds, out_dir / "sboms", meta_by_root)
    sbom_by_crate = {row["crate"]: row for row in sbom_rows}

    eight_root_ground_truth = []
    ten_crate_ground_truth = []
    root_keys = {f"{r['name']}@{r['version']}" for r in ds["roots"] if r["ecosystem"] == "CARGO"}
    for c_nm, c_vr in ten_crate_specs:
        ckey = f"{c_nm}@{c_vr}"
        arow = row_by_crate[ckey]
        minfo = meta_by_root.get(ckey) or {}
        sinfo = sbom_by_crate.get(ckey) or {}
        syft_deps = minfo.get("syft_library_dep_count")
        if syft_deps is None and sinfo.get("syft_library_components") is not None:
            syft_deps = sinfo["syft_library_components"] - 1
        entry = {
            "crate": ckey,
            "depsdev_status": arow["depsdev_status"],
            "depsdev_error": arow["depsdev_error"],
            "depsdev_transitive": arow["depsdev_transitive_count"],
            "depsdev_after_dropping_root_dev": arow["depsdev_after_dropping_root_dev_count"],
            "cargo_tree_edges_normal_host": minfo.get("cargo_tree_edges_normal_host_count"),
            "cargo_metadata_normal": minfo.get("normal_dep_count"),
            "cargo_metadata_normal_plus_build": minfo.get("normal_plus_build_dep_count"),
            "cargo_lock_deps": minfo.get("cargo_lock_dep_count"),
            "syft_library_deps_excl_root": syft_deps,
            "crates_io_dev_only_count": arow["crates_io_dev_only"],
            "leaked_direct_dev_names": arow["leaked_direct_dev_names"],
        }
        ten_crate_ground_truth.append(entry)
        if ckey in root_keys:
            eight_root_ground_truth.append(entry)

    summary = {
        "audit_date": "2026-12-07",
        "sample_definition": (
            "8 Cargo pilot roots from data/sample.json + 42 evenly spaced unique Cargo crates "
            "from the alphabetically sorted closure of those roots in data/dataset.json (M=50)."
        ),
        "sample_size": m_total,
        "depsdev_error_count": len(err_rows),
        "depsdev_error_rate": round(len(err_rows) / m_total, 4) if m_total else 0.0,
        "depsdev_error_wilson_95ci": list(wilson_ci(len(err_rows), m_total) or []),
        "depsdev_ok_count": len(ok_rows),
        "ok_crates_declaring_dev_only_deps": len(ok_with_dev),
        "leaking_crates_count": len(leaking_rows),
        "leakage_rate_among_all_sampled": round(len(leaking_rows) / m_total, 4) if m_total else 0.0,
        "leakage_rate_among_all_sampled_wilson_95ci": list(wilson_ci(len(leaking_rows), m_total) or []),
        "leakage_rate_among_depsdev_ok": round(len(leaking_rows) / len(ok_rows), 4) if ok_rows else 0.0,
        "leakage_rate_among_depsdev_ok_wilson_95ci": list(wilson_ci(len(leaking_rows), len(ok_rows)) or []),
        "leakage_rate_among_ok_with_dev_deps": (
            round(len(leaking_rows) / len(ok_with_dev), 4) if ok_with_dev else 0.0
        ),
        "leakage_rate_among_ok_with_dev_deps_wilson_95ci": list(
            wilson_ci(len(leaking_rows), len(ok_with_dev)) or []
        ),
        "median_extra_nodes_among_leaking": statistics.median(extra_counts) if extra_counts else 0,
        "max_extra_nodes_among_leaking": max(extra_counts) if extra_counts else 0,
        "total_extra_nodes_across_leaking": sum(extra_counts),
        "ten_crate_ground_truth": ten_crate_ground_truth,
        "eight_root_ground_truth": eight_root_ground_truth,
        "roots_runtime_vs_depsdev_delta": root_risk_deltas,
        "sbom_completeness": sbom_rows,
    }

    # Export CSV & JSON outputs
    (out_dir / "cargo_audit_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    csv_path = out_dir / "cargo_audit_50.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(per_crate_rows[0].keys()))
        writer.writeheader()
        writer.writerows(per_crate_rows)

    return summary
