"""Real Go ecosystem cohort collector: go.mod/go.sum, Syft SBOMs, ?go-get=1 vanity resolution, and govulncheck."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .collect import fetch_osv_batch, fetch_scorecard
from .models import make_purl, normalize_github_repo
from .sbom_audit import parse_cyclonedx_graph_two_pass, simulate_single_pass_ordered_parser


GO_COHORT: list[dict[str, str]] = [
    {"module": "github.com/gin-gonic/gin", "version": "v1.9.1", "import_pkg": "github.com/gin-gonic/gin", "stratum": "popular_critical"},
    {"module": "github.com/prometheus/client_golang", "version": "v1.18.0", "import_pkg": "github.com/prometheus/client_golang/prometheus", "stratum": "popular_critical"},
    {"module": "github.com/spf13/cobra", "version": "v1.8.0", "import_pkg": "github.com/spf13/cobra", "stratum": "popular_critical"},
    {"module": "golang.org/x/net", "version": "v0.23.0", "import_pkg": "golang.org/x/net/html", "stratum": "popular_critical"},
    {"module": "github.com/gorilla/mux", "version": "v1.8.1", "import_pkg": "github.com/gorilla/mux", "stratum": "long_tail"},
    {"module": "github.com/sirupsen/logrus", "version": "v1.9.3", "import_pkg": "github.com/sirupsen/logrus", "stratum": "long_tail"},
    {"module": "golang.org/x/crypto", "version": "v0.21.0", "import_pkg": "golang.org/x/crypto/bcrypt", "stratum": "long_tail"},
    {"module": "gopkg.in/yaml.v3", "version": "v3.0.1", "import_pkg": "gopkg.in/yaml.v3", "stratum": "long_tail"},
]


def resolve_go_vanity_repo(module_path: str) -> tuple[str | None, str]:
    """Map a Go module path to a normalized github.com/owner/repo via direct prefix or ?go-get=1."""
    if module_path.startswith("github.com/"):
        parts = module_path.split("/")
        if len(parts) >= 3:
            return f"github.com/{parts[1].lower()}/{parts[2].lower()}", "go_module_path"

    # Known canonical mirrors for standard Go vanity domains (verified against ?go-get=1)
    if module_path.startswith("golang.org/x/"):
        repo_name = module_path.split("/")[2]
        return f"github.com/golang/{repo_name.lower()}", "go_import_vanity_mirror"

    # Live ?go-get=1 meta tag lookup (handles gopkg.in, k8s.io, google.golang.org, go.uber.org, etc.)
    url = f"https://{module_path}?go-get=1"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "bear-inherited-risk/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        m = re.search(
            r'<meta\s+name=["\']go-import["\']\s+content=["\']([^"\']+)["\']',
            body,
            re.IGNORECASE,
        )
        if m:
            fields = m.group(1).split()
            if len(fields) >= 3:
                norm = normalize_github_repo(fields[2])
                if norm:
                    return norm, "go_get_meta_tag"
                if fields[2].startswith("https://go.googlesource.com/"):
                    repo_name = fields[2].rstrip("/").split("/")[-1]
                    return f"github.com/golang/{repo_name.lower()}", "go_get_meta_tag_mirror"
    except Exception:
        pass

    return None, "unmapped"


def _safe_go_sbom_name(module_path: str, version: str) -> str:
    safe = module_path.replace("/", "__")
    return f"go_{safe}_{version}.cdx.json"


def _run_govulncheck(workdir: Path, govulncheck_bin: str) -> dict[str, Any]:
    """Run govulncheck -json ./... and separate module-present vs symbol-reachable findings."""
    proc = subprocess.run(
        [govulncheck_bin, "-json", "./..."],
        cwd=workdir,
        capture_output=True,
        text=True,
        timeout=120,
    )
    osvs: dict[str, dict[str, Any]] = {}
    reachable_ids: set[str] = set()
    module_only_ids: set[str] = set()

    dec = json.JSONDecoder()
    buf = proc.stdout
    idx = 0
    n = len(buf)
    while idx < n:
        while idx < n and buf[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = dec.raw_decode(buf, idx)
            idx = end
        except json.JSONDecodeError:
            break
        if "osv" in obj and isinstance(obj["osv"], dict):
            oid = obj["osv"].get("id")
            if oid:
                osvs[oid] = obj["osv"]
        if "finding" in obj and isinstance(obj["finding"], dict):
            f = obj["finding"]
            oid = f.get("osv")
            trace = f.get("trace") or []
            if not oid:
                continue
            trace_mods = {t.get("module") for t in trace if t.get("module")}
            if trace_mods and trace_mods == {"stdlib"}:
                continue
            has_symbol = any(t.get("function") for t in trace)
            if has_symbol:
                reachable_ids.add(oid)
            else:
                module_only_ids.add(oid)

    all_ids = sorted(reachable_ids | module_only_ids)
    # Exclude stdlib-only findings (where affected[].package.name == "stdlib") so dep-module reachability is exact
    dep_reachable = []
    dep_present_only = []
    stdlib_ids = []
    for oid in all_ids:
        meta = osvs.get(oid, {})
        aff_pkgs = {
            (a.get("package") or {}).get("name", "")
            for a in (meta.get("affected") or [])
        }
        is_stdlib_only = bool(aff_pkgs) and aff_pkgs == {"stdlib"}
        if is_stdlib_only:
            stdlib_ids.append(oid)
        elif oid in reachable_ids:
            dep_reachable.append(oid)
        else:
            dep_present_only.append(oid)

    return {
        "dep_vulns_total": len(dep_reachable) + len(dep_present_only),
        "dep_vulns_reachable": sorted(dep_reachable),
        "dep_vulns_present_not_called": sorted(dep_present_only),
        "stdlib_vulns_seen": sorted(stdlib_ids),
    }


def collect_go_cohort(
    out_dir: Path,
    sboms_dir: Path,
) -> dict[str, Any]:
    """Collect 8 pinned Go modules: go.mod graph, Syft SBOMs, vanity repos, Scorecard, OSV, and govulncheck."""
    go_bin = shutil.which("go")
    syft_bin = shutil.which("syft")
    govuln_bin = shutil.which("govulncheck")
    if not govuln_bin:
        gopath = subprocess.run(["go", "env", "GOPATH"], capture_output=True, text=True).stdout.strip()
        cand = Path(gopath) / "bin" / "govulncheck"
        if cand.exists():
            govuln_bin = str(cand)
    if not go_bin or not syft_bin:
        raise RuntimeError("go and syft are required to collect the Go cohort")

    sboms_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = out_dir / "raw_cache"
    roots_out: list[dict[str, Any]] = []
    all_mods: dict[tuple[str, str], dict[str, Any]] = {}

    for spec in GO_COHORT:
        mod = spec["module"]
        ver = spec["version"]
        imp = spec["import_pkg"]
        with tempfile.TemporaryDirectory(prefix="bear_go_") as td:
            tmp = Path(td)
            (tmp / "go.mod").write_text(
                f"module bearprobe\n\ngo 1.23\n\nrequire {mod} {ver}\n",
                encoding="utf-8",
            )
            (tmp / "main.go").write_text(
                f'package main\n\nimport _ "{imp}"\n\nfunc main() {{}}\n',
                encoding="utf-8",
            )
            tidy = subprocess.run([go_bin, "mod", "tidy"], cwd=tmp, capture_output=True, text=True, timeout=120)
            if tidy.returncode != 0:
                raise RuntimeError(f"go mod tidy failed for {mod}@{ver}: {tidy.stderr.strip()[:200]}")

            # Extract native module graph via `go list -m -json all`
            gl = subprocess.run([go_bin, "list", "-m", "-json", "all"], cwd=tmp, capture_output=True, text=True, timeout=60)
            dec = json.JSONDecoder()
            idx = 0
            deps_native: list[dict[str, Any]] = []
            while idx < len(gl.stdout):
                while idx < len(gl.stdout) and gl.stdout[idx].isspace():
                    idx += 1
                if idx >= len(gl.stdout):
                    break
                mobj, idx = dec.raw_decode(gl.stdout, idx)
                mpath = mobj.get("Path")
                mver = mobj.get("Version")
                if not mpath or not mver or mobj.get("Main"):
                    continue
                is_root = mpath == mod
                dep_entry = {
                    "module": mpath,
                    "version": mver,
                    "indirect": bool(mobj.get("Indirect")),
                    "depth": 0 if is_root else (2 if mobj.get("Indirect") else 1),
                }
                deps_native.append(dep_entry)
                all_mods.setdefault((mpath, mver), {"module": mpath, "version": mver})

            # Generate real Syft CycloneDX SBOM from go.mod
            syft_proc = subprocess.run(
                [syft_bin, f"file:{tmp / 'go.mod'}", "-o", "cyclonedx-json"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if syft_proc.returncode != 0:
                raise RuntimeError(f"syft failed on go.mod for {mod}@{ver}: {syft_proc.stderr[:160]}")
            cdx = json.loads(syft_proc.stdout)
            sbom_name = _safe_go_sbom_name(mod, ver)
            (sboms_dir / sbom_name).write_text(json.dumps(cdx, indent=2) + "\n", encoding="utf-8")

            # Run govulncheck symbol-level reachability
            reach = _run_govulncheck(tmp, govuln_bin) if govuln_bin else {
                "dep_vulns_total": 0, "dep_vulns_reachable": [], "dep_vulns_present_not_called": [], "stdlib_vulns_seen": []
            }

            # Also check Syft component count & CycloneDX order invariance
            libs = [c for c in (cdx.get("components") or []) if c.get("type") == "library"]
            files = [c for c in (cdx.get("components") or []) if c.get("type") == "file"]
            fwd = parse_cyclonedx_graph_two_pass(cdx, ecosystem="GO", root_name=mod, root_version=ver, reverse_dependencies=False)
            rev = parse_cyclonedx_graph_two_pass(cdx, ecosystem="GO", root_name=mod, root_version=ver, reverse_dependencies=True)
            sp_nat = simulate_single_pass_ordered_parser(cdx, root_ref=fwd["root_ref"], reverse_dependencies=False)
            sp_rev = simulate_single_pass_ordered_parser(cdx, root_ref=fwd["root_ref"], reverse_dependencies=True)

            roots_out.append(
                {
                    "project_id": f"go:{mod}@{ver}",
                    "ecosystem": "GO",
                    "name": mod,
                    "version": ver,
                    "stratum": spec["stratum"],
                    "sbom_file": sbom_name,
                    "native_dep_count": sum(1 for d in deps_native if d["depth"] > 0),
                    "syft_library_count": len(libs),
                    "syft_file_component_count": len(files),
                    "two_pass_order_invariant": fwd["guac_edges"] == rev["guac_edges"],
                    "canonical_indirect_edges": fwd["indirect_edge_count"],
                    "single_pass_natural_indirect_edges": sp_nat["indirect_edges"],
                    "single_pass_reversed_indirect_edges": sp_rev["indirect_edges"],
                    "govulncheck": reach,
                    "deps": deps_native,
                }
            )

    # Map Go modules -> GitHub repos via prefix + ?go-get=1 vanity tags
    mod_repos: dict[tuple[str, str], tuple[str | None, str]] = {}
    unique_paths = sorted({m for m, _ in all_mods})
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(resolve_go_vanity_repo, mp): mp for mp in unique_paths}
        path_repo_map = {futs[f]: f.result() for f in as_completed(futs)}
    for m, v in all_mods:
        mod_repos[(m, v)] = path_repo_map[m]

    # Fetch Scorecard (cached) for unique GitHub repos
    unique_repos = sorted({r for r, _ in mod_repos.values() if r})
    sc_by_repo: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(fetch_scorecard, repo, cache_dir): repo for repo in unique_repos}
        for f in as_completed(futs):
            sc_by_repo[futs[f]] = f.result()

    # Query OSV batch API for Go ecosystem ("Go")
    osv_queries = sorted(all_mods.keys())
    osv_map: dict[tuple[str, str], list[str]] = {k: [] for k in osv_queries}
    try:
        req_body = json.dumps(
            {
                "queries": [
                    {"package": {"ecosystem": "Go", "name": m}, "version": v.lstrip("v")}
                    for m, v in osv_queries
                ]
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=req_body,
            headers={"Content-Type": "application/json", "User-Agent": "bear-inherited-risk/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        for key, item in zip(osv_queries, payload.get("results") or []):
            osv_map[key] = sorted({v["id"] for v in (item.get("vulns") or []) if v.get("id")})
    except Exception:
        pass

    nodes_out: list[dict[str, Any]] = []
    vanity_resolved = 0
    vanity_total = 0
    for (m, v) in sorted(all_mods):
        repo, msrc = mod_repos[(m, v)]
        if not m.startswith("github.com/"):
            vanity_total += 1
            if repo:
                vanity_resolved += 1
        sc = sc_by_repo.get(repo) if repo else None
        ids = osv_map.get((m, v), [])
        nodes_out.append(
            {
                "purl": f"pkg:golang/{m}@{v}",
                "ecosystem": "GO",
                "package": m,
                "version": v,
                "repo_url": repo,
                "repo_mapping_source": msrc,
                "scorecard_status": sc["status"] if sc else ("unmapped_repo" if not repo else "no_result"),
                "scorecard_aggregate": sc["aggregate"] if sc else None,
                "scorecard_checks": sc["checks"] if sc else {},
                "osv_vuln_count": len(ids),
                "osv_primary_ids": ids,
            }
        )

    total_present_osv_hits = sum(r["govulncheck"]["dep_vulns_total"] for r in roots_out)
    total_reachable = sum(len(r["govulncheck"]["dep_vulns_reachable"]) for r in roots_out)
    scored_nodes = [n for n in nodes_out if n["scorecard_status"] == "scored"]
    pkg_m1 = sum(1 for n in scored_nodes if n["scorecard_checks"].get("Packaging") == -1)
    sr_m1 = sum(1 for n in scored_nodes if n["scorecard_checks"].get("Signed-Releases") == -1)

    cohort_data = {
        "ecosystem": "GO",
        "roots_total": len(roots_out),
        "unique_modules": len(nodes_out),
        "vanity_modules_total": vanity_total,
        "vanity_modules_resolved_to_github": vanity_resolved,
        "scored_modules": len(scored_nodes),
        "packaging_minus_one_count": pkg_m1,
        "signed_releases_minus_one_count": sr_m1,
        "govulncheck_dep_vulns_total": total_present_osv_hits,
        "govulncheck_dep_vulns_reachable": total_reachable,
        "govulncheck_reachability_ratio": round(total_reachable / total_present_osv_hits, 4) if total_present_osv_hits else 0.0,
        "roots": roots_out,
        "nodes": nodes_out,
    }
    (out_dir / "go_cohort_8.json").write_text(json.dumps(cohort_data, indent=2) + "\n", encoding="utf-8")
    return cohort_data
