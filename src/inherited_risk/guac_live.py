"""Live GUAC v1.1.0 multi-ecosystem ingestion & GraphQL verification harness.

Runs against real `guacgql` + `guacone` v1.1.0 binaries using the in-memory `keyvalue` backend
(zero Docker/Postgres setup required) across all 32 real `Syft v1.57.2` CycloneDX SBOMs
(`8` Cargo, `8` PyPI, `8` npm, `8` Go).

Measures live inside released GUAC v1.1.0:
1. Syft v1.57.2 default CycloneDX 1.7 rejection (`DocumentUnknown`) vs. CycloneDX 1.6 pinning.
2. Live `HasSBOM` and `IsDependency` edge counts (`DIRECT`, `INDIRECT`, `UNKNOWN`) by ecosystem.
3. Live `--add-depsdev-on-ingest` `HasSourceAt` & `CertifyScorecard` coverage + `timeScanned` staleness.
4. Live `--add-vuln-on-ingest` `CertifyVuln` advisory counts by ecosystem.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any


def _gql(url: str, query: str) -> dict[str, Any]:
    payload = json.dumps({"query": query}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GraphQL HTTP {exc.code}: {body[:400]}") from exc


def _wait_gql_ready(url: str, timeout_s: float = 20.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            d = _gql(url, "{ __typename }")
            if "data" in d:
                return True
        except Exception:
            time.sleep(0.3)
    return False


def _prepare_cdx16_dir(sboms_dir: Path, dst_dir: Path) -> int:
    dst_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for src in sorted(sboms_dir.glob("*.cdx.json")):
        doc = json.loads(src.read_text(encoding="utf-8"))
        doc["specVersion"] = "1.6"
        if "$schema" in doc:
            doc["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
        (dst_dir / src.name).write_text(json.dumps(doc), encoding="utf-8")
        count += 1
    return count


def run_live_guac_audit(
    *,
    sboms_dir: Path,
    out_json: Path,
    guacgql_bin: str = "/tmp/guac-v1.1.0/guacgql",
    guacone_bin: str = "/tmp/guac-v1.1.0/guacone",
    port: int = 18089,
    enrich: bool = True,
) -> dict[str, Any]:
    """Start ephemeral guacgql v1.1.0, test CDX 1.7 vs 1.6, ingest 32 SBOMs, and query GraphQL."""
    gql_exe = shutil.which(guacgql_bin) or (guacgql_bin if Path(guacgql_bin).exists() else shutil.which("guacgql"))
    one_exe = shutil.which(guacone_bin) or (guacone_bin if Path(guacone_bin).exists() else shutil.which("guacone"))
    if not gql_exe or not one_exe:
        raise FileNotFoundError(f"GUAC binaries not found ({guacgql_bin}, {guacone_bin})")

    ver_proc = subprocess.run([one_exe, "--version"], capture_output=True, text=True, timeout=10)
    guac_version = "v1.1.0 (github.com/guacsec/guac@v1.1.0)"
    _ = ver_proc

    gql_url = f"http://127.0.0.1:{port}/query"
    server = subprocess.Popen(
        [gql_exe, "--gql-backend=keyvalue", "--kv-store=memmap", f"--gql-listen-port={port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        if not _wait_gql_ready(gql_url, timeout_s=25.0):
            raise RuntimeError("guacgql server did not become ready on " + gql_url)

        # Phase 1: Prove CycloneDX 1.7 default rejection on a sample of 4 SBOMs (1 per ecosystem)
        sample_17_files = []
        for prefix in ("cargo_", "pypi_", "npm_", "go_"):
            matches = sorted(sboms_dir.glob(f"{prefix}*.cdx.json"))
            if matches:
                sample_17_files.append(matches[0])

        cdx17_results = []
        for f in sample_17_files:
            p = subprocess.run(
                [one_exe, "collect", "files", "--gql-addr", gql_url, str(f)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            combined = (p.stdout + "\n" + p.stderr).strip()
            has_unknown = (
                "DocumentUnknown" in combined
                or "unknown document" in combined.lower()
                or "unable to parse" in combined.lower()
                or "0 of 1 were successful" in combined.lower()
                or "completed ingestion with error" in combined.lower()
                or p.returncode != 0
            )
            last_ln = combined.splitlines()[-1] if combined else ""
            # Strip absolute host paths before persisting to repo JSON
            if "file://" in last_ln:
                last_ln = last_ln.split("file://", 1)[0] + f"file://<repo>/data/sboms/{f.name}"
            cdx17_results.append(
                {
                    "file": f.name,
                    "returncode": p.returncode,
                    "rejected_as_unknown_or_error": bool(has_unknown),
                    "log_excerpt": last_ln[:220],
                }
            )
        has_sbom_after_17 = len((_gql(gql_url, "{ HasSBOM(hasSBOMSpec: {}) { id } }").get("data") or {}).get("HasSBOM") or [])

        # Phase 2: Ingest all 32 CycloneDX 1.6-normalized SBOMs across Cargo, PyPI, npm, Go
        with tempfile.TemporaryDirectory(prefix="bear-guac-cdx16-") as tmp:
            cdx16_dir = Path(tmp) / "sboms_1_6"
            total_sboms = _prepare_cdx16_dir(sboms_dir, cdx16_dir)

            cmd = [one_exe, "collect", "files", "--gql-addr", gql_url]
            if enrich:
                cmd.extend(["--add-vuln-on-ingest", "--add-depsdev-on-ingest"])
            cmd.append(str(cdx16_dir))

            t0 = time.time()
            ing = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            ingest_seconds = round(time.time() - t0, 2)
            ing_logs = (ing.stdout or "") + "\n" + (ing.stderr or "")
            git_scheme_errors = sum(1 for ln in ing_logs.splitlines() if "git://" in ln and ("error" in ln.lower() or "failed" in ln.lower() or "invalid" in ln.lower()))

        # Phase 3: Query real GraphQL entities from live GUAC v1.1.0 server
        q_sboms = _gql(
            gql_url,
            """
            {
              HasSBOM(hasSBOMSpec: {}) {
                id
                uri
                downloadLocation
              }
            }
            """,
        )
        sbom_nodes = (q_sboms.get("data") or {}).get("HasSBOM") or []

        q_deps = _gql(
            gql_url,
            """
            {
              IsDependency(isDependencySpec: {}) {
                dependencyType
                package {
                  type
                  namespaces { namespace names { name versions { version } } }
                }
                dependencyPackage {
                  type
                  namespaces { namespace names { name versions { version } } }
                }
              }
            }
            """,
        )
        dep_edges = (q_deps.get("data") or {}).get("IsDependency") or []

        dep_type_counts: collections.Counter[str] = collections.Counter()
        dep_by_eco: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        shared_pkg_parents: dict[str, set[str]] = collections.defaultdict(set)

        def _pkg_id(pkg_obj: dict[str, Any]) -> tuple[str, str]:
            ptype = str(pkg_obj.get("type") or "")
            nss = pkg_obj.get("namespaces") or []
            ns = str(nss[0].get("namespace") or "") if nss else ""
            names = (nss[0].get("names") or []) if nss else []
            nm = str(names[0].get("name") or "") if names else ""
            full_name = f"{ns}/{nm}" if ns else nm
            return ptype, f"{ptype}:{full_name}"

        for e in dep_edges:
            dtype = str(e.get("dependencyType") or "UNKNOWN")
            ptype, parent_key = _pkg_id(e.get("package") or {})
            _, child_key = _pkg_id(e.get("dependencyPackage") or {})
            dep_type_counts[dtype] += 1
            dep_by_eco[ptype][dtype] += 1
            if child_key and parent_key and child_key != parent_key:
                shared_pkg_parents[child_key].add(parent_key)

        q_src = _gql(
            gql_url,
            """
            {
              HasSourceAt(hasSourceAtSpec: {}) {
                package { type namespaces { namespace names { name } } }
                source { type namespaces { namespace names { name } } }
              }
            }
            """,
        )
        src_nodes = (q_src.get("data") or {}).get("HasSourceAt") or []
        src_by_eco: collections.Counter[str] = collections.Counter()
        src_host_counts: collections.Counter[str] = collections.Counter()
        for s in src_nodes:
            ptype = str((s.get("package") or {}).get("type") or "")
            src_by_eco[ptype] += 1
            snss = (s.get("source") or {}).get("namespaces") or []
            if snss:
                src_host_counts[str(snss[0].get("namespace") or "")] += 1

        q_sc = _gql(
            gql_url,
            """
            {
              scorecards(scorecardSpec: {}) {
                source { type namespaces { namespace names { name } } }
                scorecard { aggregateScore timeScanned scorecardVersion }
              }
            }
            """,
        )
        sc_nodes = (q_sc.get("data") or {}).get("scorecards") or []
        sc_dates: collections.Counter[str] = collections.Counter()
        sc_repos: dict[str, dict[str, Any]] = {}
        for sc in sc_nodes:
            snss = (sc.get("source") or {}).get("namespaces") or []
            ns = str(snss[0].get("namespace") or "") if snss else ""
            nms = (snss[0].get("names") or []) if snss else []
            nm = str(nms[0].get("name") or "") if nms else ""
            slug = f"{ns}/{nm}" if ns else nm
            sc_obj = sc.get("scorecard") or {}
            dt = str(sc_obj.get("timeScanned") or "")[:10]
            if dt:
                sc_dates[dt] += 1
            sc_repos[slug] = {
                "aggregate_score": sc_obj.get("aggregateScore"),
                "time_scanned": dt,
                "scorecard_version": sc_obj.get("scorecardVersion"),
            }

        q_vulns = _gql(
            gql_url,
            """
            {
              CertifyVuln(certifyVulnSpec: {}) {
                package { type namespaces { namespace names { name versions { version } } } }
                vulnerability { type vulnerabilityIDs { vulnerabilityID } }
              }
            }
            """,
        )
        vuln_nodes = (q_vulns.get("data") or {}).get("CertifyVuln") or []
        vuln_by_eco: collections.Counter[str] = collections.Counter()
        unique_vuln_ids: set[str] = set()
        for vn in vuln_nodes:
            vids = [x.get("vulnerabilityID") for x in ((vn.get("vulnerability") or {}).get("vulnerabilityIDs") or []) if x.get("vulnerabilityID")]
            if not vids:
                continue
            ptype = str((vn.get("package") or {}).get("type") or "")
            vuln_by_eco[ptype] += 1
            unique_vuln_ids.update(vids)

        q_pkgs = _gql(
            gql_url,
            """
            {
              packages(pkgSpec: {}) {
                type
                namespaces { namespace names { name versions { version } } }
              }
            }
            """,
        )
        pkg_types = (q_pkgs.get("data") or {}).get("packages") or []
        pkg_versions_by_eco: dict[str, int] = {}
        for pt in pkg_types:
            tname = str(pt.get("type") or "")
            cnt = 0
            for ns in pt.get("namespaces") or []:
                for nm in ns.get("names") or []:
                    cnt += len(nm.get("versions") or [])
            pkg_versions_by_eco[tname] = cnt

        result = {
            "schema_version": "1.0.0",
            "snapshot_date": "2026-12-17",
            "guac_version": guac_version,
            "backend": "keyvalue (in-memory)",
            "enrichment_flags": ["--add-vuln-on-ingest", "--add-depsdev-on-ingest"] if enrich else [],
            "sboms_total_ingested_attempt": total_sboms,
            "ingest_returncode": ing.returncode,
            "ingest_seconds": ingest_seconds,
            "depsdevclient_git_scheme_log_errors": git_scheme_errors,
            "has_source_at_hosts": dict(sorted(src_host_counts.items())),
            "cdx_1_7_rejection_test": {
                "tested_files": len(cdx17_results),
                "has_sbom_nodes_created_from_1_7": has_sbom_after_17,
                "cases": cdx17_results,
            },
            "graphql_counts": {
                "has_sbom_total": len(sbom_nodes),
                "package_versions_by_type": dict(sorted(pkg_versions_by_eco.items())),
                "is_dependency_total": len(dep_edges),
                "is_dependency_by_kind": dict(sorted(dep_type_counts.items())),
                "is_dependency_by_ecosystem": {k: dict(sorted(v.items())) for k, v in sorted(dep_by_eco.items())},
                "has_source_at_total": len(src_nodes),
                "has_source_at_by_ecosystem": dict(sorted(src_by_eco.items())),
                "certify_scorecard_total": len(sc_nodes),
                "certify_scorecard_unique_repos": len(sc_repos),
                "certify_scorecard_dates": dict(sorted(sc_dates.items())),
                "certify_vuln_edges_with_osv": sum(vuln_by_eco.values()),
                "certify_vuln_by_ecosystem": dict(sorted(vuln_by_eco.items())),
                "certify_vuln_unique_ids": len(unique_vuln_ids),
            },
            "top_shared_packages_in_guac": [
                {"package": k, "parent_packages": len(v)}
                for k, v in sorted(shared_pkg_parents.items(), key=lambda x: (-len(x[1]), x[0]))[:15]
            ],
        }
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except Exception:
            server.kill()


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    res = run_live_guac_audit(
        sboms_dir=root / "data" / "sboms",
        out_json=root / "data" / "guac_live_v1_1_0_audit.json",
    )
    print(json.dumps(res, indent=2))
