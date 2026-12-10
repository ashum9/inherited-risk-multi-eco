-- Canonical BEAR Inherited Supply-Chain Risk SQL Queries (Executed Offline on SQLite)
-- Covers 32 pinned roots across 4 ecosystems: Cargo (8), PyPI (8), npm (8), Go (8).

-- name: coverage_by_ecosystem
SELECT
    p.ecosystem,
    COUNT(DISTINCT p.purl) AS observed_packages,
    SUM(CASE WHEN p.repo_url IS NOT NULL AND p.repo_url != '' THEN 1 ELSE 0 END) AS mapped_to_github,
    SUM(CASE WHEN p.scorecard_status = 'scored' THEN 1 ELSE 0 END) AS scored_packages,
    ROUND(100.0 * SUM(CASE WHEN p.scorecard_status = 'scored' THEN 1 ELSE 0 END) / COUNT(DISTINCT p.purl), 1) AS coverage_pct
FROM package_version p
GROUP BY p.ecosystem
ORDER BY p.ecosystem;

-- name: q1_check_fail_rates_with_minus_one
SELECT
    p.ecosystem,
    c.check_name,
    SUM(CASE WHEN c.score >= 0 THEN 1 ELSE 0 END) AS scored_0_to_10,
    SUM(CASE WHEN c.score = -1 THEN 1 ELSE 0 END) AS inconclusive_minus_1,
    SUM(CASE WHEN c.score >= 0 AND c.score < 5 THEN 1 ELSE 0 END) AS failed_below_5,
    ROUND(
        100.0 * SUM(CASE WHEN c.score >= 0 AND c.score < 5 THEN 1 ELSE 0 END) /
        NULLIF(SUM(CASE WHEN c.score >= 0 THEN 1 ELSE 0 END), 0),
        1
    ) AS fail_rate_scored_pct,
    ROUND(100.0 * SUM(CASE WHEN c.score = -1 THEN 1 ELSE 0 END) / COUNT(*), 1) AS minus_one_pct
FROM check_result c
JOIN package_version p ON p.purl = c.purl
WHERE c.check_name IN ('Packaging', 'Signed-Releases', 'SAST', 'Pinned-Dependencies', 'Security-Policy', 'Token-Permissions', 'Code-Review', 'Maintained')
GROUP BY p.ecosystem, c.check_name
ORDER BY p.ecosystem, c.check_name;

-- name: q2_depth_and_missing_bounds_cutoff_5
WITH root_dep_flags AS (
    SELECT
        r.project_id,
        r.ecosystem,
        r.own_score,
        MAX(CASE WHEN e.depth = 1 AND p.scorecard_aggregate IS NOT NULL AND p.scorecard_aggregate < 5.0 THEN 1 ELSE 0 END) AS d1_low5,
        MAX(CASE WHEN p.scorecard_aggregate IS NOT NULL AND p.scorecard_aggregate < 5.0 THEN 1 ELSE 0 END) AS full_low5_floor,
        MAX(CASE WHEN (p.scorecard_aggregate IS NOT NULL AND p.scorecard_aggregate < 5.0) OR p.scorecard_status != 'scored' THEN 1 ELSE 0 END) AS full_low5_ceiling,
        MAX(CASE WHEN p.osv_vuln_count > 0 THEN 1 ELSE 0 END) AS full_osv
    FROM root_project r
    LEFT JOIN dep_edge e ON e.root_id = r.project_id AND e.depth >= 1
    LEFT JOIN package_version p ON p.purl = e.dep_purl
    WHERE r.own_score >= 5.0
    GROUP BY r.project_id, r.ecosystem, r.own_score
)
SELECT
    ecosystem,
    COUNT(*) AS qualified_roots_ge_5,
    SUM(d1_low5) AS depth1_low5_roots,
    SUM(full_low5_floor) AS full_low5_floor_roots,
    SUM(full_low5_ceiling) AS full_low5_ceiling_roots,
    SUM(full_osv) AS full_osv_roots
FROM root_dep_flags
GROUP BY ecosystem
ORDER BY ecosystem;

-- name: q3_shared_packages_and_version_splits
SELECT
    p.ecosystem,
    p.name AS package_name,
    COUNT(DISTINCT e.root_id) AS roots_depending,
    COUNT(DISTINCT p.version) AS distinct_versions,
    MIN(p.scorecard_aggregate) AS min_scorecard,
    MAX(p.osv_vuln_count) AS max_osv_on_any_version,
    MIN(p.osv_vuln_count) AS min_osv_on_any_version
FROM dep_edge e
JOIN package_version p ON p.purl = e.dep_purl
WHERE e.depth >= 1
GROUP BY p.ecosystem, p.name
HAVING COUNT(DISTINCT e.root_id) >= 2
ORDER BY roots_depending DESC, distinct_versions DESC, p.ecosystem, p.name
LIMIT 25;

-- name: go_reachability_summary
SELECT
    r.project_id,
    r.name AS module_path,
    r.version,
    g.native_dep_count,
    g.syft_library_count,
    g.dep_vulns_total,
    g.dep_vulns_reachable,
    ROUND(100.0 * g.dep_vulns_reachable / NULLIF(g.dep_vulns_total, 0), 1) AS reachable_pct
FROM go_reachability g
JOIN root_project r ON r.project_id = g.root_id
ORDER BY g.dep_vulns_total DESC, r.project_id;
