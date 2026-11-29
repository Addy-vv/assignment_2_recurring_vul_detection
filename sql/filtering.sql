-- 1

SELECT 'CVEs' AS entity, COUNT(*) AS total
FROM public.cve
UNION ALL
SELECT 'Fix associations', COUNT(*)
FROM public.fixes
UNION ALL
SELECT 'Commits', COUNT(*)
FROM public.commits
UNION ALL
SELECT 'Repositories', COUNT(*)
FROM public.repository
UNION ALL
SELECT 'File changes', COUNT(*)
FROM public.file_change
UNION ALL
SELECT 'Method changes', COUNT(*)
FROM public.method_change;


-- 2

SELECT COUNT(DISTINCT cve_id) AS cves_with_fix_associations
FROM public.fixes;


-- 3

SELECT
    rel_type,
    COUNT(*) AS total_associations,
    COUNT(*) FILTER (WHERE score >= 65) AS score_65_or_above,
    COUNT(*) FILTER (WHERE score < 65) AS score_below_65,
    COUNT(*) FILTER (WHERE score IS NULL) AS missing_score
FROM public.fixes
GROUP BY rel_type
ORDER BY total_associations DESC;


-- 4

SELECT
    COUNT(*) AS retained_associations,
    COUNT(DISTINCT cve_id) AS unique_cves,
    COUNT(DISTINCT hash) AS unique_commit_hashes,
    COUNT(DISTINCT repo_url) AS unique_repositories
FROM public.fixes
WHERE score >= 65;


-- 5
SELECT
    COUNT(DISTINCT f.cve_id) AS cves_with_code,
    COUNT(DISTINCT f.hash) AS commits_with_code,
    COUNT(DISTINCT fc.file_change_id) AS available_file_changes
FROM public.fixes f
JOIN public.file_change fc
    ON f.hash = fc.hash
WHERE f.score >= 65
    AND fc.code_before IS NOT NULL
    AND fc.code_after IS NOT NULL
    AND fc.code_before <> ''
    AND fc.code_after <> '';


-- 6
SELECT
    fc.programming_language,
    COUNT(DISTINCT f.cve_id) AS unique_cves,
    COUNT(DISTINCT f.hash) AS unique_commits,
    COUNT(DISTINCT fc.file_change_id) AS file_changes
FROM public.fixes f
JOIN public.file_change fc
    ON f.hash = fc.hash
WHERE f.score >= 65
    AND fc.code_before IS NOT NULL
    AND fc.code_after IS NOT NULL
    AND fc.code_before <> ''
    AND fc.code_after <> ''
    AND fc.programming_language IS NOT NULL
GROUP BY fc.programming_language
ORDER BY unique_cves DESC
LIMIT 15;


-- 7

SELECT
    cc.cwe_id,
    COUNT(DISTINCT f.cve_id) AS unique_cves,
    COUNT(DISTINCT f.hash) AS unique_commits,
    COUNT(DISTINCT fc.file_change_id) AS file_changes
FROM public.fixes f
JOIN public.file_change fc
    ON f.hash = fc.hash
JOIN public.cwe_classification cc
    ON f.cve_id = cc.cve_id
WHERE f.score >= 65
    AND fc.code_before IS NOT NULL
    AND fc.code_after IS NOT NULL
    AND fc.code_before <> ''
    AND fc.code_after <> ''
    AND fc.programming_language = 'JavaScript'
GROUP BY cc.cwe_id
ORDER BY unique_cves DESC
LIMIT 15;
