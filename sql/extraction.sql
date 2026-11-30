SELECT DISTINCT
    f.cve_id,
    cc.cwe_id,
    c.description,
    f.repo_url,
    f.hash,
    f.score,
    fc.file_change_id,
    fc.filename,
    fc.programming_language,
    fc.num_lines_added,
    fc.num_lines_deleted,
    fc.code_before,
    fc.code_after,
    fc.diff
FROM public.fixes f
JOIN public.file_change fc
    ON f.hash = fc.hash
JOIN public.cwe_classification cc
    ON f.cve_id = cc.cve_id
JOIN public.cve c
    ON f.cve_id = c.cve_id
WHERE f.score >= 65
    AND fc.programming_language = 'JavaScript'
    AND cc.cwe_id = 'CWE-1333'
    AND fc.code_before IS NOT NULL
    AND fc.code_after IS NOT NULL
    AND fc.code_before <> ''
    AND fc.code_after <> ''
ORDER BY f.cve_id, fc.file_change_id;
