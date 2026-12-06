# assignment_2_recurring_vul_detection
# Identifying Recurring Software Vulnerabilities in GitHub Repositories

**A study of Regular Expression Denial of Service (ReDoS, CWE-1333) in JavaScript**

System & Software Security, Assignment 2, LIACS, Leiden University
Elias Skau · Vijayant Manhas · Aryan Sharma

🎥 Demo video: https://youtu.be/wwF3Xj_BVyE

---

## Overview

Open-source projects reuse code, so a vulnerable piece of code can spread to many repositories. This project uses historical vulnerability fixes from the **MoreFixes** dataset to find **recurring vulnerable regex patterns** (ReDoS), and then searches GitHub for the same patterns in other projects.

### Research questions

- **RQ1:** Which vulnerable code patterns can be linked with CWE-1333?
- **RQ2:** How efficiently can recurring patterns be found in other repositories?
- **RQ3:** What are the limitations of the method?

---

## Pipeline

### 1. Data preparation (PostgreSQL · pgAdmin 4)

MoreFixes was imported into a local PostgreSQL database and filtered:

| Filter | Unique CVEs |
|---|---|
| MoreFixes database | 355,018 |
| Has fix commits | 78,654 |
| Association score ≥ 65 | 40,942 |
| Before + after code available | 29,065 |
| JavaScript files | 2,964 |
| **CWE-1333** | **83** |

Output: `historical_data.csv`, with 204 file-level fix records, 83 CVEs and 74 repositories.

### 2. Pattern identification (Python)

`pattern_analysis.py`:
1. **Preprocess:** marks duplicates, test files, minified copies and changes without a regex → 96 records, 66 CVEs.
2. **Compare before vs. after:** extracts regexes from each diff, pairs the vulnerable regex with its fixed version (difflib similarity), checks for 4 known slow shapes and labels the fix strategy.
3. **Group:** regex structure → TF-IDF → agglomerative clustering (19 clusters). A shape found in ≥ 2 CVEs is a candidate recurring pattern.

`validation_sheet.py` selects 11 representative examples for manual validation against the original commits.

**Candidate recurring patterns**

| Pattern | Example | CVEs |
|---|---|---|
| ADJACENT_LOOPS | `\s*,\s*` | 27 |
| UNANCHORED_LOOP | `\s+$` | 18 |
| NESTED_QUANTIFIER | `(a+)+` | 9 |

### 3. GitHub search and evaluation (`gh search code` · recheck)

The three patterns are searched on GitHub with keyword fragments (≤ 1,000 results per query). The matching files are downloaded and parsed locally against the shape rules, and a stratified sample of 60 candidates is triaged with **recheck** plus manual review.

| Metric | Value |
|---|---|
| Candidate files | 6,182 |
| Unique candidate regexes | 14,553 |
| Precision (TP + vendored) | 46.7% |
| First-party precision | 20.0% |

---

## Repository structure

| Stage | Contents |
|---|---|
| 1. Data preparation | SQL queries used in PostgreSQL to filter MoreFixes, and the exported `historical_data.csv` |
| 2. Pattern identification | `pattern_analysis.py`, `validation_sheet.py` and their CSV outputs |
| 3. GitHub search | Search pipeline scripts, the candidate list and the manual triage results |

---

## How to run

### Requirements

- Python 3.10+
- `pip install pandas scikit-learn`
- For stage 3: GitHub CLI (`gh`, logged in with `gh auth login`) and Node.js (for recheck)

### Stage 2: pattern identification

```bash
python pattern_analysis.py historical_data.csv
python validation_sheet.py
```

Outputs:

| File | Contents |
|---|---|
| `1_preprocessed.csv` | All 204 records and the reason each was kept or excluded |
| `2_before_after_comparison.csv` | Each kept change: vulnerable and fixed regex, pattern, fix, commit link |
| `3_clusters.csv` | The 19 clusters of similar changes |
| `4_candidate_patterns.csv` | Patterns with CVE/repo counts and recurrence |
| `5_validation_sheet.csv` | 11 examples for manual validation |

### Stage 3: GitHub search

The search pipeline runs in two stages, following *Eradicating the Unseen* (Akhoundali et al., 2025):

1. **Candidate discovery.** Literal fragments of each pattern (8 keywords) are submitted as `gh search code` queries restricted to JavaScript, with up to 1,000 results per query (the GitHub API limit). Queries are wrapped in double quotes, because unquoted queries return HTTP 422.
2. **Fetch and filter.** Matching files are downloaded from `raw.githubusercontent.com`. Generated and third-party paths are skipped (`build`, `dist`, `node_modules`, `.min.js`, `vendor`, `bower_components`). Files are capped at 300 KB and regexes at 1,000 characters.
3. **Static matching.** Regexes are extracted with three confidence bands: regex literals (high), `RegExp` constructors (high) and regex-like strings (low). Each is checked against the three shape rules. Every match is recorded with its repository, file path, commit, extractor type and matched pattern.
4. **Pilot, then full scan.** A pilot run with 100 results per query checks the pipeline before the full survey.
5. **Triage.** 60 candidates (20 per pattern) are checked with **recheck**. Those labelled vulnerable are then reviewed by hand and labelled as true positive (first-party, non-test code), vendored (copied from another package) or false positive (linear, test code, comment or not a regex).

Requirements: GitHub CLI logged in (`gh auth login`) and Node.js with the `recheck` package.

---

## Limitations

- The shape rules check the regex text, not real overlap, so many matches are not actually slow (75% of false positives were linear).
- Recall could not be measured: only 1 of 61 gold repositories was found.
- The vendored-code filter missed copied library files (27% of triaged candidates).
- Whether an attacker can reach the input was not checked.
- The dataset is JavaScript only.

---

## References

- Akhoundali et al. *MoreFixes: A large-scale dataset of CVE fix commits mined through enhanced repository discovery.* PROMISE 2024.
- Akhoundali et al. *Eradicating the Unseen: Detecting, exploiting, and remediating a path traversal vulnerability across GitHub.* ASIA CCS 2025.
- Kitsune, T. *recheck: The trustworthy ReDoS checker.* https://makenowjust-labs.github.io/recheck/


