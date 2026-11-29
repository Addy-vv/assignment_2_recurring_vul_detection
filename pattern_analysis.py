
import re
import sys
import difflib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import AgglomerativeClustering

INPUT = sys.argv[1] if len(sys.argv) > 1 else "historical_data.csv"

df = pd.read_csv(INPUT)
df["diff"] = df["diff"].fillna("")
print("Loaded", len(df), "records,", df["cve_id"].nunique(), "CVEs")



def get_changed_lines(diff):
   
    removed, added, context = [], [], []
    for line in diff.splitlines():
        if line.startswith("@@"):
            continue
        if line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
        else:
            context.append(line[1:])
    return removed, added, context


def find_regexes(lines):
    
    found = []
    for line in lines:
        if line.strip().startswith(("//", "*", "/*")):   
            continue
       
        for m in re.finditer(r"(?:^|[=(,:!&|?;\[]|return)\s*/((?:\\.|\[[^\]]*\]|[^/\\\[\n])+)/[gimsuy]*", line):
            found.append(m.group(1))
        for m in re.finditer(r"RegExp\(\s*['\"](.+?)['\"]", line):
            found.append(m.group(1).replace("\\\\", "\\"))
    return list(dict.fromkeys(found))             


def exclusion_reason(row):
    name = str(row["filename"]).lower()
    if re.search(r"test|spec|fixture", name):
        return "test file"
    if not name.endswith((".js", ".ts", ".mjs", ".cjs", ".vue")):
        return "not a source file"
    if re.search(r"\.min\.|\.cjs\.|dist|bundle", name):
        return "bundled/minified copy"
    removed, added, context = get_changed_lines(row["diff"])
    if re.search(r"\b(describe|it)\(\s*['\"]", "\n".join(added)):
        return "test code"
    if not (find_regexes(removed + added + context) or re.search(r"RegExp|RE2|re2", row["diff"])):
        return "no regex in change"
    return ""



df["excluded"] = ""
df.loc[df.duplicated(subset=["cve_id", "hash", "filename", "diff"]), "excluded"] = "exact duplicate"


df["clean_diff"] = df["diff"].str.replace(r"\s+", " ", regex=True)
same_change = df.duplicated(subset=["repo_url", "clean_diff"]) & (df["excluded"] == "")
df.loc[same_change, "excluded"] = "same change in same repo"

todo = df["excluded"] == ""
df.loc[todo, "excluded"] = df[todo].apply(exclusion_reason, axis=1)

print("\nPreprocessing:")
print(df["excluded"].replace("", "KEPT").value_counts().to_string())
data = df[df["excluded"] == ""].copy().reset_index(drop=True)
print("Kept", len(data), "records from", data["cve_id"].nunique(), "CVEs")



TOKEN = r"(?:\\[sSdDwW]|\.|\[[^\]]*\])"        


PATTERNS = {
    "NESTED_QUANTIFIER": r"\((?:[^()]|\\.)*[*+](?:[^()]|\\.)*\)[*+]",
    "QUANTIFIED_ALTERNATION": r"\((?:[^()]|\\.)*\|(?:[^()]|\\.)*\)[*+]",
    "ADJACENT_LOOPS": TOKEN + r"[*+]\??.{0,6}?" + TOKEN + r"[*+]",
    "UNANCHORED_LOOP": r"^(?!\^)(?:\\.|[^\\()\[*+?|^]){0,4}\(?(?:" + TOKEN + r"|\\.|[^\\()\[*+?|])[*+]\??\)?.",
}


def vulnerable_shapes(regex):
    shapes = [name for name, p in PATTERNS.items() if re.search(p, regex)]
    if "ADJACENT_LOOPS" in shapes:                  
        m = re.search("(" + TOKEN + r")[*+]\??.{0,6}?(" + TOKEN + r")[*+]", regex)
        a, b = m.group(1), m.group(2)
        if a != b and "." not in (a, b) and not a.startswith("[") and not b.startswith("["):
            shapes.remove("ADJACENT_LOOPS")
    return shapes


def fix_strategy(before, after, added_code):
    fixes = []
    if re.search(r"\.length\s*[<>]|[<>]=?\s*\w+\.length|MAX_\w*LEN", added_code):
        fixes.append("input length limit")
    if re.search(r"\bRE2\b|re2|safe-regex|regexp_is_safe", added_code):
        fixes.append("safe regex engine/check")
    if before and not after and re.search(r"\.(indexOf|split|trim\w*|startsWith|endsWith)\(", added_code):
        fixes.append("regex replaced by string functions")
    if before and after:
        if re.search(r"\{\d+,\d+\}", after) and not re.search(r"\{\d+,\d+\}", before):
            fixes.append("bounded quantifier {n,m}")
        if after.count("[^") > before.count("[^"):
            fixes.append("negated character class")
        if after.startswith("^") and not before.startswith("^"):
            fixes.append("added ^ anchor")
        if "(?<" in after and "(?<" not in before or "(?!" in after and "(?!" not in before:
            fixes.append("added lookaround boundary")
        if not fixes:
            fixes.append("regex rewritten")
    return fixes or ["other"]


def shape_of(regex):
    regex = re.sub(r"\[\^[^\]]*\]", " NOTCLASS ", regex)
    regex = re.sub(r"\[[^\]]*\]", " CLASS ", regex)
    regex = re.sub(r"\\[sSdDwW]", lambda m: " " + m.group(0).replace("\\", "ESC_") + " ", regex)
    regex = re.sub(r"\\.|[A-Za-z0-9_<>!=:,@#%&'\"-]+", " L ", regex)
    regex = re.sub(r"([*+?])", r"\1 ", regex).replace("(", " ( ").replace(")", " ) ").replace("|", " | ")
    return " ".join(regex.split())


rows = []
for _, r in data.iterrows():
    removed, added, context = get_changed_lines(r["diff"])
    before_rx = find_regexes(removed) or find_regexes(context)   
    after_rx = find_regexes(added)

    before = max(before_rx, key=lambda x: len(vulnerable_shapes(x)), default="")
    after = max(after_rx, key=lambda x: difflib.SequenceMatcher(None, before, x).ratio(), default="")
    similarity = difflib.SequenceMatcher(None, before, after).ratio() if before and after else 0.0
    if similarity < 0.4:                            
        after = ""

    shapes_before = vulnerable_shapes(before) if before else []
    rows.append({
        "cve_id": r["cve_id"],
        "repo_url": r["repo_url"],
        "commit": r["repo_url"] + "/commit/" + r["hash"],
        "filename": r["filename"],
        "before_regex": before,
        "after_regex": after,
        "before_after_similarity": round(similarity, 2),
        "vulnerable_shapes_before": ", ".join(shapes_before),
        "vulnerable_shapes_after": ", ".join(vulnerable_shapes(after)) if after else "",
        "fix_strategy": ", ".join(fix_strategy(before, after, "\n".join(added))),
        "pattern": shapes_before[0] if shapes_before else "NOT_DETECTED",
        "regex_shape": shape_of(before) if before else "",
    })

changes = pd.DataFrame(rows)
print("\nMedian before/after regex similarity:",
      changes.loc[changes["before_after_similarity"] > 0, "before_after_similarity"].median())



text = (changes["regex_shape"] + " " + changes["pattern"] + " " +
        changes["fix_strategy"].str.replace(" ", "_").str.replace(",_", " "))
vectors = TfidfVectorizer(token_pattern=r"\S+", ngram_range=(1, 2)).fit_transform(text).toarray()
clustering = AgglomerativeClustering(n_clusters=None, metric="cosine", linkage="average",
                                     distance_threshold=0.6)
changes["cluster"] = clustering.fit_predict(vectors)

clusters = (changes.groupby("cluster")
            .agg(size=("cve_id", "size"), cves=("cve_id", "nunique"),
                 main_pattern=("pattern", lambda s: s.mode()[0]),
                 example_before=("before_regex", "first"), example_after=("after_regex", "first"))
            .sort_values("size", ascending=False))

patterns = (changes.groupby("pattern")
            .agg(records=("cve_id", "size"), cves=("cve_id", "nunique"), repos=("repo_url", "nunique"),
                 common_fix=("fix_strategy", lambda s: s.mode()[0]),
                 examples=("before_regex", lambda s: " | ".join(s[s != ""].unique()[:3])))
            .sort_values("cves", ascending=False))
patterns["recurring"] = patterns["cves"] >= 2      

print("\nClusters:", len(clusters), "| clusters with 2+ changes:", (clusters["size"] > 1).sum())
print("\nCandidate recurring patterns:")
print(patterns[["records", "cves", "repos", "recurring", "common_fix"]].to_string())


df.drop(columns=["clean_diff", "code_before", "code_after", "diff"]).to_csv("1_preprocessed.csv", index=False)
changes.to_csv("2_before_after_comparison.csv", index=False)
clusters.to_csv("3_clusters.csv")
patterns.to_csv("4_candidate_patterns.csv")
print("\nSaved: 1_preprocessed.csv, 2_before_after_comparison.csv, 3_clusters.csv, 4_candidate_patterns.csv")
