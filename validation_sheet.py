
import pandas as pd

changes = pd.read_csv("2_before_after_comparison.csv").fillna("")
patterns = pd.read_csv("4_candidate_patterns.csv")

recurring = patterns.loc[patterns["recurring"] & (patterns["pattern"] != "NOT_DETECTED"), "pattern"]
picks = {p: 3 for p in recurring}
picks["NOT_DETECTED"] = 2


changes["has_pair"] = (changes["before_regex"] != "") & (changes["after_regex"] != "")
changes = changes.sort_values("has_pair", ascending=False, kind="stable")

examples = []
for pattern, n in picks.items():
    rows = changes[changes["pattern"] == pattern].drop_duplicates("cve_id")   
    varied = rows.drop_duplicates("fix_strategy")     
    examples.append(pd.concat([varied, rows]).drop_duplicates("cve_id").head(n))

sheet = pd.concat(examples)[["cve_id", "commit", "filename", "before_regex", "after_regex",
                             "pattern", "fix_strategy"]]
sheet.insert(0, "id", range(1, len(sheet) + 1))
for col in ["checked_by", "pattern_correct (Y/N)", "fix_correct (Y/N)", "notes"]:
    sheet[col] = ""

sheet.to_csv("5_validation_sheet.csv", index=False)
print(sheet[["id", "cve_id", "pattern", "before_regex"]].to_string(index=False))
print("\nSaved 5_validation_sheet.csv with", len(sheet), "examples")
