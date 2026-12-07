# show distribution of FPs for what reason

import csv
from collections import Counter

CSV_FILE = "triage_checked.csv"

with open(CSV_FILE, newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f, delimiter=";"))

def label(r):
    lab = (r.get("Label") or "").strip().upper()
    return "TP" if lab == "BUG_FINDER" else lab

#for which reasons were the FP wrong
fps = [r for r in rows if label(r) == "FP"]
cats = Counter((r.get("fp_category") or "").strip() or "(empty)" for r in fps)
print(f"FP breakdown ({len(fps)} FPs):")
for cat, n in cats.most_common():
    print(f"  {cat:<20} {n:>3}  ({n / len(fps):.0%})")

# labels per detection pattern and per extractor
for col in ("pattern_id", "extractor"):
    print(f"\nLabels by {col}:")
    groups = sorted({r[col] for r in rows})
    print(f"  {'':<20} {'TP':>4} {'VEND':>5} {'FP':>4} {'UNCL':>5}")
    for g in groups:
        c = Counter(label(r) for r in rows if r[col] == g)
        print(f"  {g:<20} {c['TP']:>4} {c['VENDORED']:>5} {c['FP']:>4} {c['UNCLEAR']:>5}")