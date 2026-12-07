"""Bar chart of triage label distribution from triage_checked.csv.

Run:  uv run python plot_triage.py            (reads triage_checked.csv)
      uv run python plot_triage.py other.csv  (any other file)
Saves triage_distribution.png and .pdf (PDF is best for LaTeX).
"""
import sys
from collections import Counter
import csv

import matplotlib.pyplot as plt

CSV_FILE = sys.argv[1] if len(sys.argv) > 1 else "triage_checked.csv"
LABEL_COLUMN = "Label"

# BUG_FINDER rows are first-party code with a super-linear regex -> count as TP.
MERGE = {"BUG_FINDER": "TP"}
ORDER = ["TP", "VENDORED", "FP", "UNCLEAR"]

with open(CSV_FILE, newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f, delimiter=";"))
labels = [MERGE.get(r[LABEL_COLUMN].strip().upper(), r[LABEL_COLUMN].strip().upper())
          for r in rows if r.get(LABEL_COLUMN, "").strip()]
counts = Counter(labels)
total = sum(counts.values())

# Keep the fixed order; append any unexpected labels at the end.
cats = [c for c in ORDER if counts[c]] + sorted(c for c in counts if c not in ORDER)
values = [counts[c] for c in cats]

fig, ax = plt.subplots(figsize=(6, 0.6 * len(cats) + 1))
bars = ax.barh(cats, values, color="#257de0", height=0.6)
ax.invert_yaxis()  # first category on top

for bar, v in zip(bars, values):
    ax.text(bar.get_width() + total * 0.01, bar.get_y() + bar.get_height() / 2,
            f"{v} ({v / total:.0%})", va="center", fontsize=10, color="#191919")

ax.set_xlabel("Number of sampled candidates", color="#666666")
ax.set_xlim(0, max(values) * 1.2)
for side in ("top", "right"):
    ax.spines[side].set_visible(False)
ax.spines["left"].set_color("#cccccc")
ax.spines["bottom"].set_color("#cccccc")
ax.tick_params(colors="#666666")
ax.xaxis.grid(True, color="#eeeeee")
ax.set_axisbelow(True)

fig.tight_layout()
fig.savefig("triage_distribution.png", dpi=200)
fig.savefig("triage_distribution.pdf")

print(dict(zip(cats, values)), "total:", total)
tp, vend, fp = counts["TP"], counts["VENDORED"], counts["FP"]
if tp + vend + fp:
    print(f"Detector precision    (TP+VENDORED)/(TP+VENDORED+FP) = {(tp + vend) / (tp + vend + fp):.1%}")
    print(f"First-party precision TP/(TP+VENDORED+FP)            = {tp / (tp + vend + fp):.1%}")