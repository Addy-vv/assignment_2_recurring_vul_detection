import pandas as pd
import os

df = pd.read_csv("hits.csv")

print(f"Total hits: {len(df)}")
print(f"Unique regexes: {df['regex'].nunique()}")
print(f"Unique files: {df.groupby(['repo', 'path']).ngroups}")
print()

print("By extractor:")
print(df['extractor'].value_counts())
print()

print("By pattern:")
print(df['pattern_id'].value_counts())
print()

gold = pd.read_csv("../2_before_after_comparison.csv")
gold_repos = set(gold['repo_url'].str.replace('https://github.com/', '', regex=False).dropna())
overlap = gold_repos & set(df['repo'].unique())
print(f"Gold-set recall: {len(overlap)}/{len(gold_repos)}")
for r in sorted(overlap):
    print(f"  {r}")