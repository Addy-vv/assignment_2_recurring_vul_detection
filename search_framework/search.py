import json, subprocess, time, hashlib, os
from keywords import PATTERNS, GOLD_KEYWORDS, LANGUAGE, LIMIT
OUT = "results"
os.makedirs(OUT, exist_ok=True)


def qhash(q):
    return hashlib.sha1(q.encode()).hexdigest()[:10]

def search(query, limit= LIMIT):
    path = os.path.join(OUT, qhash(query) + ".json")
    if os.path.exists(path):
        return path
    cmd = ["gh", "search", "code", query,
           "--language", LANGUAGE, "--limit", str(limit),
           "--json", "repository,path,url"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAIL", query, "|", r.stderr.strip()[:100])
        return None
    open(path, "w").write(r.stdout)
    time.sleep(7)          # 10 req/min limit
    return path

if __name__ == "__main__":
    for pattern, kws in PATTERNS.items():
        for kw in kws:
            path = search(kw)
            if path:
                n = len(json.load(open(path)))
                print(f"{pattern:20s} {kw:20s} -> {n} hits")

    for kw in GOLD_KEYWORDS:
        query = f'"{kw}"'
        path = search(query, limit=LIMIT)
        if path:
            n = len(json.load(open(path)))
            print(f"{'GOLD':20s} {query:20s} -> {n} hits")