import json, subprocess, time, hashlib, os
from keywords import PATTERNS, GOLD_KEYWORDS, LANGUAGE, LIMIT, SECONDARY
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
        if "rate limit" in r.stderr.lower() or "403" in r.stderr:
            print(f"  rate limited on {query[:30]} — waiting 65s...", flush=True)
            time.sleep(65)
            return search(query, limit=limit)  # retry once
        print("FAIL", query, "|", r.stderr.strip()[:100])
        return None
    open(path, "w").write(r.stdout)
    time.sleep(7)          # 10 req/min limit
    return path

if __name__ == "__main__":
    queries = []
    for pattern, kws in PATTERNS.items():
        for kw in kws:
            queries.append({"pattern": pattern, "query": kw})

    for pattern, kws in PATTERNS.items():
        for kw in kws:
            for sec in SECONDARY:
                queries.append({"pattern": pattern, "query" :f"{kw} {sec}"})

    for kw in GOLD_KEYWORDS:
        queries.append({"pattern": "GOLD", "query": f'"{kw}"'})

    print(f"TOTAL QUERIES : {len(queries)}")
    for q in queries:
        path = search(q["query"], limit= LIMIT)
        if path:
            n = len(json.load(open(path)))
            sat ="SATURATED" if n >= LIMIT else ""
            print(f"{q['pattern']:20s}{q['query'][:40]:40s} -> {n}{sat}")