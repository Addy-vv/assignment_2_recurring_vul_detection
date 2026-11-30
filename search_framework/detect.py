import json, re, os, glob, csv, urllib.request, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from keywords import PATTERNS
import requests


# Regex extraction from JS source
LITERAL = re.compile(r'/(?![/*])((?:\\.|[^/\\\n])+)/([gimsuy]*)')
CTOR    = re.compile(r'(?:new\s+)?RegExp\(\s*["\']((?:\\.|[^"\'\\])*)["\']')
STR_PAT = re.compile(r'["\']((?:\\\\.|[^"\'\\\\])*(?:\(\?*[^)]*[*+]\)[*+]|\S[*+]\??.{0,6}?\S[*+])[^"\']*)["\']')


# limits so detection stays fast. Some very long regex strings caused
# long runtimes during testing, so we skip anything over these sizes.
MAX_FILE_BYTES = 300_000
MAX_REGEX_LEN  = 1000


def fetch(repo, path):
    url = f"https://raw.githubusercontent.com/{repo}/HEAD/{path}"
    try:
        r = requests.get(url, timeout=(3, 8))
        return r.text[:MAX_FILE_BYTES]
    except Exception:
        return ""


def extract(src):
    if len(src) > MAX_FILE_BYTES:
        return []
    out = []
    for m in LITERAL.finditer(src):
        out.append(("literal", m.group(1)))
    for m in CTOR.finditer(src):
        out.append(("constructor", m.group(1)))
    for m in STR_PAT.finditer(src):
        out.append(("string_pattern", m.group(1)))
    return out


# detection rules, ported from 4_candidate_patterns.csv
def is_nested(p):
    if len(p) > MAX_REGEX_LEN:
        return False
    # rewritten after the original regex-based check hung on one repository.
    # this version scans linearly and never backtracks.
    for m in re.finditer(r'\)[*+]', p):
        close_idx = m.start()
        depth = 1
        i = close_idx - 1
        while i >= 0 and depth > 0:
            c = p[i]
            if c == ')' and (i == 0 or p[i-1] != '\\'):
                depth += 1
            elif c == '(' and (i == 0 or p[i-1] != '\\'):
                depth -= 1
                if depth == 0:
                    break
            i -= 1
        if depth == 0:
            body = p[i+1:close_idx]
            if re.search(r'[*+]', body):
                return True
    return False


def is_unanchored(p):
    if len(p) > MAX_REGEX_LEN:
        return False
    return (not p.startswith("^")
            and re.match(r'.{0,4}[\s\S\d\D\w\W.][*+]', p) is not None)


TOKENS = [r'\s', r'\S', r'\d', r'\D', r'\w', r'\W', r'\.']
def is_adjacent(p):
    if len(p) > MAX_REGEX_LEN:
        return False
    for a in TOKENS:
        for b in TOKENS:
            if re.search(rf'{a}[*+]\??.{{0,6}}?{b}[*+]', p):
                return True
    return False


RULES = {
    "ADJACENT_LOOPS":     is_adjacent,
    "UNANCHORED_LOOP":    is_unanchored,
    "NESTED_QUANTIFIER":  is_nested,
}


# Skip generated and vendored files
SKIP = ["/build/", "/dist/", "/node_modules/", ".min.js", "css-vars.js",
        "/vendor/", "/bower_components/"]

def is_noise(path):
    return any(s in path for s in SKIP)


if __name__ == "__main__":
    targets = {}
    for f in glob.glob("results/*.json"):
        for hit in json.load(open(f)):
            repo = hit["repository"]["nameWithOwner"]
            path = hit["path"]
            if is_noise(path):
                continue
            key = (repo, path)
            if key not in targets:
                targets[key] = hit["url"]

    print(f"Fetching {len(targets)} files...", flush=True)
    start = time.time()

    def process(item):
        (repo, path), url = item
        t0 = time.time()
        src = fetch(repo, path)
        dt = time.time() - t0
        if not src:
            print(f"  {repo}/{path}  (empty, {dt:.1f}s)", flush=True)
            return []
        out = []
        for kind, rx in extract(src):
            for pid, rule in RULES.items():
                if rule(rx):
                    out.append({"repo": repo, "path": path,
                                "pattern_id": pid, "regex": rx,
                                "extractor": kind, "url": url})
        print(f"  {repo}/{path}  {dt:.1f}s  {len(out)} hits", flush=True)
        return out

    rows = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        futures = [ex.submit(process, item) for item in targets.items()]
        for fut in as_completed(futures):
            try:
                rows.extend(fut.result())
            except Exception as e:
                print(f"Error: {type(e).__name__}: {e}", flush=True)

    if rows:
        with open("hits.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=rows[0].keys())
            w.writeheader()
            w.writerows(rows)

    print(f"\nDone: {len(rows)} hits from {len(targets)} files in {time.time()-start:.0f}s", flush=True)