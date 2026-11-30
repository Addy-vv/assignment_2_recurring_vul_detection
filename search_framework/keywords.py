PATTERNS = {
    "ADJACENT_LOOPS": ['"\\S+@\\S+"', '"\\s*,\\s*"', '"\\s*\\n\\s*"'],
    "UNANCHORED_LOOP": ['"\\s+$"', '"\\s*$"', '"[\\s\\S]+?"'],
    "NESTED_QUANTIFIER": ['"(a+)+"', '"([^)]+)+"', '"(.*)*"', '"(.+)+"'],
}

# secondary keywords to expand search... similar to paper
SECONDARY = ["trim", "replace", "match", "exec", "RegExp", "split", "parse", "validate"]

SKIP = ["/build/", "/dist/", "/node_modules/", ".min.js", "css-vars.js",
        "/vendor/", "/bower_components/",
        "jony5/CRNRSTN",
        "JonathanJihwanKim/pbip-documenter"]

GOLD_KEYWORDS = [
    "CDATA",
    "milliseconds",
    "rgba?",
    "semver",
    "sourceMappingURL",
    "doctype svg",
    "localhost",
]

LANGUAGE = "javascript"
LIMIT = 1000
