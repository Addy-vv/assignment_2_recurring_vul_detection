PATTERNS = {
    "ADJACENT_LOOPS": ['"\\S+@\\S+"', '"\\s*,\\s*"', '"\\s*\\n\\s*"'],
    "UNANCHORED_LOOP": ['"\\s+$"', '"\\s*$"', '"[\\s\\S]+?"'],
    "NESTED_QUANTIFIER": ['"(a+)+"', '"([^)]+)+"', '"(.*)*"', '"(.+)+"'],
}

LANGUAGE = "javascript"
LIMIT = 100  # pilot
LANGUAGE = "javascript"