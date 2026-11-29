PATTERNS = {
    "ADJACENT_LOOPS": [
        r"\S+@\S+",
        r"\s*,\s*",
        r"\s*\n\s*",
        r"\d*\.?\d+",
    ],
    "UNANCHORED_LOOP": [
        r"\s+$",
        r"\s*$",
        r"[\s\S]+?",
    ],
    "NESTED_QUANTIFIER": [
        r"(a+)+",
        r"([^)]+)+",
        r"(.*)*",
        r"(.+)+",
    ],
}

LANGUAGE = "javascript"