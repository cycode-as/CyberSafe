# ============================================================
#  CyberSafe Gateway — Attack Pattern Rules
#  All regex patterns live here so they can be tuned without
#  touching any other file.
# ============================================================

ATTACK_PATTERNS = {
    "SQL Injection": {
        "severity": "CRITICAL",
        "patterns": [
            r"'\s*OR\s+[\w'\"]+\s*=\s*[\w'\"]+",
            r"'\s*OR\s+1\s*=\s*1",
            r"UNION\s+SELECT",
            r"DROP\s+TABLE",
            r"INSERT\s+INTO",
            r"DELETE\s+FROM",
            r"SELECT\s+.+\s+FROM",
            r"--\s*$",
            r";\s*--",
            r"xp_\w+",
            r"exec\s*\(",
            r"CAST\s*\(",
            r"SLEEP\s*\(\d+\)",
            r"BENCHMARK\s*\(",
            r"'\s*;\s*",
        ]
    },
    "XSS": {
        "severity": "HIGH",
        "patterns": [
            r"<\s*script",
            r"</\s*script\s*>",
            r"javascript\s*:",
            r"onerror\s*=",
            r"onload\s*=",
            r"onclick\s*=",
            r"onmouseover\s*=",
            r"<\s*iframe",
            r"<\s*img[^>]+onerror",
            r"alert\s*\(",
            r"document\.cookie",
            r"document\.write",
            r"eval\s*\(",
            r"expression\s*\(",
        ]
    },
    "Command Injection": {
        "severity": "CRITICAL",
        "patterns": [
            r"&&\s*\w",
            r"\|\|\s*\w",
            r";\s*(rm|ls|cat|wget|curl|chmod|chown|kill|ps|id|whoami)",
            r"`[^`]+`",
            r"\$\([^)]+\)",
            r"rm\s+-rf",
            r"cmd\.exe",
            r"powershell",
            r"/bin/(sh|bash|zsh)",
            r"nc\s+-",
            r"netcat",
        ]
    },
    "Path Traversal": {
        "severity": "HIGH",
        "patterns": [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e[%2f%5c]",
            r"/etc/passwd",
            r"/etc/shadow",
            r"/etc/hosts",
            r"C:\\Windows",
            r"C:/Windows",
            r"%00",
            r"\.\./\.\./",
        ]
    }
}
