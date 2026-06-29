# ============================================================
#  CyberSafe Gateway — Threat Detection Engine
#  Runs every inbound value against the regex ruleset.
# ============================================================

import re
from gateway.rules import ATTACK_PATTERNS


def detect_threat(input_string: str) -> dict:
    """
    Scan a single string value for known attack patterns.

    Returns a result dict:
      is_malicious     bool
      attack_type      str   ("Clean" if safe)
      severity         str   ("NONE" | "HIGH" | "CRITICAL")
      matched_pattern  str
      confidence       str
    """
    if not input_string or not input_string.strip():
        return {
            "is_malicious": False,
            "attack_type": "Clean",
            "severity": "NONE",
            "matched_pattern": "",
            "confidence": "N/A"
        }

    for attack_type, config in ATTACK_PATTERNS.items():
        for pattern in config["patterns"]:
            try:
                if re.search(pattern, input_string, re.IGNORECASE):
                    return {
                        "is_malicious": True,
                        "attack_type": attack_type,
                        "severity": config["severity"],
                        "matched_pattern": pattern,
                        "confidence": "High"
                    }
            except re.error:
                continue

    return {
        "is_malicious": False,
        "attack_type": "Clean",
        "severity": "NONE",
        "matched_pattern": "",
        "confidence": "High"
    }
