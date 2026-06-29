# ============================================================
#  CyberSafe Gateway — In-Memory Request Logger
#  Stores both blocked and safe requests for the dashboard.
# ============================================================

import os
import json
from datetime import datetime, timezone
from gateway.config import MAX_LOG_ENTRIES

# ── in-memory store ──────────────────────────────────────────
_attack_log: list[dict] = []
_counters = {"total": 0, "blocked": 0, "passed": 0}

# ── optional file sink ───────────────────────────────────────
_LOG_DIR  = os.path.join(os.path.dirname(__file__), "..", "logs")
_LOG_FILE = os.path.join(_LOG_DIR, "requests.log")


def _write_to_file(entry: dict) -> None:
    try:
        os.makedirs(_LOG_DIR, exist_ok=True)
        with open(_LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass   # never crash the gateway over a log error


def log_blocked(
    source_ip: str,
    method: str,
    url: str,
    field: str,
    payload: str,
    attack_type: str,
    matched_pattern: str,
    severity: str,
) -> dict:
    """Record a blocked request and return the log entry."""
    _counters["total"]   += 1
    _counters["blocked"] += 1

    entry = {
        "id":              len(_attack_log) + 1,
        "timestamp":       datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source_ip":       source_ip,
        "method":          method,
        "target_url":      url,
        "field":           field,
        "input":           payload[:120],
        "attack_type":     attack_type,
        "matched_pattern": matched_pattern,
        "severity":        severity,
        "confidence":      "High",
        "action_taken":    "BLOCKED — request not forwarded",
        "status":          "BLOCKED",
    }

    _attack_log.insert(0, entry)
    _trim_log()
    _write_to_file(entry)
    return entry


def log_passed(
    source_ip: str,
    method: str,
    url: str,
    form_preview: str,
) -> dict:
    """Record a clean (forwarded) request and return the log entry."""
    _counters["total"]  += 1
    _counters["passed"] += 1

    entry = {
        "id":              len(_attack_log) + 1,
        "timestamp":       datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source_ip":       source_ip,
        "method":          method,
        "target_url":      url,
        "field":           "all",
        "input":           form_preview[:80],
        "attack_type":     "Clean",
        "matched_pattern": "",
        "severity":        "NONE",
        "confidence":      "High",
        "action_taken":    "FORWARDED to protected app",
        "status":          "PASSED",
    }

    _attack_log.insert(0, entry)
    _trim_log()
    _write_to_file(entry)
    return entry


def get_logs() -> list[dict]:
    return list(_attack_log)


def get_stats() -> dict:
    return dict(_counters)


def get_severity_counts() -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "NONE": 0}
    for e in _attack_log:
        sev = e.get("severity", "NONE")
        if sev in counts:
            counts[sev] += 1
    return counts


def clear_logs() -> None:
    _attack_log.clear()
    _counters["total"]   = 0
    _counters["blocked"] = 0
    _counters["passed"]  = 0


def _trim_log() -> None:
    while len(_attack_log) > MAX_LOG_ENTRIES:
        _attack_log.pop()
