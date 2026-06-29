# ============================================================
#  CyberSafe — WAF Gateway                  port 5000
#
#  Responsibilities:
#    /dashboard          → WAF monitoring dashboard (admin)
#    /waf/api/*          → dashboard data APIs
#    /submit/*           → WAF inspection endpoint
#                          • inspects every inbound field
#                          • BLOCKED  → 403 JSON, logs attack
#                          • CLEAN    → forwards to :5001, logs pass
#
#  The protected website runs on :5001 and is what end users
#  open in their browser.  Every form on :5001 POSTs here
#  (absolute URL: http://localhost:5000/submit/*).
# ============================================================

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, render_template, request, jsonify
import requests as req_lib

from gateway.detector import detect_threat
from gateway.proxy    import forward_request
from gateway.logger   import (
    log_blocked, log_passed,
    get_logs, get_stats, get_severity_counts, clear_logs,
)
from gateway.config import PROTECTED_APP_URL, GATEWAY_PORT

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static",
)

# ── CORS — allow the protected site (:5001) to POST here ─────
#   Without this the browser blocks cross-origin fetch calls.

@app.after_request
def add_cors(response):
    # Allow requests from the protected site
    response.headers["Access-Control-Allow-Origin"]  = "http://localhost:5001"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response

@app.route("/submit/<path:subpath>", methods=["OPTIONS"])
@app.route("/waf/api/<path:subpath>",  methods=["OPTIONS"])
def cors_preflight(subpath):
    """Handle CORS preflight requests."""
    return "", 204


# ── helpers ──────────────────────────────────────────────────

def _source_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def _collect_inputs() -> dict:
    """Collect every string value from the request for inspection."""
    data = {}
    for k, v in request.form.items():
        data[k] = v
    for k, v in request.args.items():
        data[k] = v
    body = request.get_json(silent=True)
    if isinstance(body, dict):
        for k, v in body.items():
            if isinstance(v, str):
                data[k] = v
    return data


def _inspect_and_decide():
    """
    Run detection on every input field.
    Returns (blocked: bool, log_entry | None).
    """
    for field, value in _collect_inputs().items():
        if not value or not value.strip():
            continue
        result = detect_threat(value)
        if result["is_malicious"]:
            entry = log_blocked(
                source_ip       = _source_ip(),
                method          = request.method,
                url             = request.path,
                field           = field,
                payload         = value,
                attack_type     = result["attack_type"],
                matched_pattern = result["matched_pattern"],
                severity        = result["severity"],
            )
            return True, entry
    return False, None


# ── WAF Dashboard ─────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    return render_template("index.html")


# ── Dashboard APIs ────────────────────────────────────────────

@app.route("/waf/api/logs")
def api_logs():
    return jsonify(get_logs())


@app.route("/waf/api/logs/clear", methods=["POST"])
def api_logs_clear():
    clear_logs()
    return jsonify({"status": "success"})


@app.route("/waf/api/stats")
def api_stats():
    stats = get_stats()
    sevs  = get_severity_counts()
    try:
        ping = req_lib.get(PROTECTED_APP_URL + "/health", timeout=1)
        protected_status = "online" if ping.status_code < 500 else "degraded"
    except Exception:
        protected_status = "offline"

    return jsonify({
        **stats,
        "severity_counts":   sevs,
        "gateway_status":    "online",
        "protected_status":  protected_status,
        "protected_app_url": PROTECTED_APP_URL,
    })


# ── WAF Inspection + Proxy — /submit/* ───────────────────────
#
#  Every form on the protected site (localhost:5001) submits
#  to http://localhost:5000/submit/*.
#  We inspect here, then either block (403) or forward to :5001.

@app.route("/submit/<path:subpath>", methods=["GET", "POST"])
def waf_submit(subpath):
    blocked, entry = _inspect_and_decide()

    if blocked:
        return jsonify({
            "status":      "blocked",
            "attack_type": entry["attack_type"],
            "severity":    entry["severity"],
            "field":       entry["field"],
            "message": (
                f"Request blocked by CyberSafe. "
                f"Reason: {entry['attack_type']} detected. "
                f"Your request was rejected because it matched a known attack signature."
            ),
        }), 403

    # Clean — forward to the protected app backend
    log_passed(
        source_ip    = _source_ip(),
        method       = request.method,
        url          = request.path,
        form_preview = str(dict(request.form))[:80],
    )
    return forward_request()


# ── Root — redirect curious visitors to the protected site ───

@app.route("/")
def root():
    from flask import redirect
    return redirect("http://localhost:5001/")


# ── boot ─────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  ⬡  CyberSafe WAF Gateway")
    print(f"     WAF Dashboard  →  http://localhost:{GATEWAY_PORT}/dashboard")
    print(f"     Protecting     →  {PROTECTED_APP_URL}")
    print(f"     End users open →  http://localhost:5001/")
    print("=" * 60 + "\n")
    app.run(debug=True, port=GATEWAY_PORT, use_reloader=True)
