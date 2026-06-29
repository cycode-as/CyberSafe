# ============================================================
#  CyberSafe Gateway — Reverse Proxy
#  Forwards clean requests to the protected application,
#  preserving method, form data, query params, and headers.
# ============================================================

import requests
from flask import request, Response
from gateway.config import PROTECTED_APP_URL

# Headers we should NOT pass upstream (hop-by-hop)
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade",
    "host",               # will be set by requests itself
}


def forward_request() -> Response:
    """
    Forward the current Flask request to PROTECTED_APP_URL and return
    the upstream response as a Flask Response object.
    """
    target_url = PROTECTED_APP_URL.rstrip("/") + request.full_path.rstrip("?")

    # Filter inbound headers
    headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in _HOP_BY_HOP
    }
    # Tell the protected app who the real client is
    headers["X-Forwarded-For"]   = request.remote_addr
    headers["X-Forwarded-By"]    = "CyberSafe-WAF"
    headers["X-Real-IP"]         = request.remote_addr

    try:
        upstream = requests.request(
            method  = request.method,
            url     = target_url,
            headers = headers,
            params  = request.args,
            data    = request.form or None,
            json    = request.get_json(silent=True),
            files   = {k: v for k, v in request.files.items()} if request.files else None,
            timeout = 10,
            allow_redirects = False,
        )
    except requests.exceptions.ConnectionError:
        return Response(
            '{"status":"error","message":"Protected application is offline."}',
            status=502,
            mimetype="application/json"
        )
    except requests.exceptions.Timeout:
        return Response(
            '{"status":"error","message":"Protected application timed out."}',
            status=504,
            mimetype="application/json"
        )

    # Strip hop-by-hop headers from the upstream response
    resp_headers = {
        k: v
        for k, v in upstream.headers.items()
        if k.lower() not in _HOP_BY_HOP
    }

    return Response(
        response   = upstream.content,
        status     = upstream.status_code,
        headers    = resp_headers,
        mimetype   = upstream.headers.get("Content-Type", "application/json"),
    )
