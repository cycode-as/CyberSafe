# ============================================================
#  CyberSafe Gateway — Configuration
#  Change PROTECTED_APP_URL to point at any Flask app you
#  want to protect.
# ============================================================

PROTECTED_APP_URL = "http://localhost:5001"

# Maximum entries kept in the in-memory attack log
MAX_LOG_ENTRIES = 200

# Ports
GATEWAY_PORT  = 5000
PROTECTED_PORT = 5001
