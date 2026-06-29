# ⬡ CyberSanitize — Reverse-Proxy Web Application Firewall

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0-lightgrey?logo=flask)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A 4th-semester mini-project demonstrating real Web Application Firewall concepts.  
CyberSanitize is a **reverse-proxy WAF** that sits silently between the browser and a protected web application, inspecting every request before it reaches the backend.

---

## Features

- **Reverse-proxy architecture** — WAF is completely transparent to the protected app
- **Real-time threat detection** using regex pattern matching
- **Four attack categories** — SQL Injection, XSS, Command Injection, Path Traversal
- **Severity classification** — CRITICAL / HIGH / CLEAN
- **Live security dashboard** — auto-refreshing, monitoring-only admin interface
- **Inline block messages** — user-friendly error on the protected website when a request is rejected
- **Persistent request logging** — every request written to `logs/requests.log`
- **CORS-aware** — protected site on :5001 can safely POST to gateway on :5000
- **Zero security logic in the protected app** — all protection lives in the gateway

---

## Architecture

```
  END USER
     │
     │  opens http://localhost:5001
     ▼
┌──────────────────────────────┐
│   Protected Website  :5001   │  ← InfoTech Corporation (plain Flask, no security)
│   Login · Register           │
│   Search · Feedback          │
└──────────┬───────────────────┘
           │  form submit → POST http://localhost:5000/submit/*
           ▼
┌──────────────────────────────┐
│  CyberSanitize Gateway :5000 │  ← WAF (inspection layer)
│  • Regex detection engine    │
│  • Severity classification   │
│  • Request logging           │
│  • Reverse proxy             │
└─────────┬──────────┬─────────┘
          │          │
   Malicious       Clean
          │          │
          ▼          ▼
      403 + log   Forward to
      (blocked)   :5001 backend

  ADMIN
     │
     │  opens http://localhost:5000/dashboard
     ▼
┌──────────────────────────────┐
│  CyberSanitize Dashboard     │  ← Security operations view
│  Real-time stats · logs      │     (no forms, monitoring only)
└──────────────────────────────┘
```

---

## Technology Stack

| Component | Technology |
|-----------|------------|
| WAF Gateway | Python 3.10, Flask 3.0 |
| Reverse Proxy | Python `requests` library |
| Detection Engine | Python `re` (regex) |
| Protected App | Python 3.10, Flask 3.0 |
| Dashboard UI | HTML5, CSS3, Vanilla JavaScript |
| Logging | In-memory + JSON file sink |

---

## Folder Structure

```
CyberSanitize/
│
├── gateway/                    # WAF Gateway (port 5000)
│   ├── app.py                  # Entry point — Flask app, routes, CORS, boot
│   ├── proxy.py                # Reverse-proxy — forwards clean requests to :5001
│   ├── detector.py             # Threat detection engine — runs regex patterns
│   ├── rules.py                # All attack patterns and severity definitions
│   ├── logger.py               # In-memory + file request logger
│   ├── config.py               # PROTECTED_APP_URL and port settings
│   ├── __init__.py             # Python package marker
│   ├── templates/
│   │   └── index.html          # Admin security dashboard
│   └── static/
│       ├── css/style.css       # Dashboard dark cyberpunk stylesheet
│       └── js/main.js          # Dashboard polling and rendering logic
│
├── protected_app/              # Protected Website (port 5001)
│   ├── app.py                  # Entry point — plain Flask site, no security logic
│   ├── templates/
│   │   ├── index.html          # Home page
│   │   ├── login.html          # Login form
│   │   ├── register.html       # Registration form
│   │   ├── search.html         # Search form
│   │   └── feedback.html       # Feedback form
│   └── static/
│       ├── css/app.css         # Protected site stylesheet + WAF block message styles
│       └── js/waf-handler.js   # Sends form POSTs to gateway, renders responses
│
├── logs/
│   ├── requests.log            # Runtime log — created automatically, not committed
│   └── .gitkeep                # Keeps the logs/ folder tracked in Git
│
├── screenshots/                # Project screenshots
│   ├── Protected Website.png
│   ├── Successful Login.png
│   ├── Blocked SQL Injection.png
│   ├── WAF Dashboard.png
│   └── .gitkeep
│
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── LICENSE                     # MIT License
└── .gitignore                  # Excludes venv, __pycache__, logs, editor files
```

---

## Installation

**Prerequisites:** Python 3.10 or higher

```bash
# 1. Clone the repository
git clone https://github.com/your-username/CyberSanitize.git
cd CyberSanitize

# 2. Create a virtual environment
python -m venv venv

# 3. Activate the virtual environment
# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt
```

---

## Running the Project

Open **two separate terminals** in the project root.

**Terminal 1 — Start the Protected Website**

```bash
python protected_app/app.py
```

Output:
```
🛡  Protected Demo Application
    Running on http://localhost:5001
```

**Terminal 2 — Start the WAF Gateway**

```bash
python gateway/app.py
```

Output:
```
⬡  CyberSanitize WAF Gateway
    WAF Dashboard  →  http://localhost:5000/dashboard
    Protecting     →  http://localhost:5001
    End users open →  http://localhost:5001/
```

**Then open in your browser:**

| URL | Who opens it | What it is |
|-----|-------------|------------|
| `http://localhost:5001/` | End user | Protected website (InfoTech Corporation) |
| `http://localhost:5000/dashboard` | Administrator | WAF security dashboard |

> **Important:** The protected website must be started before the gateway, so the gateway's health check can confirm it is online.

---

## Configuration

To protect a different Flask application, edit `gateway/config.py`:

```python
PROTECTED_APP_URL = "http://localhost:5001"   # change this URL
```

No other files need to be changed.

---

## Project Workflow

1. User opens `http://localhost:5001/` — sees a normal website
2. User fills in a form (login, register, search, or feedback) and clicks submit
3. The form's JavaScript (`waf-handler.js`) POSTs to `http://localhost:5000/submit/*` — the gateway
4. The gateway's detection engine scans every field against the regex ruleset
5. **If malicious:** gateway returns HTTP 403, logs the attack, the protected website displays a block message — the backend never receives the request
6. **If clean:** gateway forwards the request to `localhost:5001`, logs the pass, returns the backend's response to the browser
7. The admin dashboard at `http://localhost:5000/dashboard` updates in real time every 2 seconds

---

## Attack Types Supported

| Attack Type | Severity | Example Payloads |
|-------------|----------|-----------------|
| SQL Injection | CRITICAL | `' OR 1=1 --` · `UNION SELECT * FROM users` · `DROP TABLE` |
| Cross-Site Scripting (XSS) | HIGH | `<script>alert(1)</script>` · `<img src=x onerror=alert(document.cookie)>` |
| Command Injection | CRITICAL | `&& rm -rf /` · `; cat /etc/passwd` · `` `id` `` |
| Path Traversal | HIGH | `../../../etc/passwd` · `%2e%2e%2f` · `C:/Windows` |

All patterns are defined in `gateway/rules.py` and can be extended without modifying any other file.

---

## Dashboard Features

- **Gateway status** — live pulse indicator when the WAF is running
- **Protected app status** — polled every 2 seconds (ONLINE / OFFLINE)
- **Request counters** — Total · Blocked · Passed
- **Severity breakdown** — CRITICAL · HIGH · CLEAN counts with block-rate bar
- **Protected endpoints panel** — lists every guarded route
- **Live request log** — timestamp, method, endpoint, attack type, field, payload preview, source IP, decision
- **Auto-refresh toggle** — 2-second polling with on/off switch
- **Clear logs** — resets in-memory log and counters

---

## Screenshots

### Protected Website — Home
![Protected Website](screenshots/Protected%20Website.png)

---

### Successful Login — Clean Request Forwarded
![Successful Login](screenshots/Successful%20Login.png)

---

### Blocked SQL Injection — 403 Response
![Blocked SQL Injection](screenshots/Blocked%20SQL%20Injection.png)

---

### CyberSanitize WAF Dashboard
![WAF Dashboard](screenshots/WAF%20Dashboard.png)

---

## Future Scope

- [ ] Rate limiting and IP-based blocking
- [ ] JWT / session-based authentication for the dashboard
- [ ] Persistent database storage for logs (SQLite / PostgreSQL)
- [ ] YAML-configurable rule engine
- [ ] Whitelist / allowlist support
- [ ] Email or webhook alerts on critical threats
- [ ] Docker Compose setup for one-command deployment
- [ ] HTTPS support via self-signed certificate

---

## Contributors

| Name | Role |
|------|------|
| Ananya | Developer — Architecture, WAF Engine, Dashboard, UI |

---

## License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">
  <sub>Built as a 4th-semester mini-project to demonstrate reverse-proxy WAF concepts.</sub>
</div>
