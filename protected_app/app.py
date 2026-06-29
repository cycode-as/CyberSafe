# ============================================================
#  CyberSafe — Protected Demo Application
#  Listens on port 5001.
#
#  This is an ORDINARY Flask website with NO security logic.
#  It simply processes requests and returns responses.
#  CyberSafe (the gateway on :5000) is responsible for
#  all threat detection and blocking.
# ============================================================

from flask import Flask, request, jsonify, render_template, redirect, url_for

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static",
)

# ── health check (polled by the gateway dashboard) ───────────

@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "protected-demo"}), 200


# ── pages ─────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/register")
def register_page():
    return render_template("register.html")


@app.route("/search")
def search_page():
    return render_template("search.html")


@app.route("/feedback")
def feedback_page():
    return render_template("feedback.html")


# ── form endpoints ────────────────────────────────────────────
#  No validation, no sanitization — the gateway handles that.

@app.route("/submit/login", methods=["POST"])
def submit_login():
    username = request.form.get("username", "")
    # In a real app this would check a database.
    return jsonify({
        "status":  "success",
        "message": f"Welcome, {username}! Login processed successfully.",
    })


@app.route("/submit/search", methods=["POST"])
def submit_search():
    query = request.form.get("query", "")
    # Simulated search results.
    results = [
        f"Result 1 for: {query}",
        f"Result 2 for: {query}",
        f"Result 3 for: {query}",
    ]
    return jsonify({
        "status":  "success",
        "message": f"Search completed. Found 3 results for '{query}'.",
        "results": results,
    })


@app.route("/submit/feedback", methods=["POST"])
def submit_feedback():
    name    = request.form.get("name", "Anonymous")
    message = request.form.get("message", "")
    return jsonify({
        "status":  "success",
        "message": f"Thank you, {name}! Your feedback has been received.",
    })


@app.route("/submit/register", methods=["POST"])
def submit_register():
    name  = request.form.get("name", "")
    email = request.form.get("email", "")
    return jsonify({
        "status":  "success",
        "message": f"Account created for {name} ({email}). Welcome aboard!",
    })


# ── boot ──────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  🛡  Protected Demo Application")
    print("     Running on http://localhost:5001")
    print("     (Access ONLY through the WAF at :5000)")
    print("=" * 60 + "\n")
    app.run(debug=True, port=5001, use_reloader=True)
