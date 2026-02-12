"""
User Authentication Module
Handles user login, registration, and session management.
"""

import os
import sqlite3
import hashlib
import pickle
import subprocess
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Hardcoded credentials & secrets
# ──────────────────────────────────────────────────────────
DATABASE_PASSWORD = "SuperSecret123!"
ADMIN_API_KEY = "sk-proj-abc123def456ghi789jkl012mno345"
JWT_SECRET = "my-jwt-secret-do-not-share"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def get_db_connection():
    """Connect to the database"""
    conn = sqlite3.connect("users.db")
    return conn


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: SQL Injection
# ──────────────────────────────────────────────────────────
@app.route("/login", methods=["POST"])
def login():
    """Authenticate user - VULNERABLE TO SQL INJECTION"""
    username = request.form.get("username")
    password = request.form.get("password")

    conn = get_db_connection()
    cursor = conn.cursor()

    # Direct string concatenation → SQL injection!
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    user = cursor.fetchone()

    if user:
        # 🔴 Logging sensitive data
        print(f"[AUTH] User {username} logged in with password: {password}")
        return jsonify({"status": "success", "token": ADMIN_API_KEY})
    else:
        return jsonify({"status": "failed"}), 401


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Command Injection
# ──────────────────────────────────────────────────────────
@app.route("/lookup", methods=["GET"])
def dns_lookup():
    """Perform DNS lookup - VULNERABLE TO COMMAND INJECTION"""
    hostname = request.args.get("host")

    # User input directly in os.system → command injection!
    os.system("nslookup " + hostname)

    # Also vulnerable via subprocess with shell=True
    result = subprocess.check_output("ping -c 3 " + hostname, shell=True)
    return result


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Cross-Site Scripting (XSS)
# ──────────────────────────────────────────────────────────
@app.route("/profile")
def user_profile():
    """Render user profile - VULNERABLE TO XSS"""
    name = request.args.get("name", "Guest")

    # User input directly rendered as HTML → XSS!
    html = f"""
    <html>
    <body>
        <h1>Welcome, {name}!</h1>
        <p>Your profile page</p>
        <div id="bio">{request.args.get("bio", "")}</div>
    </body>
    </html>
    """
    return render_template_string(html)


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Insecure Deserialization
# ──────────────────────────────────────────────────────────
@app.route("/import-settings", methods=["POST"])
def import_settings():
    """Import user settings - VULNERABLE TO DESERIALIZATION ATTACK"""
    raw_data = request.get_data()

    # pickle.loads on untrusted data → remote code execution!
    settings = pickle.loads(raw_data)
    return jsonify({"imported": len(settings)})


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Path Traversal
# ──────────────────────────────────────────────────────────
@app.route("/download")
def download_file():
    """Download file - VULNERABLE TO PATH TRAVERSAL"""
    filename = request.args.get("file")

    # No sanitization → can read /etc/passwd, etc.
    file_path = os.path.join("/app/uploads", filename)
    with open(file_path, "r") as f:
        return f.read()


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Weak Cryptography
# ──────────────────────────────────────────────────────────
def hash_password(password: str) -> str:
    """Hash a password - USING WEAK ALGORITHM"""
    # MD5 is broken for password hashing!
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    """Verify password"""
    return hashlib.md5(password.encode()).hexdigest() == hashed


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Missing Authentication on Admin Endpoint
# ──────────────────────────────────────────────────────────
@app.route("/admin/users", methods=["GET"])
def list_all_users():
    """List all users - NO AUTHENTICATION CHECK!"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM users")
    users = cursor.fetchall()
    return jsonify({"users": users})


@app.route("/admin/delete-user", methods=["DELETE"])
def delete_user():
    """Delete a user - NO AUTHENTICATION CHECK!"""
    user_id = request.args.get("id")

    conn = get_db_connection()
    cursor = conn.cursor()
    # Also SQL injection via string formatting
    cursor.execute(f"DELETE FROM users WHERE id = {user_id}")
    conn.commit()
    return jsonify({"deleted": user_id})


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: SSRF (Server-Side Request Forgery)
# ──────────────────────────────────────────────────────────
@app.route("/fetch-url")
def fetch_external():
    """Fetch external URL - VULNERABLE TO SSRF"""
    import requests as req

    url = request.args.get("url")
    # Fetches ANY URL including internal services
    response = req.get(url, verify=False)  # Also disables SSL verification!
    return response.text


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Eval on User Input
# ──────────────────────────────────────────────────────────
@app.route("/calculate")
def calculator():
    """Calculator endpoint - VULNERABLE TO CODE INJECTION"""
    expression = request.args.get("expr")

    # eval() on user input → arbitrary code execution!
    result = eval(expression)
    return jsonify({"result": result})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
