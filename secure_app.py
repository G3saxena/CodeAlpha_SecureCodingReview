import os
import re
import sqlite3
import subprocess
from flask import Flask, request
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# FIX 1: Load secret key from environment variables
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(32))

def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    # FIX 2: Strong salted password hashing (PBKDF2/scrypt via Werkzeug)
    strong_hash = generate_password_hash("Admin@123")
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', ?)", (strong_hash,))
    conn.commit()
    conn.close()

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # FIX 3: Parameterized SQL Query prevents SQL Injection
    cursor.execute("SELECT password FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if row and check_password_hash(row[0], password):
        # FIX 4: Escape user input to prevent Reflected XSS
        return f"Welcome back, {escape(username)}!"
    return "Invalid credentials", 401

@app.route("/ping", methods=["GET"])
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    # FIX 5: Strict input allowlist + shell=False prevents OS Command Injection
    if not re.match(r"^[a-zA-Z0-9.-]+$", host):
        return "Invalid hostname format", 400

    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=False)
    return f"<pre>{escape(result.stdout)}</pre>"

if __name__ == "__main__":
    init_db()
    # Disable debug mode in production
    app.run(debug=False)