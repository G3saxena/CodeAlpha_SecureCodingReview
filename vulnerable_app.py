import sqlite3
import subprocess
import hashlib
from flask import Flask, request

app = Flask(__name__)

# VULNERABILITY 1: Hardcoded Secret Key
app.secret_key = "super_secret_admin_key_123"

def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    # VULNERABILITY 2: Weak Cryptographic Hashing (MD5 without salt)
    weak_hash = hashlib.md5("Admin@123".encode()).hexdigest()
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', ?)", (weak_hash,))
    conn.commit()
    conn.close()

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    hashed_pw = hashlib.md5(password.encode()).hexdigest()

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABILITY 3: SQL Injection via String Formatting
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{hashed_pw}'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        return f"Welcome back, {username}!"  # VULNERABILITY 4: Reflected XSS
    return "Invalid credentials", 401

@app.route("/ping", methods=["GET"])
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABILITY 5: OS Command Injection
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return f"<pre>{output.decode()}</pre>"

if __name__ == "__main__":
    init_db()
    app.run(debug=True)