# Secure Coding Review Report — CodeAlpha Cyber Security Internship

## 1. Executive Summary
- **Target Application:** Python Flask User Authentication & Diagnostic Utility (`vulnerable_app.py`)
- **Language / Framework:** Python 3 / Flask / SQLite
- **Review Methodology:** Manual line-by-line code inspection combined with static analysis rules (`Bandit` Python security linter)
- **Total Vulnerabilities Identified:** 5 (2 Critical, 2 High, 1 Medium)

---

## 2. Summary of Findings

| ID | Vulnerability | CWE | Severity | Location |
| :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | SQL Injection (SQLi) | CWE-89 | Critical | `vulnerable_app.py` (Line 29) |
| **VULN-02** | OS Command Injection | CWE-78 | Critical | `vulnerable_app.py` (Line 41) |
| **VULN-03** | Reflected Cross-Site Scripting (XSS) | CWE-79 | High | `vulnerable_app.py` (Line 34) |
| **VULN-04** | Weak Password Hashing (MD5) | CWE-328 | High | `vulnerable_app.py` (Lines 14, 24) |
| **VULN-05** | Hardcoded Secret Key & Debug Mode | CWE-798 | Medium | `vulnerable_app.py` (Lines 9, 46) |

---

## 3. Detailed Findings & Remediation

### VULN-01: SQL Injection (Critical)
- **Observation:** User input (`username`) is concatenated directly into an SQL query string using an f-string (`SELECT * FROM users WHERE username = '{username}'...`). An attacker can input `' OR '1'='1' --` to bypass authentication.
- **Remediation:** Replace string interpolation with parameterized queries (`?` placeholders) so the database driver treats user input strictly as data, never executable SQL.

### VULN-02: OS Command Injection (Critical)
- **Observation:** The `/ping` endpoint passes raw query parameter `host` directly into `subprocess.check_output(..., shell=True)`. Inputting `127.0.0.1; cat /etc/passwd` executes arbitrary system commands.
- **Remediation:** Validate `host` against a strict regex allowlist (`^[a-zA-Z0-9.-]+$`) and pass arguments as a list to `subprocess.run()` with `shell=False`.

### VULN-03: Reflected Cross-Site Scripting / XSS (High)
- **Observation:** The login response reflects the raw `username` directly into the HTML output without sanitization.
- **Remediation:** Wrap all user-controlled output in `flask.escape()` (or use Jinja2 auto-escaping templates) to neutralize HTML/JavaScript tags.

### VULN-04: Weak Cryptographic Hashing (High)
- **Observation:** Passwords are hashed using unsalted `hashlib.md5()`, which is vulnerable to collision attacks and rainbow-table lookups.
- **Remediation:** Use `werkzeug.security.generate_password_hash()` and `check_password_hash()`, which apply strong salted hashing algorithms (PBKDF2 / scrypt).

### VULN-05: Hardcoded Secrets & Debug Mode Enabled (Medium)
- **Observation:** `app.secret_key` is hardcoded in source control and `debug=True` is active, exposing interactive stack traces and session forgery risks.
- **Remediation:** Load secrets via `os.environ.get()` and set `debug=False` in production.

---

## 4. Verification Using Static Analysis (`Bandit`)
Running `bandit -r vulnerable_app.py` flags `B608` (SQL Injection), `B602` (`subprocess` with `shell=True`), `B324` (weak MD5 hash), `B105` (hardcoded secret), and `B201` (Flask debug mode). Running `bandit -r secure_app.py` confirms **0 High/Critical issues remaining**.