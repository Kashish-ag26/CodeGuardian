"""
SECURE counterpart of vulnerable_app/app.py demonstrating recommended fixes.
"""
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, abort, request
from markupsafe import escape

app = Flask(__name__)

# 1. Credentials come from the environment / a secret manager
DB_PASSWORD = os.environ.get("DB_PASSWORD")

UPLOAD_ROOT = Path("/var/data/uploads").resolve()


# 2. Parameterised query
@app.route("/user")
def get_user():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return str(cursor.fetchall())


# 3. Argument list, no shell, validated input
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if not host.replace(".", "").replace("-", "").isalnum():
        abort(400)
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5, check=False)
    return result.stdout


# 4. Slow, salted key derivation
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


# 5. Safe data format instead of pickle
@app.route("/load", methods=["POST"])
def load_profile():
    profile = json.loads(request.get_data(as_text=True))
    return str(profile)


# 6. Resolve and confine paths to the upload root
@app.route("/download")
def download():
    target = (UPLOAD_ROOT / request.args.get("file", "")).resolve()
    if not target.is_relative_to(UPLOAD_ROOT) or not target.is_file():
        abort(404)
    return target.read_text()


# 7. Escape untrusted output
@app.route("/greet")
def greet():
    return "<h1>Hello " + str(escape(request.args.get("name", ""))) + "</h1>"


def make_reset_token() -> str:
    return secrets.token_urlsafe(32)


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
