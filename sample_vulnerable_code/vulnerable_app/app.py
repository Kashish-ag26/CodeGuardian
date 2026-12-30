"""
INTENTIONALLY VULNERABLE SAMPLE APPLICATION - FOR LOCAL SCANNER TESTING ONLY.

Every credential in this file is a FAKE test value. Do not deploy this code.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, make_response, request

app = Flask(__name__)

# 1. Hardcoded credentials (fake test values)
DB_PASSWORD = "SuperSecret_Test_Password_123"
AWS_ACCESS_KEY_ID = "AKIAZ7EXAMPLE4TESTQX"
STRIPE_SECRET_KEY = "sk_test_51FakeTestKey0000000000000000aBcDeFgHiJkLmNoPq"


# 2. SQL injection
@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
    return str(cursor.fetchall())


# 3. Unsafe subprocess / command injection
@app.route("/ping")
def ping():
    host = request.args.get("host")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output


# 4. Weak cryptographic hashing
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


# 5. Unsafe deserialization
@app.route("/load", methods=["POST"])
def load_profile():
    data = request.get_data()
    profile = pickle.loads(data)
    return str(profile)


# 6. Insecure file handling / path traversal
@app.route("/download")
def download():
    filename = request.args.get("file")
    with open(os.path.join("/var/data/uploads", filename)) as fh:
        return fh.read()


# 7. Cross-site scripting
@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    resp = make_response("<h1>Hello " + name + "</h1>")
    return resp


# 8. Dangerous eval
@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
