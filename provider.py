from flask import Flask, request, redirect, jsonify, render_template_string, session, render_template
from authlib.common.security import generate_token
import time
import os
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
app.secret_key = "dummy-secret-key"

REDIRECT_URI = os.getenv("REDIRECT_URI", "http://vuln-lab.local:8035/callback")

# Dummy database client
clients = {
    "1stapp": {
        "client_id": "1stapp",
        "client_secret": "supersecret",
        "redirect_uri": REDIRECT_URI
    }
}

# Dummy user database
users = {
    "victim_user": "password123",
    "admin": "adminpass"
}

tokens = {}  # code/token storage


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if username in users and users[username] == password:
            session["logged_in"] = True
            session["username"] = username
            return redirect(session.get("pending_auth_url", "/"))
        else:
            error = "Invalid username or password"

    return render_template("sso_login.html", error=error)


@app.route("/oauth/authorize")
def authorize():
    client_id = request.args.get("client_id")
    redirect_uri = request.args.get("redirect_uri")
    response_type = request.args.get("response_type", "code")
    state = request.args.get("state")

    client = clients.get(client_id)

    # FIX: if not client or not redirect_uri.startswith(client["redirect_uri"]):
    if not client:
        return "Invalid client or redirect_uri", 400

    # Jika belum login, simpan URL authorize dan minta login dulu
    if not session.get("logged_in"):
        session["pending_auth_url"] = request.url
        return redirect("/login")

    # Kalau sudah login, lanjut keluarkan code/token
    if response_type == "code":
        code = generate_token(32)
        tokens[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": request.args.get("scope"),
            "expires_at": time.time() + 300,
            "username": session["username"]
        }
        uri = f"{redirect_uri}?code={code}"
        if state:
            uri += f"&state={state}"
        return redirect(uri)

    elif response_type == "token":
        access_token = generate_token(32)
        tokens[access_token] = {
            "client_id": client_id,
            "scope": request.args.get("scope"),
            "expires_at": time.time() + 3600,
            "username": session["username"]
        }
        uri = f"{redirect_uri}#access_token={access_token}"
        if state:
            uri += f"&state={state}"
        return redirect(uri)

    return "Unsupported response_type", 400


@app.route("/oauth/token", methods=["POST"])
def token_endpoint():
    code = request.form.get("code")
    client_id = request.form.get("client_id")
    client_secret = request.form.get("client_secret")

    if not code or code not in tokens:
        return jsonify({"error": "invalid_grant"}), 400

    if clients[client_id]["client_secret"] != client_secret:
        return jsonify({"error": "invalid_client"}), 400

    access_token = generate_token(32)
    tokens[access_token] = {
        "client_id": client_id,
        "scope": tokens[code]["scope"],
        "expires_at": time.time() + 3600,
        "username": tokens[code]["username"]
    }
    del tokens[code]

    return jsonify({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600
    })


@app.route("/api/userinfo")
def userinfo():
    auth_header = request.headers.get("Authorization", "")
    token_value = auth_header.replace("Bearer ", "")
    token_data = tokens.get(token_value)

    if not token_data or token_data["expires_at"] < time.time():
        return jsonify({"error": "invalid_token"}), 401

    return jsonify({
        "id": 1,
        "username": token_data["username"],
        "email": f"{token_data['username']}@example.com"
    })


if __name__ == "__main__":
    app.run(host='0.0.0.0', port=8034, debug=True)
