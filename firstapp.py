from flask import Flask, request, redirect, session, render_template
import requests
import os
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
app.secret_key = "victim-secret-key"

# ==========================
# Konfigurasi OAuth Provider
# ==========================
OAUTH_PROVIDER = "http://provider-oauth:8034"
OAUTH_PROVIDER_CLIENT = os.getenv("OAUTH_PROVIDER_CLIENT", "http://vuln-lab.local:8034")
CLIENT_ID = "1stapp"
CLIENT_SECRET = "supersecret"
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://vuln-lab.local:8035/callback")


# ==========================
# Home Page
# ==========================
@app.route("/")
def index():
    if "access_token" in session:
        return render_template("firstapp_index.html", access_token=session['access_token'])
    else:
        return render_template("firstapp_index.html", access_token=None)


# ==========================
# Login
# ==========================
@app.route("/login")
def login():
    auth_url = (
        f"{OAUTH_PROVIDER_CLIENT}/oauth/authorize"
        f"?client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"  # vuln: bisa dimanipulasi attacker
        f"&response_type=code"
        f"&scope=profile"
    )
    return redirect(auth_url)


# ==========================
# Callback
# ==========================
@app.route("/callback")
def callback():
    # vuln: tidak validasi 'code' dan 'state', juga tidak cek asal redirect
    code = request.args.get("code")

    # Tukar code dengan access token
    token_resp = requests.post(
        f"{OAUTH_PROVIDER}/oauth/token",
        data={
            "code": code,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET
        }
    )

    if token_resp.status_code != 200:
        return f"Token exchange error: {token_resp.text}", 400

    token_data = token_resp.json()
    session["access_token"] = token_data["access_token"]
    return redirect("/")


# ==========================
# Profile Page
# ==========================
@app.route("/profile")
def profile():
    if "access_token" not in session:
        return redirect("/")

    resp = requests.get(
        f"{OAUTH_PROVIDER}/api/userinfo",
        headers={"Authorization": f"Bearer {session['access_token']}"}
    )

    if resp.status_code != 200:
        return "Failed to fetch user info", 400

    return render_template("firstapp_profile.html", user_info=resp.json())

# ==========================
# Logout
# ==========================
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host='0.0.0.0', port=8035, debug=True)
