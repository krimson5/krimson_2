from __future__ import annotations

import base64
import json
import os
import secrets
from datetime import datetime, timezone
from urllib.parse import urlencode

import requests
from flask import Flask, jsonify, redirect, request, Response

app = Flask(__name__)

CLIENT_ID = os.getenv("SCHWAB_CLIENT_ID", "")
CLIENT_SECRET = os.getenv("SCHWAB_CLIENT_SECRET", "")
REDIRECT_URI = os.getenv("SCHWAB_REDIRECT_URI", "")
AUTH_BASE_URL = os.getenv("SCHWAB_AUTH_BASE_URL", "https://api.schwabapi.com/v1/oauth/authorize")
TOKEN_URL = os.getenv("SCHWAB_TOKEN_URL", "https://api.schwabapi.com/v1/oauth/token")
SCOPES = os.getenv("SCHWAB_SCOPES", "")

_runtime = {
    "oauth_state": None,
}

def require_env() -> None:
    missing = []
    for key, value in {
        "SCHWAB_CLIENT_ID": CLIENT_ID,
        "SCHWAB_CLIENT_SECRET": CLIENT_SECRET,
        "SCHWAB_REDIRECT_URI": REDIRECT_URI,
    }.items():
        if not value:
            missing.append(key)
    if missing:
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")

def basic_auth_header(client_id: str, client_secret: str) -> str:
    raw = f"{client_id}:{client_secret}".encode("utf-8")
    return base64.b64encode(raw).decode("ascii")

def build_authorize_url() -> str:
    state = secrets.token_urlsafe(24)
    _runtime["oauth_state"] = state

    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "state": state,
    }
    if SCOPES:
        params["scope"] = SCOPES
    return f"{AUTH_BASE_URL}?{urlencode(params)}"

def exchange_code_for_tokens(code: str) -> dict:
    headers = {
        "Authorization": f"Basic {basic_auth_header(CLIENT_ID, CLIENT_SECRET)}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }
    resp = requests.post(TOKEN_URL, headers=headers, data=data, timeout=30)
    resp.raise_for_status()
    payload = resp.json()
    payload["created_at"] = datetime.now(timezone.utc).isoformat()
    return payload

@app.get("/")
def index():
    return jsonify(
        {
            "ok": True,
            "message": "Schwab public OAuth helper is running.",
            "start_path": "/schwab/start",
            "callback_path": "/schwab/callback",
            "redirect_uri": REDIRECT_URI,
        }
    )

@app.get("/schwab/start")
def start():
    return redirect(build_authorize_url(), code=302)

@app.get("/schwab/callback")
def callback():
    error = request.args.get("error")
    if error:
        return jsonify({"ok": False, "error": request.args.to_dict(flat=True)}), 400

    state = request.args.get("state")
    code = request.args.get("code")

    if not code:
        return jsonify({"ok": False, "error": "missing authorization code"}), 400

    if _runtime["oauth_state"] and state != _runtime["oauth_state"]:
        return jsonify({"ok": False, "error": "state mismatch"}), 400

    try:
        payload = exchange_code_for_tokens(code)
    except requests.HTTPError as exc:
        return jsonify(
            {
                "ok": False,
                "error": "token exchange failed",
                "status_code": exc.response.status_code if exc.response is not None else None,
                "body": exc.response.text if exc.response is not None else str(exc),
            }
        ), 500

    pretty = json.dumps(payload, indent=2)
    return Response(
        pretty,
        mimetype="application/json",
        headers={
            "Content-Disposition": 'inline; filename="schwab_tokens.json"'
        },
    )

require_env()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=False)