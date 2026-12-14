"""
Shared pytest fixtures. Spins up a tiny Flask app with KNOWN, deliberate
vulnerabilities/safe-cases in a background thread, so the check modules
can be tested end-to-end against real HTTP responses instead of mocks.
"""

import socket
import threading
import time

import pytest

flask = pytest.importorskip("flask")
from flask import Flask, request, jsonify  # noqa: E402

TOKENS = {
    "Bearer TOKEN_A": "account_a",
    "Bearer TOKEN_B": "account_b",
    "Bearer ADMIN": "admin",
    "Bearer USER": "user",
}


def _who(req):
    return TOKENS.get(req.headers.get("Authorization", ""), "anonymous")


def _build_app():
    app = Flask(__name__)

    # --- IDOR: vulnerable ---
    @app.route("/orders/1001")
    def vulnerable_order():
        user = _who(request)
        if user == "anonymous":
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"order_id": 1001, "owner": "account_a", "item": "Laptop", "requested_by": user})

    # --- IDOR: safe ---
    @app.route("/orders/2002")
    def protected_order():
        user = _who(request)
        if user != "account_a":
            return jsonify({"error": "forbidden"}), 403
        return jsonify({"order_id": 2002, "owner": "account_a"})

    # --- CORS: vulnerable ---
    @app.route("/account/settings")
    def vulnerable_cors():
        resp = jsonify({"email": "victim@example.com"})
        resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    # --- CORS: safe ---
    @app.route("/user/me")
    def safe_cors():
        resp = jsonify({"status": "public"})
        resp.headers["Access-Control-Allow-Origin"] = "*"
        return resp

    # --- Access control: vulnerable (no role check at all) ---
    @app.route("/admin/users")
    def broken_admin():
        return jsonify({"users": ["a", "b"], "requested_by": _who(request)})

    return app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def mock_server():
    port = _free_port()
    app = _build_app()
    thread = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=port, use_reloader=False),
        daemon=True,
    )
    thread.start()
    time.sleep(1)  # give Flask's dev server a moment to bind
    yield f"http://127.0.0.1:{port}"
    # daemon thread dies with the test process; no explicit teardown needed
