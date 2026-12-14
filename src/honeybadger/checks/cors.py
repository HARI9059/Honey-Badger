"""
cors.py — CORS misconfiguration checker.

Only flags a finding when it is actually CONFIRMED exploitable:
  - Server reflects an arbitrary/attacker-controlled Origin back in
    Access-Control-Allow-Origin, AND
  - Access-Control-Allow-Credentials: true is also set.

That combination means a malicious site in the attacker's browser could make
credentialed requests and read the response. A wildcard "*" ACAO WITHOUT
credentials is normal/safe for public APIs, so it is reported as info-only,
not flagged.
"""

import requests

EVIL_ORIGIN = "https://honeybadger-cors-test.invalid"


def check_cors(endpoint: str, scope_mgr, identity=None, timeout=10, rate_limiter=None) -> dict:
    result = {
        "endpoint": endpoint,
        "in_scope": False,
        "flagged": False,
        "acao": None,
        "acac": None,
        "reason": "",
    }

    if not scope_mgr.is_in_scope(endpoint):
        result["reason"] = "Skipped: URL is not in configured scope."
        return result
    result["in_scope"] = True

    sess = identity.session() if identity else requests.Session()
    headers = {"Origin": EVIL_ORIGIN}

    try:
        if rate_limiter:
            rate_limiter.wait()
        resp = sess.get(endpoint, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        result["reason"] = f"Request error: {e}"
        return result

    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    result["acao"] = acao
    result["acac"] = acac

    reflects_arbitrary_origin = acao == EVIL_ORIGIN
    allows_credentials = acac == "true"

    if reflects_arbitrary_origin and allows_credentials:
        result["flagged"] = True
        result["reason"] = (
            "CONFIRMED: server reflects an arbitrary Origin in "
            "Access-Control-Allow-Origin AND sets Access-Control-Allow-Credentials: true. "
            "A malicious page could make credentialed cross-origin requests and read "
            "responses. This is a genuine misconfiguration worth reporting — attach "
            "this request/response pair as evidence."
        )
    elif acao == "*" and not allows_credentials:
        result["reason"] = "Wildcard ACAO without credentials — normal for public/open APIs, not a vulnerability."
    elif reflects_arbitrary_origin and not allows_credentials:
        result["reason"] = "Origin reflected but credentials not allowed — low/no impact, not flagged."
    else:
        result["reason"] = "No arbitrary-origin reflection with credentials detected."

    return result


def run_cors_suite(endpoints: list, scope_mgr, identity=None, rate_limiter=None, **kwargs) -> list:
    return [check_cors(ep, scope_mgr, identity, rate_limiter=rate_limiter, **kwargs) for ep in endpoints]
