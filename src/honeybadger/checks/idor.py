"""
idor.py — Two-account IDOR (Insecure Direct Object Reference) checker.

Logic:
1. Account A requests a resource it owns (e.g. /api/orders/123) -> baseline_a
2. Account B requests the SAME resource URL (someone else's object) -> response_b
3. If B gets a 2xx with body content similar in shape to A's (i.e. B can see
   A's private object), that's flagged as a potential IDOR for manual review.

This never tries to brute-force unknown IDs outside what you give it; you
supply the known resource IDs/URLs belonging to account A.
"""

import difflib
import requests


def _shape_similarity(body_a: str, body_b: str) -> float:
    """Rough structural similarity (0-1) so we're comparing 'did B see real data',
    not byte-for-byte equality (timestamps, nonces etc. will differ)."""
    if not body_a or not body_b:
        return 0.0
    return difflib.SequenceMatcher(None, body_a[:5000], body_b[:5000]).ratio()


def check_idor(endpoint: str, scope_mgr, identity_a, identity_b, method="GET",
                similarity_threshold=0.55, timeout=10, rate_limiter=None) -> dict:
    """
    endpoint: full URL owned by / accessible to account A
              (e.g. "https://api.example.com/orders/123")
    Returns a result dict; never raises on scope rejection, just flags it.
    """
    result = {
        "endpoint": endpoint,
        "method": method,
        "in_scope": False,
        "status_a": None,
        "status_b": None,
        "flagged": False,
        "reason": "",
    }

    if not scope_mgr.is_in_scope(endpoint):
        result["reason"] = "Skipped: URL is not in configured scope."
        return result
    result["in_scope"] = True

    sess_a = identity_a.session()
    sess_b = identity_b.session()

    try:
        if rate_limiter:
            rate_limiter.wait()
        resp_a = sess_a.request(method, endpoint, timeout=timeout)
        if rate_limiter:
            rate_limiter.wait()
        resp_b = sess_b.request(method, endpoint, timeout=timeout)
    except requests.RequestException as e:
        result["reason"] = f"Request error: {e}"
        return result

    result["status_a"] = resp_a.status_code
    result["status_b"] = resp_b.status_code

    if resp_a.status_code // 100 != 2:
        result["reason"] = "Baseline (account A) request did not return 2xx; cannot compare."
        return result

    if resp_b.status_code // 100 != 2:
        result["reason"] = f"Account B got {resp_b.status_code} — likely properly protected."
        return result

    similarity = _shape_similarity(resp_a.text, resp_b.text)
    result["similarity"] = round(similarity, 3)

    if similarity >= similarity_threshold:
        result["flagged"] = True
        result["reason"] = (
            f"Account B received a 2xx response structurally similar "
            f"({result['similarity']}) to account A's own resource. "
            f"MANUALLY VERIFY that B is actually seeing A's private data "
            f"before reporting — this heuristic can false-positive on "
            f"generic/templated responses."
        )
    else:
        result["reason"] = "Responses differ enough that this doesn't look like a leak, but spot-check manually."

    return result


def run_idor_suite(endpoints: list, scope_mgr, identity_a, identity_b, rate_limiter=None, **kwargs) -> list:
    return [check_idor(ep, scope_mgr, identity_a, identity_b, rate_limiter=rate_limiter, **kwargs) for ep in endpoints]
