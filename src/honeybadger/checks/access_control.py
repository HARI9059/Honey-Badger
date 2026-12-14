"""
access_control.py — Broken Access Control / privilege-escalation matrix checker.

Logic: for each endpoint, you declare WHICH roles are allowed to access it.
HoneyBadger then requests it as every role you've configured (e.g. admin,
user, anonymous) and flags any role that got a 2xx but was NOT on the
allowed list — that's a horizontal or vertical privilege escalation
candidate (OWASP "Broken Access Control", PortSwigger's access-control
category) for you to verify manually.

This is the same non-exploitive technique as idor.py (compare authenticated
responses across identities), just generalized to N roles and declared
expected permissions instead of a hardcoded A-vs-B pair.
"""

import requests


def check_access_control(endpoint: str, method: str, allowed_roles: list,
                          identities: dict, scope_mgr, timeout=10, rate_limiter=None) -> dict:
    """
    endpoint: full URL to test.
    method: HTTP method ("GET", "POST", "DELETE", ...).
    allowed_roles: role names (keys into `identities`) that SHOULD be able
                   to access this endpoint successfully, per the app's
                   intended design — e.g. ["admin"] for an admin panel.
    identities: dict of role_name -> auth.Identity (every role to test,
                not just the allowed ones — you want to test the ones that
                should be BLOCKED too).
    """
    result = {
        "endpoint": endpoint,
        "method": method,
        "allowed_roles": allowed_roles,
        "in_scope": False,
        "per_role_status": {},
        "flagged_roles": [],
        "reason": "",
    }

    if not scope_mgr.is_in_scope(endpoint):
        result["reason"] = "Skipped: URL is not in configured scope."
        return result
    result["in_scope"] = True

    for role_name, identity in identities.items():
        sess = identity.session()
        try:
            if rate_limiter:
                rate_limiter.wait()
            resp = sess.request(method, endpoint, timeout=timeout)
            status = resp.status_code
        except requests.RequestException as e:
            status = f"error: {e}"
        result["per_role_status"][role_name] = status

        got_success = isinstance(status, int) and 200 <= status < 300
        should_have_access = role_name in allowed_roles

        if got_success and not should_have_access:
            result["flagged_roles"].append(role_name)

    if result["flagged_roles"]:
        result["reason"] = (
            f"Roles {result['flagged_roles']} received a 2xx on an endpoint meant only for "
            f"{allowed_roles}. MANUALLY VERIFY actual data/action exposure before reporting — "
            f"check whether the response contains real privileged data/functionality, not just "
            f"a generic 200 page."
        )
    else:
        result["reason"] = "All tested roles respected the declared access policy."

    return result


def run_access_control_suite(endpoint_specs: list, identities: dict, scope_mgr, **kwargs) -> list:
    """
    endpoint_specs: list of dicts, each:
      {"url": "...", "method": "GET", "allowed_roles": ["admin"]}
    """
    results = []
    for spec in endpoint_specs:
        results.append(check_access_control(
            spec["url"],
            spec.get("method", "GET"),
            spec.get("allowed_roles", []),
            identities,
            scope_mgr,
            **kwargs,
        ))
    return results
