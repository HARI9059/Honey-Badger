"""
jwt_wrapper.py — Orchestrates the established `jwt_tool`
(https://github.com/ticarpi/jwt_tool) against a token + endpoint you
provide, and extracts its findings into HoneyBadger's result format.

Like nuclei/dalfox, HoneyBadger does not implement JWT attack logic
(alg:none forging, weak-secret cracking, signature stripping) itself —
jwt_tool already does this and is the de-facto standard tool for it.
This module filters the target to scope, respects the shared rate
limiter where applicable, runs jwt_tool's playbook scan, and parses
its text output for known vulnerability markers.

Install jwt_tool yourself (not done by HoneyBadger):
    https://github.com/ticarpi/jwt_tool#installation
"""

import re
import shutil
import subprocess

# Markers jwt_tool prints when it confirms a specific class of issue.
# Kept as substrings rather than exact matches since jwt_tool's wording
# varies slightly across versions.
_VULN_MARKERS = [
    ("alg:none accepted", re.compile(r"none.?algorithm", re.I)),
    ("weak HMAC secret found", re.compile(r"weak.?key|secret.?(found|cracked)", re.I)),
    ("algorithm confusion (RS256->HS256)", re.compile(r"alg(orithm)?.?confusion", re.I)),
    ("signature not verified by server", re.compile(r"signature.?(not.?verif|bypass)", re.I)),
]


def jwt_tool_available(jwt_tool_path: str = "jwt_tool") -> bool:
    return shutil.which(jwt_tool_path) is not None


def run_jwt_scan(token: str, target_url: str, scope_mgr, jwt_tool_path: str = "jwt_tool",
                  timeout_seconds: int = 300, extra_args: list = None) -> dict:
    """
    token: the JWT string to test (from one of your test accounts).
    target_url: the endpoint that accepts this JWT — jwt_tool sends its
                crafted/forged tokens here to see which ones the server
                still accepts.

    Returns: {"available": bool, "findings": [...], "raw_output": str, "error": str|None}
    """
    result = {"available": False, "findings": [], "raw_output": "", "error": None}

    if not jwt_tool_available(jwt_tool_path):
        result["error"] = (
            f"'{jwt_tool_path}' not found on PATH. Install it from "
            "https://github.com/ticarpi/jwt_tool#installation and re-run. "
            "Skipping JWT checks."
        )
        return result
    result["available"] = True

    if not scope_mgr.is_in_scope(target_url):
        result["error"] = "Target URL is not in configured scope."
        return result

    # -M pb runs jwt_tool's built-in "playbook" scan: tries alg:none,
    # common weak secrets, algorithm confusion, and other known JWT
    # issues against the live endpoint, in one pass.
    cmd = [jwt_tool_path, token, "-t", target_url, "-M", "pb"]
    if extra_args:
        cmd += extra_args

    try:
        proc = subprocess.run(cmd, timeout=timeout_seconds, capture_output=True, text=True)
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        result["error"] = f"jwt_tool scan timed out after {timeout_seconds}s."
        return result
    except Exception as e:
        result["error"] = f"Failed to run jwt_tool: {e}"
        return result

    result["raw_output"] = output

    for label, pattern in _VULN_MARKERS:
        for match in pattern.finditer(output):
            # Grab a short window of context around the match for the report.
            start = max(0, match.start() - 60)
            end = min(len(output), match.end() + 60)
            snippet = output[start:end].replace("\n", " ").strip()
            result["findings"].append({
                "issue": label,
                "evidence": snippet,
                "flagged": True,
            })
            break  # one finding per marker type is enough signal

    return result
