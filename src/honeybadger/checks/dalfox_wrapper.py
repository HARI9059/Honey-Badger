"""
dalfox_wrapper.py — Orchestrates the external `dalfox` XSS scanner
(https://github.com/hahwul/dalfox) against scope-filtered targets only,
and parses its JSON output into HoneyBadger's result format.

Like nuclei_wrapper.py, HoneyBadger does not implement XSS payload or
WAF-evasion logic itself — dalfox already does this well (parameter
mining, payload generation, headless-browser verification, and its own
built-in --waf-evasion handling for when it detects a WAF in front of
the target). This module's job is just: filter targets to scope, respect
the shared rate limiter, run dalfox, and normalize its output.

Install dalfox yourself (not done by HoneyBadger):
    https://github.com/hahwul/dalfox#installation
"""

import json
import shutil
import subprocess
import tempfile
import os


def dalfox_available(dalfox_path: str = "dalfox") -> bool:
    return shutil.which(dalfox_path) is not None


def run_dalfox_scan(targets: list, scope_mgr, rate_limiter=None,
                     waf_evasion: bool = False, dalfox_path: str = "dalfox",
                     timeout_seconds: int = 900, extra_args: list = None) -> dict:
    """
    targets: list of in-scope URLs (ideally with query parameters, since
             that's what dalfox fuzzes — e.g. "https://target.com/search?q=test").
    waf_evasion: passes dalfox's own --waf-evasion flag, which makes it
                 detect a WAF in front of the target and adjust payload
                 encoding/timing accordingly. This is dalfox's built-in
                 behavior, not something HoneyBadger implements.
    rate_limiter: a ratelimit.RateLimiter — used to derive dalfox's
                  --delay (ms between requests), so it matches the rest
                  of HoneyBadger's throttling instead of running at full speed.

    Returns: {"available": bool, "findings": [...], "raw_count": int, "error": str|None}
    """
    result = {"available": False, "findings": [], "raw_count": 0, "error": None}

    if not dalfox_available(dalfox_path):
        result["error"] = (
            f"'{dalfox_path}' not found on PATH. Install it from "
            "https://github.com/hahwul/dalfox#installation and re-run. "
            "Skipping dalfox-based XSS checks."
        )
        return result
    result["available"] = True

    in_scope, rejected = scope_mgr.filter_urls(targets)
    for r in rejected:
        print(f"[scope] SKIPPING out-of-scope URL (dalfox): {r}")
    if not in_scope:
        result["error"] = "No in-scope targets to scan."
        return result

    # Derive a delay (ms) between dalfox's own requests from the shared
    # rate limiter, so it doesn't blast the target independently of the
    # rest of HoneyBadger's throttling.
    delay_ms = 1000
    if rate_limiter and rate_limiter.delay_seconds > 0:
        delay_ms = int(round(rate_limiter.delay_seconds * 1000))

    with tempfile.TemporaryDirectory() as tmpdir:
        targets_file = os.path.join(tmpdir, "targets.txt")
        output_file = os.path.join(tmpdir, "output.json")

        with open(targets_file, "w") as f:
            f.write("\n".join(in_scope))

        # `dalfox file <list>` scans multiple URLs; single-target runs could
        # use `dalfox url <target>` instead, but file mode covers both cases.
        cmd = [
            dalfox_path,
            "file", targets_file,
            "--format", "json",
            "-o", output_file,
            "--delay", str(delay_ms),
            "--silence",
        ]
        if waf_evasion:
            cmd.append("--waf-evasion")
        if extra_args:
            cmd += extra_args

        try:
            subprocess.run(cmd, timeout=timeout_seconds, capture_output=True, text=True)
        except subprocess.TimeoutExpired:
            result["error"] = f"dalfox scan timed out after {timeout_seconds}s."
        except Exception as e:
            result["error"] = f"Failed to run dalfox: {e}"
            return result

        if os.path.exists(output_file):
            try:
                with open(output_file) as f:
                    content = f.read().strip()
                if content:
                    data = json.loads(content)
                    # dalfox's JSON output is a list of finding objects, or
                    # occasionally a single object — normalize to a list.
                    if isinstance(data, dict):
                        data = [data]
                    result["raw_count"] = len(data)
                    for obj in data:
                        result["findings"].append({
                            "type": obj.get("type"),
                            "severity": obj.get("severity") or obj.get("risk"),
                            "param": obj.get("param"),
                            "payload": obj.get("payload") or obj.get("evidence"),
                            "matched_at": obj.get("url") or obj.get("data"),
                            "message": obj.get("message_str") or obj.get("message"),
                            "flagged": True,
                        })
            except (json.JSONDecodeError, OSError) as e:
                result["error"] = f"Could not parse dalfox output: {e}"

    return result
