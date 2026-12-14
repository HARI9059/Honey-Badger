"""
nuclei_wrapper.py — Orchestrates the external `nuclei` scanner
(https://github.com/projectdiscovery/nuclei) against scope-filtered
targets only, and parses its JSONL output into HoneyBadger's result
format.

HoneyBadger does NOT implement XSS/SQLi/SSRF/CSRF payload logic itself —
it delegates that to nuclei's community-maintained templates (thousands
of them, covering OWASP Top 10 categories, CVEs, and misconfigurations),
which are far more accurate than anything written from scratch here.
This module's job is just: filter targets to scope, respect the rate
limiter, run nuclei, and normalize its output into our report.

Install nuclei yourself (not done by HoneyBadger):
    https://docs.projectdiscovery.io/tools/nuclei/install
"""

import json
import shutil
import subprocess
import tempfile
import os


def nuclei_available(nuclei_path: str = "nuclei") -> bool:
    return shutil.which(nuclei_path) is not None


def run_nuclei_scan(targets: list, scope_mgr, rate_limiter=None, tags: list = None,
                     severity: list = None, nuclei_path: str = "nuclei",
                     timeout_seconds: int = 900, extra_args: list = None) -> dict:
    """
    targets: list of in-scope URLs/hosts to scan.
    tags: nuclei template tags to restrict to, e.g.
          ["xss", "sqli", "ssrf", "csrf", "cors", "exposure"]
          (omit/None = run nuclei's default broad template set)
    severity: e.g. ["low", "medium", "high", "critical"] to filter noise.
    rate_limiter: a ratelimit.RateLimiter — used to derive nuclei's
                  -rate-limit (requests/sec) so WAFs don't trip, instead
                  of nuclei blasting at full speed.

    Returns: {"available": bool, "findings": [...], "raw_count": int, "error": str|None}
    """
    result = {"available": False, "findings": [], "raw_count": 0, "error": None}

    if not nuclei_available(nuclei_path):
        result["error"] = (
            f"'{nuclei_path}' not found on PATH. Install it from "
            "https://docs.projectdiscovery.io/tools/nuclei/install and re-run. "
            "Skipping nuclei-based checks."
        )
        return result
    result["available"] = True

    in_scope, rejected = scope_mgr.filter_urls(targets)
    for r in rejected:
        print(f"[scope] SKIPPING out-of-scope URL (nuclei): {r}")
    if not in_scope:
        result["error"] = "No in-scope targets to scan."
        return result

    # Derive a conservative requests/sec rate from our shared rate limiter,
    # so nuclei's own throttling matches the rest of the tool.
    rate_per_sec = 5
    if rate_limiter and rate_limiter.delay_seconds > 0:
        rate_per_sec = max(1, int(round(1.0 / rate_limiter.delay_seconds)))

    with tempfile.TemporaryDirectory() as tmpdir:
        targets_file = os.path.join(tmpdir, "targets.txt")
        output_file = os.path.join(tmpdir, "output.jsonl")

        with open(targets_file, "w") as f:
            f.write("\n".join(in_scope))

        cmd = [
            nuclei_path,
            "-l", targets_file,
            "-jsonl",
            "-o", output_file,
            "-rate-limit", str(rate_per_sec),
            "-silent",
        ]
        if tags:
            cmd += ["-tags", ",".join(tags)]
        if severity:
            cmd += ["-severity", ",".join(severity)]
        if extra_args:
            cmd += extra_args

        try:
            subprocess.run(cmd, timeout=timeout_seconds, capture_output=True, text=True)
        except subprocess.TimeoutExpired:
            result["error"] = f"nuclei scan timed out after {timeout_seconds}s."
        except Exception as e:
            result["error"] = f"Failed to run nuclei: {e}"
            return result

        if os.path.exists(output_file):
            with open(output_file) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    result["raw_count"] += 1
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    info = obj.get("info", {})
                    result["findings"].append({
                        "template_id": obj.get("template-id") or obj.get("template_id"),
                        "name": info.get("name"),
                        "severity": info.get("severity"),
                        "description": info.get("description"),
                        "tags": info.get("tags", []),
                        "matched_at": obj.get("matched-at") or obj.get("host"),
                        "flagged": True,
                    })

    return result
