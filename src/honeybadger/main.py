#!/usr/bin/env python3
"""
HoneyBadger — scoped bug bounty recon/checks helper.

Usage:
    python main.py --config config.yaml

Only touches URLs listed in config.yaml's scope. Produces a Markdown report
of flagged findings for YOU to manually verify before submitting to
HackerOne / Bugcrowd.
"""

import argparse
import sys
import yaml

from honeybadger.scope import ScopeManager
from honeybadger.auth import load_identities
from honeybadger.ratelimit import RateLimiter
from honeybadger.checks.idor import run_idor_suite
from honeybadger.checks.cors import run_cors_suite
from honeybadger.checks.nuclei_wrapper import run_nuclei_scan
from honeybadger.checks.dalfox_wrapper import run_dalfox_scan
from honeybadger.checks.access_control import run_access_control_suite
from honeybadger.checks.jwt_wrapper import run_jwt_scan
from honeybadger.report import generate_report, save_report


def load_config(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def main():
    parser = argparse.ArgumentParser(description="HoneyBadger bug bounty checker")
    parser.add_argument("--config", default="config.yaml", help="Path to config YAML")
    parser.add_argument("--out", default="reports/report.md", help="Output report path")
    args = parser.parse_args()

    try:
        cfg = load_config(args.config)
    except FileNotFoundError:
        print(f"[!] Config file not found: {args.config}")
        print("    Copy config.example.yaml to config.yaml and fill in real values.")
        sys.exit(1)

    program_name = cfg.get("program_name", "")
    scope_mgr = ScopeManager(cfg.get("scope", {}))
    identities = load_identities(cfg.get("auth", {}))
    rate_limiter = RateLimiter.from_config(cfg.get("rate_limit", {}))
    print(f"[*] Rate limit: {rate_limiter.delay_seconds}s delay "
          f"(+ up to {rate_limiter.jitter_seconds}s jitter) between requests")

    idor_endpoints = cfg.get("idor_endpoints", [])
    cors_endpoints = cfg.get("cors_endpoints", [])

    if idor_endpoints and ("account_a" not in identities or "account_b" not in identities):
        print("[!] idor_endpoints is set but config is missing auth.account_a / auth.account_b.")
        sys.exit(1)

    identity_a = identities.get("account_a")
    identity_b = identities.get("account_b")

    in_scope_idor, rejected_idor = scope_mgr.filter_urls(idor_endpoints)
    in_scope_cors, rejected_cors = scope_mgr.filter_urls(cors_endpoints)

    for r in rejected_idor + rejected_cors:
        print(f"[scope] SKIPPING out-of-scope URL: {r}")

    print(f"[*] Running IDOR checks on {len(in_scope_idor)} endpoint(s)...")
    idor_results = run_idor_suite(in_scope_idor, scope_mgr, identity_a, identity_b, rate_limiter=rate_limiter)
    for r in idor_results:
        flag = "FLAGGED" if r["flagged"] else "ok"
        print(f"    [{flag}] {r['endpoint']} -> A:{r['status_a']} B:{r['status_b']}")

    print(f"[*] Running CORS checks on {len(in_scope_cors)} endpoint(s)...")
    cors_results = run_cors_suite(in_scope_cors, scope_mgr, identity_a, rate_limiter=rate_limiter)
    for r in cors_results:
        flag = "FLAGGED" if r["flagged"] else "ok"
        print(f"    [{flag}] {r['endpoint']} -> ACAO:{r['acao']} ACAC:{r['acac']}")

    nuclei_result = None
    nuclei_targets = cfg.get("nuclei_targets", [])
    if nuclei_targets:
        print(f"[*] Running nuclei on {len(nuclei_targets)} target(s) "
              f"(tags: {cfg.get('nuclei_tags', 'default')})...")
        nuclei_result = run_nuclei_scan(
            nuclei_targets,
            scope_mgr,
            rate_limiter=rate_limiter,
            tags=cfg.get("nuclei_tags"),
            severity=cfg.get("nuclei_severity"),
        )
        if not nuclei_result["available"]:
            print(f"    [!] {nuclei_result['error']}")
        elif nuclei_result.get("error"):
            print(f"    [!] {nuclei_result['error']}")
        else:
            print(f"    [*] nuclei found {len(nuclei_result['findings'])} finding(s)")

    dalfox_result = None
    dalfox_targets = cfg.get("dalfox_targets", [])
    if dalfox_targets:
        waf_evasion = cfg.get("dalfox_waf_evasion", False)
        print(f"[*] Running dalfox on {len(dalfox_targets)} target(s) "
              f"(waf_evasion: {waf_evasion})...")
        dalfox_result = run_dalfox_scan(
            dalfox_targets,
            scope_mgr,
            rate_limiter=rate_limiter,
            waf_evasion=waf_evasion,
        )
        if not dalfox_result["available"]:
            print(f"    [!] {dalfox_result['error']}")
        elif dalfox_result.get("error"):
            print(f"    [!] {dalfox_result['error']}")
        else:
            print(f"    [*] dalfox found {len(dalfox_result['findings'])} finding(s)")

    access_control_results = None
    ac_endpoints = cfg.get("access_control_endpoints", [])
    if ac_endpoints:
        print(f"[*] Running access control matrix on {len(ac_endpoints)} endpoint(s) "
              f"across {len(identities)} role(s)...")
        access_control_results = run_access_control_suite(
            ac_endpoints, identities, scope_mgr, rate_limiter=rate_limiter
        )
        for r in access_control_results:
            flag = f"FLAGGED {r['flagged_roles']}" if r["flagged_roles"] else "ok"
            print(f"    [{flag}] {r['method']} {r['endpoint']} -> {r['per_role_status']}")

    jwt_result = None
    jwt_cfg = cfg.get("jwt_check", {})
    if jwt_cfg.get("token") and jwt_cfg.get("target_url"):
        print("[*] Running jwt_tool playbook scan...")
        jwt_result = run_jwt_scan(jwt_cfg["token"], jwt_cfg["target_url"], scope_mgr)
        if not jwt_result["available"] or jwt_result.get("error"):
            print(f"    [!] {jwt_result.get('error')}")
        else:
            print(f"    [*] jwt_tool found {len(jwt_result['findings'])} finding(s)")

    report = generate_report(idor_results, cors_results, program_name,
                              nuclei_result=nuclei_result, dalfox_result=dalfox_result,
                              access_control_results=access_control_results, jwt_result=jwt_result)
    save_report(report, args.out)
    print(f"\n[*] Report written to {args.out}")
    print("[*] Remember: manually verify every flagged finding before reporting it.")


def cli():
    """Console-script entry point (see pyproject.toml [project.scripts])."""
    main()


if __name__ == "__main__":
    main()
