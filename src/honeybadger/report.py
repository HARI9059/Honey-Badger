"""
report.py — Turns raw check results into a readable Markdown report,
grouped so flagged (needs-your-review) items stand out from clean ones.
"""

from datetime import datetime


def generate_report(idor_results: list, cors_results: list, program_name: str = "",
                     nuclei_result: dict = None, dalfox_result: dict = None,
                     access_control_results: list = None, jwt_result: dict = None) -> str:
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = []
    lines.append(f"# HoneyBadger Scan Report\n")
    if program_name:
        lines.append(f"**Program:** {program_name}\n")
    lines.append(f"**Generated:** {now}\n")
    lines.append(
        "\n> ⚠️ All findings below are heuristic flags, NOT confirmed vulnerabilities. "
        "Manually verify each one (reproduce it yourself, confirm real impact) before "
        "submitting to HackerOne/Bugcrowd. Submitting unverified automated output as a "
        "report usually gets closed as N/A and can hurt your reputation on the platform.\n"
    )

    flagged_idor = [r for r in idor_results if r.get("flagged")]
    flagged_cors = [r for r in cors_results if r.get("flagged")]

    lines.append("\n## Summary\n")
    lines.append(f"- IDOR endpoints tested: {len(idor_results)} | flagged for review: {len(flagged_idor)}")
    lines.append(f"- CORS endpoints tested: {len(cors_results)} | flagged for review: {len(flagged_cors)}")
    if nuclei_result is not None:
        n_findings = len(nuclei_result.get("findings", []))
        lines.append(f"- nuclei findings (XSS/SQLi/SSRF/CSRF/misconfig/CVE templates): {n_findings}")
    if dalfox_result is not None:
        d_findings = len(dalfox_result.get("findings", []))
        lines.append(f"- dalfox findings (XSS): {d_findings}")
    if access_control_results is not None:
        ac_flagged = sum(1 for r in access_control_results if r.get("flagged_roles"))
        lines.append(f"- access control endpoints tested: {len(access_control_results)} | flagged: {ac_flagged}")
    if jwt_result is not None:
        j_findings = len(jwt_result.get("findings", []))
        lines.append(f"- jwt findings: {j_findings}")
    lines.append("")

    lines.append("\n## IDOR Findings (flagged)\n")
    if not flagged_idor:
        lines.append("_None flagged._\n")
    for r in flagged_idor:
        lines.append(f"### {r['endpoint']}")
        lines.append(f"- Method: {r['method']}")
        lines.append(f"- Account A status: {r['status_a']} | Account B status: {r['status_b']}")
        lines.append(f"- Response similarity score: {r.get('similarity')}")
        lines.append(f"- Note: {r['reason']}")
        lines.append("")

    lines.append("\n## CORS Findings (flagged)\n")
    if not flagged_cors:
        lines.append("_None flagged._\n")
    for r in flagged_cors:
        lines.append(f"### {r['endpoint']}")
        lines.append(f"- Access-Control-Allow-Origin: {r.get('acao')}")
        lines.append(f"- Access-Control-Allow-Credentials: {r.get('acac')}")
        lines.append(f"- Note: {r['reason']}")
        lines.append("")

    lines.append("\n## Nuclei Findings (XSS / SQLi / SSRF / CSRF / misconfig / CVE templates)\n")
    if nuclei_result is None:
        lines.append("_Nuclei was not run for this scan._\n")
    elif not nuclei_result.get("available"):
        lines.append(f"_Nuclei unavailable: {nuclei_result.get('error')}_\n")
    elif nuclei_result.get("error"):
        lines.append(f"_{nuclei_result.get('error')}_\n")
    elif not nuclei_result.get("findings"):
        lines.append("_No findings from nuclei's templates._\n")
    else:
        for f in nuclei_result["findings"]:
            sev = (f.get("severity") or "unknown").upper()
            lines.append(f"### [{sev}] {f.get('name') or f.get('template_id')}")
            lines.append(f"- Template: `{f.get('template_id')}`")
            lines.append(f"- Matched at: {f.get('matched_at')}")
            if f.get("tags"):
                lines.append(f"- Tags: {', '.join(f['tags'])}")
            if f.get("description"):
                lines.append(f"- Description: {f['description']}")
            lines.append("- ⚠️ Manually verify and capture a request/response before submitting.")
            lines.append("")

    lines.append("\n## Dalfox Findings (XSS)\n")
    if dalfox_result is None:
        lines.append("_Dalfox was not run for this scan._\n")
    elif not dalfox_result.get("available"):
        lines.append(f"_Dalfox unavailable: {dalfox_result.get('error')}_\n")
    elif dalfox_result.get("error"):
        lines.append(f"_{dalfox_result.get('error')}_\n")
    elif not dalfox_result.get("findings"):
        lines.append("_No XSS findings from dalfox._\n")
    else:
        for f in dalfox_result["findings"]:
            sev = (f.get("severity") or "unknown").upper()
            lines.append(f"### [{sev}] {f.get('type') or 'XSS'} — param `{f.get('param')}`")
            lines.append(f"- Matched at: {f.get('matched_at')}")
            if f.get("payload"):
                lines.append(f"- Payload/evidence: `{f['payload']}`")
            if f.get("message"):
                lines.append(f"- Message: {f['message']}")
            lines.append("- ⚠️ Manually verify (confirm script execution) and capture a screenshot/PoC before submitting.")
            lines.append("")

    lines.append("\n## Access Control Findings (broken access control / privilege escalation)\n")
    if access_control_results is None:
        lines.append("_Access control matrix was not run for this scan._\n")
    else:
        flagged_ac = [r for r in access_control_results if r.get("flagged_roles")]
        if not flagged_ac:
            lines.append("_None flagged._\n")
        for r in flagged_ac:
            lines.append(f"### {r['method']} {r['endpoint']}")
            lines.append(f"- Allowed roles (by design): {r['allowed_roles']}")
            lines.append(f"- Per-role status: {r['per_role_status']}")
            lines.append(f"- Flagged (got access but shouldn't): **{r['flagged_roles']}**")
            lines.append(f"- Note: {r['reason']}")
            lines.append("")

    lines.append("\n## JWT Findings\n")
    if jwt_result is None:
        lines.append("_JWT checks were not run for this scan._\n")
    elif not jwt_result.get("available"):
        lines.append(f"_jwt_tool unavailable: {jwt_result.get('error')}_\n")
    elif jwt_result.get("error"):
        lines.append(f"_{jwt_result.get('error')}_\n")
    elif not jwt_result.get("findings"):
        lines.append("_No JWT issues flagged by jwt_tool's playbook scan._\n")
    else:
        for f in jwt_result["findings"]:
            lines.append(f"### {f['issue']}")
            lines.append(f"- Evidence: `{f['evidence']}`")
            lines.append("- ⚠️ Manually verify against the live endpoint before submitting.")
            lines.append("")

    lines.append("\n## All Other (non-flagged) Results\n")
    lines.append("<details><summary>Expand</summary>\n")
    for r in idor_results:
        if not r.get("flagged"):
            lines.append(f"- [IDOR] {r['endpoint']} — {r['reason']}")
    for r in cors_results:
        if not r.get("flagged"):
            lines.append(f"- [CORS] {r['endpoint']} — {r['reason']}")
    if access_control_results:
        for r in access_control_results:
            if not r.get("flagged_roles"):
                lines.append(f"- [Access Control] {r['method']} {r['endpoint']} — {r['reason']}")
    lines.append("\n</details>\n")

    return "\n".join(lines)


def save_report(content: str, path: str):
    with open(path, "w") as f:
        f.write(content)
