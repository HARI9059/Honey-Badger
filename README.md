# HoneyBadger

[![CI](https://github.com/YOUR_USERNAME/honeybadger/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR_USERNAME/honeybadger/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Scoped bug bounty recon/checks helper. Give it a program's scope and your
own authorized test accounts; it checks for:

- **IDOR** — does account B's token let it see account A's private object?
- **CORS misconfig** — arbitrary Origin reflection *combined with*
  credentials allowed (the actually-exploitable combination, not benign
  wildcard APIs).
- **Broken access control / privilege escalation** — a role matrix: declare
  which roles should reach each endpoint, HoneyBadger tries every configured
  role and flags any that got in but shouldn't have.
- **XSS** — via an optional `dalfox` wrapper.
- **SQLi / SSRF / CSRF / misconfigs / known CVEs** — via an optional
  `nuclei` wrapper (community templates).
- **JWT issues** (alg:none, weak secrets, algorithm confusion) — via an
  optional `jwt_tool` wrapper.
- **Shared rate limiting** across every check, so you don't trip a WAF.

HoneyBadger does not implement injection/exploit payload logic itself. For
XSS/SQLi/SSRF/JWT it orchestrates established, widely-used open-source
tools (nuclei, dalfox, jwt_tool) against your scope-filtered targets and
folds their output into one report. It outputs **flagged items for your
manual review** — not auto-confirmed vulnerabilities. You verify, then
submit to HackerOne / Bugcrowd yourself.

## Install

```bash
git clone https://github.com/YOUR_USERNAME/honeybadger.git
cd honeybadger
pip install -e .
```

(`pip install -e ".[dev]"` instead if you want to run the test suite.)

## Quick start

```bash
cp examples/config.example.yaml config.yaml
# edit config.yaml: scope.allowed_domains, auth tokens, endpoints to test
honeybadger --config config.yaml
```

Report lands in `reports/report.md`. `config.yaml` is gitignored — never
commit real tokens.

You can also run it without installing, straight from the source tree:

```bash
python -m pip install -r requirements.txt   # if you skipped `pip install -e .`
PYTHONPATH=src python -m honeybadger.main --config config.yaml
```

## Running the tests

```bash
pip install -e ".[dev]"
pytest -v
```

Tests spin up a tiny in-process Flask app with deliberate, known
vulnerabilities (and known-safe routes) and assert each check module flags
the right ones — see `tests/conftest.py`.

## Project layout

```
src/honeybadger/
  scope.py              # mandatory scope allowlist — every check goes through this
  auth.py                # test-account identities (any number of named roles)
  ratelimit.py            # shared delay/jitter between every request
  report.py               # merges all check results into reports/report.md
  main.py                 # CLI entry point (reads config.yaml, runs everything)
  checks/
    idor.py                # two-account IDOR comparator
    cors.py                 # confirmed-exploitable CORS misconfig
    access_control.py       # N-role access-control matrix
    nuclei_wrapper.py        # orchestrates `nuclei` (optional, external)
    dalfox_wrapper.py        # orchestrates `dalfox` (optional, external)
    jwt_wrapper.py            # orchestrates `jwt_tool` (optional, external)
tests/                     # pytest suite, mock-server based
examples/config.example.yaml
```

## Rules this tool enforces

- **Scope allowlist is mandatory.** `scope.allowed_domains` must be set, or
  the tool refuses to run. Any URL outside scope is skipped and logged,
  never requested — including by the external-tool wrappers.
- **No brute forcing / ID guessing.** You give exact endpoint URLs; nothing
  invents or increments IDs on its own.
- **CORS only flags confirmed-exploitable configs**, not benign wildcards.
- **Rate limiting is shared across every check** (`rate_limit.delay_seconds`
  / `rate_limit.jitter_seconds` in config.yaml).
- **Nothing here exploits, dumps, or exfiltrates data.** IDOR/CORS/access-
  control checks compare response shape/headers/status only.

## Optional external tools

| Tool | Covers | Install |
|---|---|---|
| `nuclei` | SQLi, SSRF, CSRF, misconfigs, known CVEs | https://docs.projectdiscovery.io/tools/nuclei/install |
| `dalfox` | XSS | https://github.com/hahwul/dalfox#installation |
| `jwt_tool` | JWT alg:none / weak secret / algorithm confusion | https://github.com/ticarpi/jwt_tool#installation |

If a tool isn't on `PATH`, HoneyBadger skips that section and says so in
the report — it won't crash the rest of the scan.

## What this tool deliberately does NOT cover

Business logic flaws, most authentication-flow abuse (password reset
poisoning, 2FA bypass), race conditions, request smuggling, web cache
poisoning, GraphQL-specific issues, and insecure deserialization are not
reliably catchable by any automated scanner — they need contextual, manual
testing (Burp Suite, Turbo Intruder, etc.). Treat HoneyBadger as a
first-pass recon/triage layer, not a replacement for manual review.

## Before you run this against a real program

1. Confirm the program's policy allows automated scanning.
2. Respect rate limits — raise `rate_limit.delay_seconds` if needed.
3. Only use test accounts you created for this purpose.
4. Treat every "FLAGGED" result as a hypothesis. Reproduce it manually,
   confirm real impact, then write the report in your own words.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
