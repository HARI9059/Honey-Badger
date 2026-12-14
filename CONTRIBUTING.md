# Contributing to HoneyBadger

## Setup

```bash
git clone https://github.com/YOUR_USERNAME/honeybadger.git
cd honeybadger
pip install -e ".[dev]"
pytest -v
```

## Adding a new check module

Follow the pattern in `src/honeybadger/checks/idor.py` or `cors.py`:

1. Take `scope_mgr` and whatever identities/config the check needs.
2. Call `scope_mgr.is_in_scope(url)` before touching any URL — never skip this.
3. If a shared `rate_limiter` is passed in, call `rate_limiter.wait()` before
   each outbound request.
4. Return a result `dict` with at least: `endpoint`, `in_scope`, `flagged`
   (bool), and a human-readable `reason` explaining what to manually verify.
5. Wire it into `main.py` (read its config section, run it, pass results to
   `generate_report`) and add a section for it in `report.py`.
6. Add tests in `tests/` — use the `mock_server` fixture from `conftest.py`
   for anything that needs a real HTTP round-trip, with both a deliberately
   vulnerable route and a safe one so you can assert both directions.

## What this project will not accept

- Any code that crafts injection/exploit payloads itself (SQLi strings, XSS
  payloads, SSRF callback generation, WAF-evasion encoding, etc.). Wrap an
  established, widely-used open-source tool (nuclei, dalfox, jwt_tool, …)
  via subprocess instead — see `checks/nuclei_wrapper.py` for the pattern.
- Anything that removes or weakens the scope-enforcement gate.
- Brute-force / ID-guessing logic that isn't explicitly opt-in and
  scope-checked.

## Pull requests

- Keep each PR to one check module or one fix.
- Include or update a test.
- Update `examples/config.example.yaml` and the README if you add new
  config keys.
