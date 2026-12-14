"""
auth.py — Manages test account identities (A, B, ...) for authenticated checks.

Each identity carries headers/cookies for ONE test account you control and
have explicit permission to use against the in-scope target.
"""

import requests


class Identity:
    def __init__(self, name: str, headers: dict = None, cookies: dict = None):
        self.name = name
        self.headers = headers or {}
        self.cookies = cookies or {}

    def session(self) -> requests.Session:
        s = requests.Session()
        s.headers.update(self.headers)
        s.cookies.update(self.cookies)
        return s

    def __repr__(self):
        return f"<Identity {self.name}>"


def load_identities(auth_config: dict) -> dict:
    """
    auth_config example (from config.yaml):
    auth:
      account_a:
        headers:
          Authorization: "Bearer TOKEN_A"
        cookies:
          session: "COOKIE_A"
      account_b:
        headers:
          Authorization: "Bearer TOKEN_B"
        cookies:
          session: "COOKIE_B"
    """
    identities = {}
    for name, cfg in (auth_config or {}).items():
        identities[name] = Identity(
            name=name,
            headers=cfg.get("headers", {}),
            cookies=cfg.get("cookies", {}),
        )
    return identities
