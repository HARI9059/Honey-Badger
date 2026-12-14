"""
scope.py — Scope enforcement for HoneyBadger.

EVERY outbound request in this tool must pass through is_in_scope() first.
This is the core safety gate: HoneyBadger should never touch a target that
isn't explicitly listed in the program's scope config.
"""

import fnmatch
from urllib.parse import urlparse


class ScopeManager:
    def __init__(self, scope_config: dict):
        """
        scope_config example (from config.yaml):
        scope:
          allowed_domains:
            - "*.example.com"
            - "api.example.com"
          allowed_paths:          # optional: restrict to specific path prefixes
            - "/api/*"
          excluded_paths:          # optional: never touch these even if domain matches
            - "/admin/delete*"
          out_of_scope_domains:    # explicit blocklist, always wins
            - "staging-internal.example.com"
        """
        self.allowed_domains = scope_config.get("allowed_domains", [])
        self.allowed_paths = scope_config.get("allowed_paths", ["*"])
        self.excluded_paths = scope_config.get("excluded_paths", [])
        self.out_of_scope_domains = scope_config.get("out_of_scope_domains", [])

        if not self.allowed_domains:
            raise ValueError(
                "No allowed_domains configured. Refusing to run with an empty scope "
                "(that would mean 'everything is in scope', which is never correct)."
            )

    def is_in_scope(self, url: str) -> bool:
        try:
            parsed = urlparse(url)
        except Exception:
            return False

        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"

        if not host:
            return False

        # Explicit blocklist always wins
        for pattern in self.out_of_scope_domains:
            if fnmatch.fnmatch(host, pattern.lower()):
                return False

        # Must match an allowed domain pattern
        domain_ok = any(fnmatch.fnmatch(host, pattern.lower()) for pattern in self.allowed_domains)
        if not domain_ok:
            return False

        # Must not match an excluded path
        for pattern in self.excluded_paths:
            if fnmatch.fnmatch(path, pattern):
                return False

        # Must match an allowed path pattern (default "*" = all paths)
        path_ok = any(fnmatch.fnmatch(path, pattern) for pattern in self.allowed_paths)
        return path_ok

    def filter_urls(self, urls: list) -> tuple:
        """Returns (in_scope_list, rejected_list)."""
        in_scope, rejected = [], []
        for u in urls:
            (in_scope if self.is_in_scope(u) else rejected).append(u)
        return in_scope, rejected
