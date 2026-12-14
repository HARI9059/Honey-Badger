"""
ratelimit.py — Simple shared rate limiter so every check (IDOR, CORS,
nuclei, future modules) waits a configurable amount of time between
requests. Keeps HoneyBadger from tripping WAF/IDS rate-based blocking.
"""

import time


class RateLimiter:
    def __init__(self, delay_seconds: float = 1.0, jitter_seconds: float = 0.0):
        """
        delay_seconds: minimum time to wait between consecutive requests.
        jitter_seconds: optional random extra delay (0 to jitter_seconds)
                        added on top, to avoid perfectly periodic request
                        timing that's itself a WAF fingerprint.
        """
        self.delay_seconds = max(0.0, delay_seconds)
        self.jitter_seconds = max(0.0, jitter_seconds)
        self._last_request_time = None

    def wait(self):
        import random

        now = time.monotonic()
        if self._last_request_time is not None:
            elapsed = now - self._last_request_time
            target = self.delay_seconds
            if self.jitter_seconds:
                target += random.uniform(0, self.jitter_seconds)
            remaining = target - elapsed
            if remaining > 0:
                time.sleep(remaining)
        self._last_request_time = time.monotonic()

    @classmethod
    def from_config(cls, cfg: dict) -> "RateLimiter":
        """
        cfg example (from config.yaml):
        rate_limit:
          delay_seconds: 1.5
          jitter_seconds: 0.5
        """
        cfg = cfg or {}
        return cls(
            delay_seconds=cfg.get("delay_seconds", 1.0),
            jitter_seconds=cfg.get("jitter_seconds", 0.0),
        )
