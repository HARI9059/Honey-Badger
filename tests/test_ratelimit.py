import time

from honeybadger.ratelimit import RateLimiter


def test_waits_minimum_delay_between_calls():
    rl = RateLimiter(delay_seconds=0.2, jitter_seconds=0.0)
    start = time.monotonic()
    rl.wait()  # first call: no wait (nothing to wait after)
    rl.wait()  # second call: should wait ~0.2s
    elapsed = time.monotonic() - start
    assert elapsed >= 0.2


def test_from_config_defaults():
    rl = RateLimiter.from_config({})
    assert rl.delay_seconds == 1.0
    assert rl.jitter_seconds == 0.0
