"""ratelimit — per-channel bandwidth ceiling (token bucket).

A bucket exists only for a channel that actually has a cap, so the common
unlimited case costs one dictionary lookup per chunk and nothing else.
"""

from __future__ import annotations

import asyncio
import time

from core import ENDPOINTS

_buckets: dict[str, "_Bucket"] = {}

MIN_RATE = 1024          # 1 KB/s floor, keeps the arithmetic sane
MIN_BURST = 16 * 1024    # enough headroom that small chunks never queue


class _Bucket:
    __slots__ = ("rate", "capacity", "tokens", "updated")

    def __init__(self, rate: float):
        self.rate = max(rate, MIN_RATE)
        # One second of allowance, at least 16 KB, so a normal chunk fits.
        self.capacity = max(self.rate, MIN_BURST)
        self.tokens = self.capacity
        self.updated = time.monotonic()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.updated
        if elapsed > 0:
            self.updated = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)

    async def take(self, size: int) -> None:
        """Wait (asynchronously) until `size` tokens are available."""
        while True:
            self._refill()
            if self.tokens >= size:
                self.tokens -= size
                return
            deficit = size - self.tokens
            # Short sleeps mean a cap changed in the console applies quickly.
            await asyncio.sleep(min(max(deficit / self.rate, 0.004), 0.5))


def _bucket_for(token: str, rate: int) -> _Bucket:
    bucket = _buckets.get(token)
    if bucket is None or bucket.rate != max(rate, MIN_RATE):
        bucket = _Bucket(rate)
        _buckets[token] = bucket
    return bucket


async def throttle(token: str, size: int) -> None:
    """Block just long enough to stay under this channel's ceiling."""
    if size <= 0:
        return
    record = ENDPOINTS.get(token)
    rate = int((record or {}).get("rate_limit_bytes", 0) or 0)
    if rate <= 0:
        return
    await _bucket_for(token, rate).take(size)


def reset_bucket(token: str) -> None:
    """Drop the bucket after a cap change or a deletion."""
    _buckets.pop(token, None)
