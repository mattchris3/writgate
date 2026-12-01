"""IdempotencyStore on Redis, shared by every worker.

Records are JSON under `idem:<key>`. Their expires_at is checked against the
app's clock, as in MemoryIdempotencyStore, so tests can move time; Redis's
own expiry (the real TTL) only cleans up.

The per-key lock is redis-py's token lock (SET NX PX, released by a Lua
compare-and-delete), so only the worker holding it can release it.
"""

import json
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime, timedelta

from redis.asyncio import Redis

from .store import IdempotencyRecord

# Longer than any request should take. If a handler outlives it, the lock
# expires and a concurrent retry could run the request again.
LOCK_LEASE = timedelta(seconds=10)
# How long a retry waits for the first request before giving up (a 500).
LOCK_WAIT = timedelta(seconds=10)


class RedisIdempotencyStore:
    def __init__(
        self,
        redis: Redis,
        clock: Callable[[], datetime],
        ttl: timedelta,
    ) -> None:
        self._redis = redis
        self._clock = clock
        self.ttl = ttl

    def lock(self, key: str) -> AbstractAsyncContextManager[object]:
        return self._redis.lock(
            f"idem-lock:{key}",
            timeout=LOCK_LEASE.total_seconds(),
            blocking_timeout=LOCK_WAIT.total_seconds(),
            sleep=0.02,
        )

    async def get(self, key: str) -> IdempotencyRecord | None:
        raw = await self._redis.get(f"idem:{key}")
        if raw is None:
            return None
        data = json.loads(raw)
        record = IdempotencyRecord(
            fingerprint=data["fingerprint"],
            status_code=data["status_code"],
            body=data["body"],
            expires_at=datetime.fromisoformat(data["expires_at"]),
        )
        if self._clock() >= record.expires_at:
            await self._redis.delete(f"idem:{key}")
            return None
        return record

    async def put(self, key: str, record: IdempotencyRecord) -> None:
        value = json.dumps(
            {
                "fingerprint": record.fingerprint,
                "status_code": record.status_code,
                "body": record.body,
                "expires_at": record.expires_at.isoformat(),
            }
        )
        await self._redis.set(f"idem:{key}", value, ex=self.ttl)
