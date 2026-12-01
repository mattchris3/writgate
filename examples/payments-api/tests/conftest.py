"""Run the API tests against each storage backend.

Memory always runs. Postgres + Redis runs when TEST_DATABASE_URL and
TEST_REDIS_URL are set (see compose.yaml); both are wiped before each test,
so never point them at data you want to keep.
"""

import asyncio
import os

import asyncpg
import pytest
from redis.asyncio import Redis

from payments_api.migrate import migrate

DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
REDIS_URL = os.environ.get("TEST_REDIS_URL")


async def _reset() -> None:
    conn = await asyncpg.connect(DATABASE_URL)
    try:
        await migrate(conn)
        await conn.execute("TRUNCATE refunds, charges")
    finally:
        await conn.close()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.flushdb()
    finally:
        await redis.aclose()


@pytest.fixture(params=["memory", "postgres"])
def backend(request: pytest.FixtureRequest) -> dict[str, str]:
    """create_app keyword arguments for one backend, with its storage empty."""
    if request.param == "memory":
        return {}
    if not (DATABASE_URL and REDIS_URL):
        pytest.skip("set TEST_DATABASE_URL and TEST_REDIS_URL to test Postgres + Redis")
    asyncio.run(_reset())
    return {"database_url": DATABASE_URL, "redis_url": REDIS_URL}
