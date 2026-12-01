"""Apply the plain SQL migrations in payments_api/migrations, in name order.

Each file runs once and is recorded in schema_migrations. Pending files
apply together in one transaction, under an advisory lock, so several
workers can start at once.

    DATABASE_URL=postgresql://... uv run python -m payments_api.migrate
"""

import asyncio
import os
from pathlib import Path

import asyncpg

MIGRATIONS = Path(__file__).parent / "migrations"
_LOCK_ID = 0x7061796D  # "paym": any constant shared by every worker


async def migrate(conn: asyncpg.Connection) -> list[str]:
    """Apply pending migrations and return the names applied."""
    applied: list[str] = []
    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version text PRIMARY KEY,"
            " applied_at timestamptz NOT NULL DEFAULT now())"
        )
        done = {r["version"] for r in await conn.fetch("SELECT version FROM schema_migrations")}
        for path in sorted(MIGRATIONS.glob("*.sql")):
            if path.stem in done:
                continue
            await conn.execute(path.read_text())
            await conn.execute("INSERT INTO schema_migrations (version) VALUES ($1)", path.stem)
            applied.append(path.stem)
    return applied


async def _main() -> None:
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise SystemExit("Set DATABASE_URL.")
    conn = await asyncpg.connect(url)
    try:
        applied = await migrate(conn)
    finally:
        await conn.close()
    print("applied: " + (", ".join(applied) if applied else "nothing, already current"))


if __name__ == "__main__":
    asyncio.run(_main())
