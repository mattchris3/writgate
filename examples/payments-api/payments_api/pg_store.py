"""PaymentStore on PostgreSQL (asyncpg), shared by every worker.

Refunds settle on read: a pending refund whose settles_at has passed is
reported as succeeded, using the app's clock, so nothing has to run in the
background and tests can move time. Only a cancel writes a new status.
"""

from collections.abc import Callable
from datetime import datetime

import asyncpg

from .models import Charge, ChargeStatus, Refund, RefundStatus
from .store import Page, RefundConflict, UnknownCursor, refund_conflict

_CHARGE_COLUMNS = """
    c.id, c.amount, c.currency, c.customer_id, c.description, c.status,
    c.failure_reason, c.idempotency_key, c.created_at,
    (SELECT coalesce(sum(r.amount), 0)::bigint FROM refunds r
      WHERE r.charge_id = c.id AND r.status <> 'cancelled') AS amount_refunded
"""

# $1 is always "now" from the app's clock.
_REFUND_COLUMNS = """
    r.id, r.charge_id, r.amount, r.currency, r.reason,
    CASE WHEN r.status = 'pending' AND r.settles_at <= $1 THEN 'succeeded'
         ELSE r.status END AS status,
    r.idempotency_key, r.created_at, r.settles_at
"""

_CHARGE_FILTER = """
    ($1::text IS NULL OR c.customer_id = $1)
    AND ($2::text IS NULL OR c.status = $2)
    AND ($3::text IS NULL OR c.idempotency_key = $3)
"""


class PostgresStore:
    def __init__(self, pool: asyncpg.Pool, clock: Callable[[], datetime]) -> None:
        self._pool = pool
        self._clock = clock

    # ---- charges --------------------------------------------------------

    async def add_charge(self, charge: Charge) -> None:
        await self._pool.execute(
            "INSERT INTO charges (id, amount, currency, customer_id, description, status,"
            " failure_reason, idempotency_key, created_at)"
            " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            charge.id,
            charge.amount,
            charge.currency,
            charge.customer_id,
            charge.description,
            charge.status.value,
            charge.failure_reason,
            charge.idempotency_key,
            charge.created_at,
        )

    async def get_charge(self, charge_id: str) -> Charge | None:
        row = await self._pool.fetchrow(
            f"SELECT {_CHARGE_COLUMNS} FROM charges c WHERE c.id = $1", charge_id
        )
        return Charge(**dict(row)) if row else None

    async def list_charges(
        self,
        *,
        customer_id: str | None,
        status: ChargeStatus | None,
        idempotency_key: str | None,
        limit: int,
        starting_after: str | None,
    ) -> Page[Charge]:
        filters = (customer_id, status.value if status else None, idempotency_key)
        async with self._pool.acquire() as conn:
            after = None
            if starting_after is not None:
                # The cursor must be in this filtered list, as in MemoryStore.
                after = await conn.fetchval(
                    f"SELECT c.seq FROM charges c WHERE c.id = $4 AND {_CHARGE_FILTER}",
                    *filters,
                    starting_after,
                )
                if after is None:
                    raise UnknownCursor(starting_after)
            rows = await conn.fetch(
                f"SELECT {_CHARGE_COLUMNS} FROM charges c"
                f" WHERE {_CHARGE_FILTER} AND ($4::bigint IS NULL OR c.seq < $4)"
                " ORDER BY c.seq DESC LIMIT $5",
                *filters,
                after,
                limit + 1,
            )
        return Page(data=[Charge(**dict(r)) for r in rows[:limit]], has_more=len(rows) > limit)

    # ---- refunds --------------------------------------------------------

    async def add_refund(self, refund: Refund) -> None:
        """Insert a refund, re-checking the amount left under a lock on the charge.

        The route checked the amount on a read that may be stale by now.
        Locking the charge row makes refunds on one charge take turns, and
        under READ COMMITTED the sum below runs after the lock is granted, so
        it sees every refund committed by the previous holder.
        """
        async with self._pool.acquire() as conn, conn.transaction():
            charge_amount = await conn.fetchval(
                "SELECT amount FROM charges WHERE id = $1 FOR UPDATE", refund.charge_id
            )
            refunded = await conn.fetchval(
                "SELECT coalesce(sum(amount), 0)::bigint FROM refunds"
                " WHERE charge_id = $1 AND status <> 'cancelled'",
                refund.charge_id,
            )
            if conflict := refund_conflict(
                refund.charge_id, refund.amount, charge_amount - refunded
            ):
                raise conflict
            try:
                await conn.execute(
                    "INSERT INTO refunds (id, charge_id, amount, currency, reason, status,"
                    " idempotency_key, created_at, settles_at)"
                    " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    refund.id,
                    refund.charge_id,
                    refund.amount,
                    refund.currency,
                    refund.reason.value if refund.reason else None,
                    refund.status.value,
                    refund.idempotency_key,
                    refund.created_at,
                    refund.settles_at,
                )
            except asyncpg.UniqueViolationError:
                raise RefundConflict(
                    f"Idempotency-Key {refund.idempotency_key} was already used for a refund "
                    f"on charge {refund.charge_id}. Use a new key for a new refund."
                ) from None

    async def get_refund(self, refund_id: str) -> Refund | None:
        row = await self._pool.fetchrow(
            f"SELECT {_REFUND_COLUMNS} FROM refunds r WHERE r.id = $2", self._clock(), refund_id
        )
        return Refund(**dict(row)) if row else None

    async def list_refunds(
        self,
        charge_id: str,
        *,
        idempotency_key: str | None,
        limit: int,
        starting_after: str | None,
    ) -> Page[Refund]:
        filters = "r.charge_id = $2 AND ($3::text IS NULL OR r.idempotency_key = $3)"
        async with self._pool.acquire() as conn:
            after = None
            if starting_after is not None:
                after = await conn.fetchval(
                    f"SELECT r.seq FROM refunds r WHERE r.id = $1 AND {filters}",
                    starting_after,
                    charge_id,
                    idempotency_key,
                )
                if after is None:
                    raise UnknownCursor(starting_after)
            rows = await conn.fetch(
                f"SELECT {_REFUND_COLUMNS} FROM refunds r"
                f" WHERE {filters} AND ($4::bigint IS NULL OR r.seq < $4)"
                " ORDER BY r.seq DESC LIMIT $5",
                self._clock(),
                charge_id,
                idempotency_key,
                after,
                limit + 1,
            )
        return Page(data=[Refund(**dict(r)) for r in rows[:limit]], has_more=len(rows) > limit)

    async def set_refund_status(self, refund_id: str, status: RefundStatus) -> Refund:
        """Move a refund that is still pending to `status`.

        The update only applies while the refund is pending and not yet due
        to settle, so a cancel can't overwrite a refund that has just
        succeeded. Returns the refund as it now stands either way.
        """
        now = self._clock()
        await self._pool.execute(
            "UPDATE refunds SET status = $2"
            " WHERE id = $1 AND status = 'pending' AND settles_at > $3",
            refund_id,
            status.value,
            now,
        )
        refund = await self.get_refund(refund_id)
        if refund is None:
            raise KeyError(refund_id)
        return refund
