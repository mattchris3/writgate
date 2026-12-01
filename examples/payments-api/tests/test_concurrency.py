"""Concurrent requests, as several workers would see them.

With Postgres + Redis, each test starts WORKERS app instances that share the
database and Redis, like uvicorn --workers, and spreads requests across them.
Memory can't be shared, so it runs one instance with the same requests.
"""

import asyncio
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime

import httpx2 as httpx

from payments_api import create_app

API_KEY = "sk_test_123"
WORKERS = 4
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)

Client = httpx.AsyncClient


@asynccontextmanager
async def workers(backend: dict[str, str]) -> AsyncIterator[list[Client]]:
    count = WORKERS if backend else 1
    async with AsyncExitStack() as stack:
        clients = []
        for _ in range(count):
            app = create_app(api_key=API_KEY, clock=lambda: NOW, **backend)
            await stack.enter_async_context(app.router.lifespan_context(app))
            clients.append(
                await stack.enter_async_context(
                    Client(
                        transport=httpx.ASGITransport(app=app),
                        base_url="http://test",
                        headers={"Authorization": f"Bearer {API_KEY}"},
                    )
                )
            )
        yield clients


def run(backend: dict[str, str], test: Callable[[list[Client]], Awaitable[None]]) -> None:
    async def main() -> None:
        async with workers(backend) as clients:
            await test(clients)

    asyncio.run(main())


async def create_charge(client: Client, amount: int) -> str:
    r = await client.post(
        "/charges",
        json={"amount": amount, "customer_id": "cus_42"},
        headers={"Idempotency-Key": f"charge-{amount}"},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def post_refunds(clients: list[Client], charge_id: str, bodies_and_keys) -> list:
    return await asyncio.gather(
        *(
            clients[i % len(clients)].post(
                f"/charges/{charge_id}/refunds", json=body, headers={"Idempotency-Key": key}
            )
            for i, (body, key) in enumerate(bodies_and_keys)
        )
    )


def test_concurrent_partial_refunds_never_exceed_the_charge(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        charge_id = await create_charge(clients[0], 1000)
        responses = await post_refunds(
            clients, charge_id, [({"amount": 300}, f"part-{i}") for i in range(20)]
        )
        assert Counter(r.status_code for r in responses) == {201: 3, 409: 17}
        charge = (await clients[0].get(f"/charges/{charge_id}")).json()
        assert charge["amount_refunded"] == 900
        listed = (await clients[0].get(f"/charges/{charge_id}/refunds")).json()["data"]
        assert len(listed) == 3

    run(backend, test)


def test_concurrent_full_refunds_only_one_wins(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        charge_id = await create_charge(clients[0], 1000)
        responses = await post_refunds(clients, charge_id, [({}, f"full-{i}") for i in range(10)])
        assert Counter(r.status_code for r in responses) == {201: 1, 409: 9}
        charge = (await clients[0].get(f"/charges/{charge_id}")).json()
        assert charge["amount_refunded"] == 1000

    run(backend, test)


def test_concurrent_retries_with_one_key_refund_once(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        charge_id = await create_charge(clients[0], 1000)
        responses = await post_refunds(
            clients, charge_id, [({"amount": 100}, "retry-me") for _ in range(10)]
        )
        assert {r.status_code for r in responses} == {201}
        assert len({r.json()["id"] for r in responses}) == 1
        replayed = [r.headers.get("Idempotent-Replayed") == "true" for r in responses]
        assert replayed.count(False) == 1
        listed = (await clients[0].get(f"/charges/{charge_id}/refunds")).json()["data"]
        assert len(listed) == 1

    run(backend, test)


def test_concurrent_charges_with_one_key_charge_once(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        responses = await asyncio.gather(
            *(
                clients[i % len(clients)].post(
                    "/charges",
                    json={"amount": 500, "customer_id": "cus_once"},
                    headers={"Idempotency-Key": "charge-once"},
                )
                for i in range(10)
            )
        )
        assert {r.status_code for r in responses} == {201}
        assert len({r.json()["id"] for r in responses}) == 1
        listed = (await clients[0].get("/charges", params={"customer_id": "cus_once"})).json()
        assert len(listed["data"]) == 1

    run(backend, test)


def test_concurrent_different_bodies_with_one_key(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        charge_id = await create_charge(clients[0], 1000)
        responses = await post_refunds(
            clients, charge_id, [({"amount": 100 + i}, "shared") for i in range(10)]
        )
        assert Counter(r.status_code for r in responses) == {201: 1, 409: 9}
        conflicts = [r.json()["detail"] for r in responses if r.status_code == 409]
        assert all("different request" in d for d in conflicts)
        listed = (await clients[0].get(f"/charges/{charge_id}/refunds")).json()["data"]
        assert len(listed) == 1

    run(backend, test)


def test_cancel_racing_a_new_refund_never_over_refunds(backend: dict[str, str]) -> None:
    async def test(clients: list[Client]) -> None:
        for round_ in range(10):
            charge_id = await create_charge(clients[0], 2000 + round_)
            first = await clients[0].post(
                f"/charges/{charge_id}/refunds", json={}, headers={"Idempotency-Key": f"a{round_}"}
            )
            cancel, second = await asyncio.gather(
                clients[1 % len(clients)].delete(f"/refunds/{first.json()['id']}"),
                clients[2 % len(clients)].post(
                    f"/charges/{charge_id}/refunds",
                    json={},
                    headers={"Idempotency-Key": f"b{round_}"},
                ),
            )
            assert cancel.status_code == 204
            assert second.status_code in (201, 409)
            charge = (await clients[0].get(f"/charges/{charge_id}")).json()
            assert charge["amount_refunded"] <= charge["amount"]
            assert charge["amount_refunded"] == (
                charge["amount"] if second.status_code == 201 else 0
            )

    run(backend, test)
