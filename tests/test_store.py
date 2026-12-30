"""Both stores have to behave the same way, including under concurrency.

Set ``REDIS_URL`` to test against a real server instead of an emulation.
"""

import asyncio
import os
import uuid

import pytest
from fakeredis import FakeAsyncRedis
from hypothesis import given, settings
from hypothesis import strategies as st
from redis.asyncio import Redis

from fastapi_saml2_client import MemoryStore, RedisStore, StoreError, StoreFullError


@pytest.fixture(params=["memory", "redis", "redis-text"])
async def store(request):
    if request.param == "memory":
        yield MemoryStore()
        return
    text = request.param == "redis-text"
    url = os.environ.get("REDIS_URL")
    redis = (
        Redis.from_url(url, decode_responses=text) if url else FakeAsyncRedis(decode_responses=text)
    )
    yield RedisStore(redis, prefix=f"test-{uuid.uuid4()}:")
    await redis.aclose()


async def test_redis_failures_are_ours():
    redis = FakeAsyncRedis(connected=False)
    store = RedisStore(redis)
    for call in (
        store.get("a"),
        store.set("a", b"1", 1),
        store.add("a", b"1", 1),
        store.pop("a"),
        store.set_max("a", 1, 1),
    ):
        with pytest.raises(StoreError, match="Redis failed: ConnectionError"):
            await call


async def test_values(store):
    assert await store.get("a") is None
    await store.set("a", b"1", 100)
    await store.set("a", b"2", 100)
    assert await store.get("a") == b"2"
    assert await store.pop("a") == b"2"
    assert await store.pop("a") is None


async def test_add_only_succeeds_once(store):
    assert await store.add("a", b"1", 100)
    assert not await store.add("a", b"2", 100)
    assert await store.get("a") == b"1"


async def test_only_one_caller_wins(store):
    added = await asyncio.gather(*(store.add("a", b"1", 100) for _ in range(20)))
    assert sum(added) == 1
    popped = await asyncio.gather(*(store.pop("a") for _ in range(20)))
    assert sum(value is not None for value in popped) == 1


async def test_set_max_never_goes_back(store):
    for value, expected in ((5, b"5"), (3, b"5"), (12, b"12"), (5, b"12")):
        await store.set_max("a", value, 100)
        assert await store.get("a") == expected


async def test_entries_expire(store):
    await store.set("a", b"1", 1)
    await store.set_max("b", 5, 1)
    await store.add("c", b"1", 1)
    await asyncio.sleep(1.1)
    assert await store.add("c", b"1", 100)
    assert await store.get("a") is None
    assert await store.pop("a") is None
    assert await store.add("a", b"2", 100)
    await store.set_max("b", 3, 100)
    assert await store.get("b") == b"3"


class Time:
    now = 0.0

    def __call__(self) -> float:
        return self.now


async def test_full_memory_store_forgets_only_expired_entries():
    clock = Time()
    store = MemoryStore(max_entries=2, clock=clock)
    await store.set("a:short", b"1", 10)
    await store.set("a:long", b"1", 100)
    with pytest.raises(StoreFullError):
        await store.add("a:new", b"1", 10)
    await store.add("b:new", b"1", 10)
    await store.set("a:long", b"2", 100)
    clock.now = 10
    assert await store.add("a:new", b"1", 10)
    assert await store.get("a:long") == b"2"


async def test_memory_store_sweeps_regularly():
    clock = Time()
    store = MemoryStore(clock=clock)
    for index in range(100):
        await store.set(f"a:{index}", b"", 10)
    clock.now = 61
    await store.set("b:new", b"", 10)
    assert store._kinds == {"a": {}, "b": {"b:new": (b"", 71)}}


OPERATIONS = st.lists(
    st.tuples(
        st.sampled_from(["get", "set", "add", "pop", "set_max"]),
        st.sampled_from("ab"),
        st.integers(0, 20),
    ),
    max_size=30,
)


@settings(max_examples=100, deadline=None)
@given(OPERATIONS)
def test_memory_and_redis_agree(operations):
    async def run(store):
        results = []
        for name, key, value in operations:
            data = str(value).encode()
            arguments = {
                "get": (),
                "pop": (),
                "set": (data, 100),
                "add": (data, 100),
                "set_max": (value, 100),
            }[name]
            results.append(await getattr(store, name)(key, *arguments))
        return results

    async def compare():
        redis = FakeAsyncRedis()
        assert await run(MemoryStore()) == await run(RedisStore(redis))
        await redis.aclose()

    asyncio.run(compare())
