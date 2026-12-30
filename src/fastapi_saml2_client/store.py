"""Shared short-lived state: logins in progress, sessions, used messages and logouts."""

import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Final, Protocol

from .errors import StoreError, StoreFullError

if TYPE_CHECKING:
    from redis.asyncio import Redis

_SWEEP_SECONDS: Final = 60


class Store(Protocol):
    """Key-value storage with expiry.

    ``add``, ``pop`` and ``set_max`` must be atomic across every process that shares the store.
    Replay protection depends on it. Failures should raise :class:`StoreError`, which users see as a
    503 response.
    """

    async def get(self, key: str) -> bytes | None:
        """Return a live value or None."""
        ...

    async def set(self, key: str, value: bytes, ttl: int) -> None:
        """Store a value for ``ttl`` seconds, replacing any previous one."""
        ...

    async def add(self, key: str, value: bytes, ttl: int) -> bool:
        """Store a value only if the key is unused. Returns whether it was stored."""
        ...

    async def pop(self, key: str) -> bytes | None:
        """Remove a value and return it. Only one concurrent caller may receive it."""
        ...

    async def set_max(self, key: str, value: int, ttl: int) -> None:
        """Store a non-negative integer unless a larger or equal one is already there.

        ``get`` returns it as decimal digits.
        """
        ...


class MemoryStore:
    """A store for tests, development and applications that run as a single process.

    The limit applies separately to each kind of entry, which is the part of the key before the
    first colon. Otherwise anyone could start enough logins to stop logouts from being recorded.

    Restarting the process signs everyone out. With more than one worker, logins fail at random,
    because the worker that receives the response does not know about the request.
    """

    def __init__(
        self, *, max_entries: int = 100_000, clock: Callable[[], float] = time.monotonic
    ) -> None:
        """Create an empty store that holds at most ``max_entries`` of each kind."""
        self._kinds: dict[str, dict[str, tuple[bytes, float]]] = {}
        self._max_entries = max_entries
        self._clock = clock
        self._next_sweep = clock() + _SWEEP_SECONDS

    def _kind(self, key: str) -> dict[str, tuple[bytes, float]]:
        return self._kinds.setdefault(key.partition(":")[0], {})

    async def get(self, key: str) -> bytes | None:
        """Return a live value or None."""
        entry = self._kind(key).get(key)
        return entry[0] if entry is not None and entry[1] > self._clock() else None

    async def set(self, key: str, value: bytes, ttl: int) -> None:
        """Store a value for ``ttl`` seconds, replacing any previous one."""
        now = self._clock()
        entries = self._kind(key)
        if now >= self._next_sweep or len(entries) >= self._max_entries:
            for kind in self._kinds.values():
                for expired in [k for k, entry in kind.items() if entry[1] <= now]:
                    del kind[expired]
            self._next_sweep = now + _SWEEP_SECONDS
        if key not in entries and len(entries) >= self._max_entries:
            # Evicting a live entry could make a used assertion acceptable again.
            msg = f"the in-memory SAML store is full ({self._max_entries} entries of one kind)"
            raise StoreFullError(msg)
        entries[key] = (value, now + ttl)

    async def add(self, key: str, value: bytes, ttl: int) -> bool:
        """Store a value only if the key is unused. Returns whether it was stored."""
        if await self.get(key) is not None:
            return False
        await self.set(key, value, ttl)
        return True

    async def pop(self, key: str) -> bytes | None:
        """Remove a value and return it."""
        value = await self.get(key)
        self._kind(key).pop(key, None)
        return value

    async def set_max(self, key: str, value: int, ttl: int) -> None:
        """Store a non-negative integer unless a larger or equal one is already there."""
        current = await self.get(key)
        if current is None or int(current) < value:
            await self.set(key, str(value).encode(), ttl)


class RedisStore:
    """A store shared by any number of processes. Requires Redis 6.2 or later, or Valkey.

    Configure Redis with ``maxmemory-policy noeviction``. Evicting entries early weakens replay
    protection and can revive sessions that were logged out.
    """

    _SET_MAX: Final = """
        local current = tonumber(redis.call('GET', KEYS[1]) or '-1')
        if tonumber(ARGV[1]) > current then
            redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
        end
    """

    def __init__(self, redis: "Redis", *, prefix: str = "saml2:") -> None:
        """Wrap a ``redis.asyncio.Redis`` client. The caller owns and closes it."""
        self._redis = redis
        self._prefix = prefix

    async def get(self, key: str) -> bytes | None:
        """Return a live value or None."""
        with _redis_errors():
            return _as_bytes(await self._redis.get(self._prefix + key))

    async def set(self, key: str, value: bytes, ttl: int) -> None:
        """Store a value for ``ttl`` seconds, replacing any previous one."""
        with _redis_errors():
            await self._redis.set(self._prefix + key, value, ex=ttl)

    async def add(self, key: str, value: bytes, ttl: int) -> bool:
        """Store a value only if the key is unused. Returns whether it was stored."""
        with _redis_errors():
            return bool(await self._redis.set(self._prefix + key, value, ex=ttl, nx=True))

    async def pop(self, key: str) -> bytes | None:
        """Remove a value and return it."""
        with _redis_errors():
            return _as_bytes(await self._redis.getdel(self._prefix + key))

    async def set_max(self, key: str, value: int, ttl: int) -> None:
        """Store a non-negative integer unless a larger or equal one is already there."""
        with _redis_errors():
            await self._redis.eval(self._SET_MAX, 1, self._prefix + key, str(value), str(ttl))


@contextmanager
def _redis_errors() -> Generator[None]:
    # Imported here because redis is an optional dependency.
    from redis.exceptions import RedisError  # noqa: PLC0415

    try:
        yield
    except RedisError as exc:
        msg = f"Redis failed: {type(exc).__name__}: {exc}"
        raise StoreError(msg) from exc


def _as_bytes(value: bytes | str | None) -> bytes | None:
    return value.encode() if isinstance(value, str) else value
