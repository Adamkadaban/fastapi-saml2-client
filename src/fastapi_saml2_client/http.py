"""Requests to the identity provider's server."""

from contextlib import AsyncExitStack

import httpx

from .errors import BackChannelError


async def exchange(
    client: httpx.AsyncClient | None,
    method: str,
    url: str,
    *,
    max_bytes: int,
    content: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> bytes:
    """Send a request and return the body, without following redirects or exceeding a size.

    A temporary client is used if none is given.
    """
    body = bytearray()
    try:
        async with AsyncExitStack() as stack:
            if client is None:
                client = await stack.enter_async_context(httpx.AsyncClient(timeout=10))
            response = await stack.enter_async_context(
                client.stream(method, url, content=content, headers=headers, follow_redirects=False)
            )
            if response.status_code != httpx.codes.OK:
                msg = f"unexpected HTTP status {response.status_code}"
                raise BackChannelError(msg)
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > max_bytes:
                    msg = f"the answer is larger than {max_bytes} bytes"
                    raise BackChannelError(msg)
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as exc:
        # Timeouts have no text of their own.
        raise BackChannelError(str(exc) or type(exc).__name__) from exc
    return bytes(body)
