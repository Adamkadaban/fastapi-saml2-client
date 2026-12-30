# Contributing

```bash
uv sync --all-extras
uv run pytest --cov
uv run ruff format && uv run ruff check && uv run ty check src
```

`uvx prek install` runs the linters before each commit.

Set `REDIS_URL` to run the store tests against a real server. `python3 formal/check.py` checks the protocol model and
needs Java. [e2e/README.md](e2e/README.md) covers the browser tests.

A change to what is accepted or refused needs a test that fails without it, and a reference to the part of the
specification it follows. If it changes how logins, sessions or logouts are stored, update the model in `formal/` too.
