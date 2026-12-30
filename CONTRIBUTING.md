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

## Releasing

1. Set the version with `uv version`, put the date in `CHANGELOG.md`, and merge that into `main`.
2. Tag the merged commit and push the tag:

   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```

`.github/workflows/release.yml` does the rest. It runs CI again, builds the packages on Linux and macOS, stops if they
differ, publishes them to PyPI with attestations, and creates the GitHub release. PyPI never accepts the same version
twice, so a broken release needs a new number.

To check a release yourself, build it from its tag and compare the hashes with the ones on PyPI. The `WHEEL` file in the
wheel says which version of uv to use:

```bash
git checkout v0.1.0
uvx uv@0.13.10 build && sha256sum dist/*
```
