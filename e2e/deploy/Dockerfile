FROM ghcr.io/astral-sh/uv:python3.13-trixie-slim
WORKDIR /srv
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src src
COPY e2e/app.py e2e/app.py
RUN uv sync --locked --no-dev --group e2e
RUN useradd --system app && install -d -o app /keys
USER app
ENV SP_KEY_DIR=/keys UV_NO_SYNC=1 UV_CACHE_DIR=/tmp/uv
CMD ["uv", "run", "uvicorn", "--app-dir", "e2e", "app:app", "--host", "0.0.0.0", "--port", "8000"]
