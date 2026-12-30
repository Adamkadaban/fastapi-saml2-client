# Browser tests

These sign in with a real browser at a real identity provider.

## Keycloak on your machine

```bash
docker run --rm -p 127.0.0.1:18080:8080 \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    quay.io/keycloak/keycloak:26.8.4 start-dev
```

```bash
uv sync --group e2e
uv run playwright install chromium-headless-shell
uv run pytest e2e
```

The tests replace the realm `e2e`.

## Keycloak or Shibboleth on a server

`deploy/` runs everything on one machine with real certificates. 4 GB of memory is enough. You need three DNS records
that point to it, and port 80 has to be open so that Caddy can get certificates. Limit port 443 to your own address,
because the test users' password is public.

Create `e2e/deploy/.env` with your names and a long random password:

```
KEYCLOAK_HOST=keycloak.example.edu
APP_HOST=app.example.edu
SHIBBOLETH_HOST=shibboleth.example.edu
KEYCLOAK_ADMIN_PASSWORD=...
```

Start it with `docker compose up -d --build` in `e2e/deploy`, and run the tests on your own machine:

```bash
export APP_URL=https://app.example.edu
KEYCLOAK_URL=https://keycloak.example.edu KEYCLOAK_ADMIN_PASSWORD=... uv run pytest e2e
```

For Shibboleth, add `METADATA_URL=https://shibboleth.example.edu/idp/shibboleth` to `.env` and run
`docker compose --profile shibboleth up -d --build`. Give it half a minute to load the application's metadata.

```bash
SHIBBOLETH=1 uv run pytest e2e
```
