# Browser tests

These sign in with a real browser at a real identity provider.

## Keycloak on your machine

```bash
docker run --rm --network host \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    quay.io/keycloak/keycloak:26.8.4 start-dev --http-host=127.0.0.1 --http-port=18080
```

It uses the host's network because Keycloak also connects to the application, which needs Linux.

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

## Entra ID

This needs the Azure CLI, signed in with an account that can manage applications and users. It creates a temporary
application and user, and `delete` removes both for good.

```bash
uv run --group e2e python e2e/entra.py create /tmp/entra.json
ENTRA_STATE=/tmp/entra.json uv run --group e2e pytest e2e
uv run --group e2e python e2e/entra.py delete /tmp/entra.json
```

If the tenant makes new users set up multi-factor authentication, the test stops there.

## Okta

This needs an organization you can experiment with, such as a free Integrator one, and an API token of an administrator.
It creates a temporary application, a user, and a policy that lets that user sign in to the application with only a
password. `delete` removes all three.

Free organizations only allow users from the owner's email domain, so the user gets an alias of the owner's address.
Okta may send mail there.

```bash
export OKTA_ORG_URL=https://example.okta.com OKTA_API_TOKEN=...
uv run --group e2e python e2e/okta.py create /tmp/okta.json
OKTA_STATE=/tmp/okta.json uv run --group e2e pytest e2e
uv run --group e2e python e2e/okta.py delete /tmp/okta.json
```

## AD FS

`deploy/adfs.ps1` sets up a new Windows Server and explains the steps before it. It needs the metadata of three
applications. To get it, start the application in `e2e`:

```bash
APP_URL=https://localhost:18000 SAML_SETTINGS='{"reauth": {"publish_encryption_keys": false}}' \
    uv run --group e2e uvicorn app:app --port 18000
```

Then download it, and copy the files to the server:

```bash
for app in basic strict reauth; do curl -s http://localhost:18000/$app/saml/metadata -o $app.xml; done
```

Stop the application again, and run the tests. Your machine has to reach port 443 of the server.

```bash
ADFS_ADDRESS=192.0.2.1 ADFS_PASSWORD=... uv run --group e2e pytest e2e
```
