# fastapi-saml2-client

SAML 2.0 single sign-on for FastAPI. It lets people sign in to your application with Shibboleth, Keycloak or another
SAML identity provider, and gives you the user as a normal FastAPI dependency.

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi_saml2_client import SAML2Client, SAML2Settings, SAMLUser

saml = SAML2Client(
    SAML2Settings(
        base_url="https://app.example.edu",
        idp_metadata_url="https://idp.example.edu/idp/shibboleth",
    )
)
app = FastAPI()
app.include_router(saml.router)


@app.get("/profile")
async def profile(user: Annotated[SAMLUser, Depends(saml.require_login)]):
    return {"name": user.get("displayName"), "email": user.email}
```

Opening `/profile` sends the browser to the identity provider and back.

## Features

- Login and single logout, started by either side, over the HTTP-Redirect and HTTP-POST bindings
- Back-channel logout over SOAP, so that an administrator can end a session without the user's browser
- The HTTP-Artifact binding, which keeps assertions out of the browser
- Signed requests, and encrypted assertions, names and attributes
- Post-quantum signatures with ML-DSA, once your provider [supports them](https://github.com/adamkadaban/fastapi-saml2-client/blob/main/docs/configuration.md#post-quantum-cryptography)
- Identity provider metadata from a URL or a string, with refresh, key rotation and optional signature checks
- Service provider metadata to hand to whoever runs the identity provider
- Sessions in memory or in Redis
- Lookup of eduPerson, InCommon, Keycloak, AD FS and Entra ID attributes by a single name
- Fully typed

## Installation

```bash
uv add fastapi-saml2-client
```

Python 3.11 or later is required. Add the `redis` extra if you run more than one process.

## Setup

1. Create a key pair. It signs your requests and decrypts assertions, and single logout needs one. It has nothing to do
   with your TLS certificate.

   ```bash
   openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=app.example.edu" -keyout saml.key -out saml.pem
   ```

   ```python
   SAML2Settings(..., keys=(KeyPair.from_files("saml.key", "saml.pem"),))
   ```

   AD FS needs one more setting once you have a key. See the [notes](https://github.com/adamkadaban/fastapi-saml2-client/blob/main/docs/configuration.md#ad-fs).

2. Start the application and give `https://app.example.edu/saml/metadata` to the identity provider. In Keycloak, that's
   Clients, then Import client.

3. If you run more than one process, share the state between them. With the default `MemoryStore`, the worker that gets
   the response often isn't the one that started the login, so signing in fails at random.

   ```python
   from redis.asyncio import Redis

   saml = SAML2Client(settings, store=RedisStore(Redis.from_url("redis://localhost")))
   ```

[docs/configuration.md](https://github.com/adamkadaban/fastapi-saml2-client/blob/main/docs/configuration.md) has every setting and notes for specific providers.
[examples/app.py](https://github.com/adamkadaban/fastapi-saml2-client/blob/main/examples/app.py) is a complete application.

## Usage

Dependencies:

- `saml.require_login` sends the browser to sign in. Use it for pages.
- `saml.require_user` responds with 401. Use it for APIs.
- `saml.optional_user` returns `None` if nobody is signed in.
- `saml.require_attribute("eduPersonAffiliation", "student")` also responds with 403 unless the attribute has one of the
  given values.

Endpoints, below `/saml` by default:

- `GET /login?return_to=/page` starts a login.
- `POST /logout` signs out here, and at the identity provider if it supports that. It has to be a form, because another site could trigger a
  link.
- `GET /metadata` describes your application.
- `/acs`, `/slo` and `/slo/soap` are for the identity provider.

To create accounts or refuse someone, pass `on_login`:

```python
async def on_login(request: Request, user: SAMLUser) -> None:
    if not await accounts.exists(user.get("subject-id")):
        raise HTTPException(403, "You don't have an account here")


saml = SAML2Client(settings, on_login=on_login)
```

To ask for more on a sensitive page, start the login yourself, and check the result on the page. Someone could open it
without going through your route:

```python
MFA = "https://refeds.org/profile/mfa"


@app.get("/admin")
async def admin(user: Annotated[SAMLUser, Depends(saml.require_login)]):
    if user.authn_context != MFA:
        return RedirectResponse("/admin/unlock")
    ...


@app.get("/admin/unlock")
async def unlock(request: Request):
    return await saml.start_login(
        request,
        return_path="/admin",
        force_authn=True,
        authn_contexts=(MFA,),
    )
```

## Standards

It implements the service provider side of the Web Browser SSO and Single Logout profiles, following the
[SAML 2.0](https://docs.oasis-open.org/security/saml/v2.0/) Core, Bindings, Profiles and Metadata specifications and
their errata. These parts are missing:

- The PAOS and SimpleSign bindings
- Sending requests by artifact. Only responses can come that way.
- Responses with more than one assertion, or with more than one `AuthnStatement` in it
- Provider metadata that has bare keys and no certificates
- Encryption to ECDSA and ML-DSA keys, which can only sign
- SHA-1 signatures and RSA 1.5 key transport, which are refused on purpose

## Testing

- The unit tests cover every line and branch. Signatures and encryption are checked against libxmlsec1, and what the
  library sends is checked against the OASIS schemas.
- Property-based tests rearrange and forge signed responses, and fail if one is accepted with anything other than the
  identity that was signed.
- A [TLA+ model](https://github.com/adamkadaban/fastapi-saml2-client/tree/main/formal) covers replays, login CSRF and logout with several workers. It checks the design up to a small
  size, and that removing a defense breaks it. It isn't a proof about the Python code.
- [Browser tests](https://github.com/adamkadaban/fastapi-saml2-client/tree/main/e2e) run against Keycloak 26.8, Shibboleth 5.3, Microsoft Entra ID, Okta and AD FS on Windows Server
  2025. Only the Keycloak ones run in CI. Other providers haven't been tested.

It hasn't had an independent security audit. [docs/security.md](https://github.com/adamkadaban/fastapi-saml2-client/blob/main/docs/security.md) explains what it protects against and
what is left to you.

## License

MIT
