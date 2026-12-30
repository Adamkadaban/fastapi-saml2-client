"""The application under test: one FastAPI app with several differently configured clients.

Run it with ``uvicorn app:app``. Configuration comes from the environment:

APP_URL        public URL of this application
METADATA_URL   identity provider metadata
METADATA_FILE  the same as a file, which is used instead of the URL
SAML_SETTINGS  JSON with extra settings for a profile, such as {"basic": {"entity_id": "..."}}
SP_KEY_DIR     directory for the SAML key pair, created on first use
"""

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse

from fastapi_saml2_client import KeyPair, MemoryStore, SAML2Client, SAML2Settings, SAMLUser
from fastapi_saml2_client.constants import NAMEID_PERSISTENT

APP_URL = os.environ.get("APP_URL", "http://localhost:18000")
METADATA_URL = os.environ.get(
    "METADATA_URL", "http://localhost:18080/realms/e2e/protocol/saml/descriptor"
)

METADATA = {"idp_metadata_url": METADATA_URL}
if "METADATA_FILE" in os.environ:
    METADATA = {"idp_metadata_xml": Path(os.environ["METADATA_FILE"]).read_bytes()}

PROFILES = {
    "basic": {},
    "strict": {"require_encrypted_assertions": True, "require_signed_responses": True},
    "post": {"authn_request_binding": "post", "name_id_format": NAMEID_PERSISTENT},
    "artifact": {"response_binding": "artifact"},
    "reauth": {"force_authn": True, "session_lifetime": timedelta(minutes=5)},
}


def key_pair() -> KeyPair:
    directory = Path(os.environ.get("SP_KEY_DIR", "/tmp/fastapi-saml2-e2e"))  # noqa: S108
    key, certificate = directory / "sp.key", directory / "sp.pem"
    if not key.exists():
        directory.mkdir(parents=True, exist_ok=True)
        pair = KeyPair.generate("fastapi-saml2-client e2e")
        pem = pair.private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        key.touch(mode=0o600)
        key.write_bytes(pem)
        certificate.write_bytes(pair.certificate.public_bytes(Encoding.PEM))
    return KeyPair.from_files(key, certificate)


app = FastAPI(title="fastapi-saml2-client end-to-end tests")
store = MemoryStore()
keys = (key_pair(),)


def add_profile(name: str, options: dict) -> None:
    defaults = {
        "base_url": APP_URL,
        "prefix": f"/{name}/saml",
        **METADATA,
        "keys": keys,
        "default_return_path": f"/{name}/user",
        "post_logout_path": f"/{name}",
    }
    saml = SAML2Client(SAML2Settings(**defaults | options), store=store)
    app.include_router(saml.router)

    @app.get(f"/{name}", response_class=HTMLResponse, name=f"{name}-home")
    async def home(user: Annotated[SAMLUser | None, Depends(saml.optional_user)]) -> str:
        if user is None:
            return f'<p id="state">signed out</p><a href="/{name}/user">Sign in</a>'
        return (
            f'<p id="state">signed in</p><form method="post" action="/{name}/saml/logout">'
            "<button>Sign out</button></form>"
        )

    @app.get(f"/{name}/user", name=f"{name}-user")
    async def user(user: Annotated[SAMLUser, Depends(saml.require_login)]) -> dict:
        names = {"email": user.email, "display_name": user.get("displayName")}
        return names | user.model_dump()


overrides = json.loads(os.environ.get("SAML_SETTINGS", "{}"))
for profile_name, profile_options in PROFILES.items():
    add_profile(profile_name, profile_options | overrides.get(profile_name, {}))
