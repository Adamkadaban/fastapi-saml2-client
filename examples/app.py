"""A complete application with one public page and one page behind single sign-on.

    BASE_URL=http://localhost:8000 \\
    IDP_METADATA_URL=https://idp.example.edu/metadata \\
    uv run --with uvicorn uvicorn app:app
"""

import os
from html import escape
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse

from fastapi_saml2_client import KeyPair, SAML2Client, SAML2Settings, SAMLUser

keys: tuple[KeyPair, ...] = ()
if "SAML_KEY_FILE" in os.environ:
    keys = (KeyPair.from_files(os.environ["SAML_KEY_FILE"], os.environ["SAML_CERT_FILE"]),)

saml = SAML2Client(
    SAML2Settings(
        base_url=os.environ["BASE_URL"],
        idp_metadata_url=os.environ["IDP_METADATA_URL"],
        keys=keys,
    )
)
app = FastAPI()
app.include_router(saml.router)


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    return '<a href="/profile">Your profile</a>'


@app.get("/profile", response_class=HTMLResponse)
async def profile(user: Annotated[SAMLUser, Depends(saml.require_login)]) -> str:
    name = escape(user.get("displayName") or user.email or "stranger")
    return (
        f'<p>Hello {name}</p><form method="post" action="/saml/logout">'
        "<button>Sign out</button></form>"
    )


@app.get("/api/students")
async def students_only(
    user: Annotated[SAMLUser, Depends(saml.require_attribute("eduPersonAffiliation", "student"))],
) -> dict[str, str | None]:
    return {"principal": user.get("eduPersonPrincipalName")}
