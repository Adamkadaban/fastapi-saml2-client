"""Starts the application and prepares Keycloak, unless they already run somewhere.

KEYCLOAK_URL             defaults to http://localhost:18080
KEYCLOAK_ADMIN_PASSWORD  defaults to "admin"
APP_URL                  if set, that deployment is tested instead of a local one
SHIBBOLETH               set it if APP_URL uses Shibboleth instead of Keycloak
ADFS_ADDRESS             IP address of an AD FS server, to test the local application with it
ADFS_PASSWORD            password of its test user
ENTRA_STATE              file written by entra.py, to test the local application with Entra ID
OKTA_STATE               file written by okta.py, to test it with Okta
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from keycloak import Keycloak
from playwright.sync_api import Browser, Page, sync_playwright

from fastapi_saml2_client import KeyPair

KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", "http://localhost:18080")
LOCAL_APP = "http://localhost:18000"
APP_URL = os.environ.get("APP_URL", LOCAL_APP)


MAIL = "urn:oid:0.9.2342.19200300.100.1.3"
ADFS_HOST = "fs.saml2.test"
X500_MAIL = "urn:oid:1.2.840.113549.1.9.1"


def wait_for(url: str, seconds: int = 120, *, verify: bool = True) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=5, verify=verify).is_success:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    msg = f"{url} did not come up"
    raise RuntimeError(msg)


def application_settings(directory: Path) -> tuple[str, dict[str, str], list[str]]:
    """Return the local application's URL, environment and extra options for uvicorn."""
    if state_file := os.environ.get("ENTRA_STATE") or os.environ.get("OKTA_STATE"):
        state = json.loads(Path(state_file).read_text())
        settings = {"entity_id": state["entity_id"], "idp_metadata_url": state["metadata_url"]}
        return LOCAL_APP, {"SAML_SETTINGS": json.dumps({"basic": settings})}, []
    if "ADFS_ADDRESS" in os.environ:
        return adfs_settings(directory)
    metadata = f"{KEYCLOAK_URL}/realms/e2e/protocol/saml/descriptor"
    return LOCAL_APP, {"METADATA_URL": metadata}, []


def adfs_settings(directory: Path) -> tuple[str, dict[str, str], list[str]]:
    # AD FS only accepts applications that use HTTPS, so this one gets a throwaway certificate.
    pair = KeyPair.generate("localhost")
    key, certificate = directory / "tls.key", directory / "tls.pem"
    key.write_bytes(
        pair.private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    certificate.write_bytes(pair.certificate.public_bytes(Encoding.PEM))

    metadata = directory / "metadata.xml"
    url = f"https://{os.environ['ADFS_ADDRESS']}/FederationMetadata/2007-06/FederationMetadata.xml"
    # The test server's certificate is self-signed.
    with httpx.Client(verify=False, timeout=30) as client:  # noqa: S501
        response = client.get(
            url, headers={"Host": ADFS_HOST}, extensions={"sni_hostname": ADFS_HOST}
        )
    metadata.write_bytes(response.raise_for_status().content)
    cbc = {"allow_cbc_encryption": True}
    settings = {"basic": cbc, "strict": cbc, "reauth": {"publish_encryption_keys": False}}
    environment = {"METADATA_FILE": str(metadata), "SAML_SETTINGS": json.dumps(settings)}
    options = ["--ssl-keyfile", str(key), "--ssl-certfile", str(certificate)]
    return LOCAL_APP.replace("http:", "https:"), environment, options


@pytest.fixture(scope="session")
def app_url(tmp_path_factory):
    if "APP_URL" in os.environ:
        yield APP_URL
        return
    url, settings, options = application_settings(tmp_path_factory.mktemp("app"))
    command = [sys.executable, "-m", "uvicorn", "app:app", "--port", "18000", *options]
    environment = os.environ | {"APP_URL": url} | settings
    process = subprocess.Popen(command, cwd=Path(__file__).parent, env=environment)
    try:
        wait_for(f"{url}/basic", verify=False)
        yield url
    finally:
        process.terminate()
        process.wait()


@pytest.fixture(scope="session")
def keycloak(app_url):
    wait_for(f"{KEYCLOAK_URL}/realms/master")
    keycloak = Keycloak(KEYCLOAK_URL, os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"))
    keycloak.reset()
    for profile in ("basic", "strict", "post", "artifact", "reauth"):
        metadata = httpx.get(f"{app_url}/{profile}/saml/metadata").raise_for_status().content
        keycloak.register(
            metadata,
            # Keycloak's own "X500 email" mapper uses a different name than eduPerson does.
            X500_MAIL if profile == "post" else MAIL,
            # It only contacts applications directly if front-channel logout is off.
            front_channel=profile != "artifact",
        )
    yield keycloak
    keycloak.http.close()


@pytest.fixture(scope="session")
def chromium():
    with sync_playwright() as playwright:
        address = os.environ.get("ADFS_ADDRESS")
        rules = [f"--host-resolver-rules=MAP {ADFS_HOST} {address}"] if address else []
        browser = playwright.chromium.launch(args=rules)
        yield browser
        browser.close()


@pytest.fixture
def new_page(chromium: Browser, app_url):
    """Open a page in a fresh browser profile, as if on another computer."""
    contexts = []

    def create() -> Page:
        self_signed = "ADFS_ADDRESS" in os.environ
        contexts.append(chromium.new_context(ignore_https_errors=self_signed))
        return contexts[-1].new_page()

    yield create
    for context in contexts:
        context.close()


@pytest.fixture
def page(new_page) -> Page:
    return new_page()
