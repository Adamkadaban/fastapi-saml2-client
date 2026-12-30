"""Starts the application and prepares Keycloak, unless they already run somewhere.

KEYCLOAK_URL             defaults to http://localhost:18080
KEYCLOAK_ADMIN_PASSWORD  defaults to "admin"
APP_URL                  if set, that deployment is tested instead of a local one
SHIBBOLETH               set it if APP_URL uses Shibboleth instead of Keycloak
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from keycloak import Keycloak
from playwright.sync_api import Browser, Page, sync_playwright

KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", "http://localhost:18080")
LOCAL_APP = "http://localhost:18000"
APP_URL = os.environ.get("APP_URL", LOCAL_APP)


MAIL = "urn:oid:0.9.2342.19200300.100.1.3"
X500_MAIL = "urn:oid:1.2.840.113549.1.9.1"


def wait_for(url: str, seconds: int = 120) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=5).is_success:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    msg = f"{url} did not come up"
    raise RuntimeError(msg)


@pytest.fixture(scope="session")
def app_url():
    if "APP_URL" in os.environ:
        yield APP_URL
        return
    environment = os.environ | {
        "APP_URL": LOCAL_APP,
        "METADATA_URL": f"{KEYCLOAK_URL}/realms/e2e/protocol/saml/descriptor",
    }
    command = [sys.executable, "-m", "uvicorn", "app:app", "--port", "18000"]
    process = subprocess.Popen(command, cwd=Path(__file__).parent, env=environment)
    try:
        wait_for(f"{LOCAL_APP}/basic")
        yield LOCAL_APP
    finally:
        process.terminate()
        process.wait()


@pytest.fixture(scope="session")
def keycloak(app_url):
    wait_for(f"{KEYCLOAK_URL}/realms/master")
    keycloak = Keycloak(KEYCLOAK_URL, os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"))
    keycloak.reset()
    for profile in ("basic", "strict", "post", "reauth"):
        metadata = httpx.get(f"{app_url}/{profile}/saml/metadata").raise_for_status().content
        # Keycloak's own "X500 email" mapper uses a different name than eduPerson does.
        keycloak.register(metadata, X500_MAIL if profile == "post" else MAIL)
    yield keycloak
    keycloak.http.close()


@pytest.fixture(scope="session")
def chromium():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        yield browser
        browser.close()


@pytest.fixture
def new_page(chromium: Browser, app_url):
    """Open a page in a fresh browser profile, as if on another computer."""
    contexts = []

    def create() -> Page:
        contexts.append(chromium.new_context())
        return contexts[-1].new_page()

    yield create
    for context in contexts:
        context.close()


@pytest.fixture
def page(new_page) -> Page:
    return new_page()
