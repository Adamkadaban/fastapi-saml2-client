"""AD FS on Windows Server, set up with deploy/adfs.ps1. See README.md."""

import base64
import json
import os

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.skipif("ADFS_ADDRESS" not in os.environ, reason="needs an AD FS server")

CLAIMS = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims"


def submit_credentials(page: Page) -> None:
    page.locator("#userNameInput").fill("albert@saml2.test")
    page.locator("#passwordInput").fill(os.environ["ADFS_PASSWORD"])
    page.locator("#submitButton").click()


def read_user(page: Page, url: str) -> dict:
    page.wait_for_url(url)
    return json.loads(page.locator("body").inner_text())


def sign_in(page: Page, url: str) -> tuple[dict, str]:
    """Sign in and return the user and the response that AD FS sent."""
    with page.expect_request("**/saml/acs") as delivery:
        page.goto(url)
        submit_credentials(page)
    response = base64.b64decode(delivery.value.post_data_json["SAMLResponse"]).decode()
    return read_user(page, url), response


@pytest.mark.parametrize(("profile", "signatures"), [("basic", 0), ("strict", 1)])
def test_sign_in_and_out(page, app_url, profile, signatures):
    user, response = sign_in(page, f"{app_url}/{profile}/user")
    # AD FS encrypts as soon as the metadata has a key, and always with AES-CBC.
    assert "xmlenc#aes256-cbc" in response
    # The assertion's own signature is encrypted, so only the response's is visible.
    assert response.count("<ds:SignatureValue>") == signatures
    assert user["email"] == user["name_id"]["value"] == "albert@example.edu"
    assert user["attributes"][f"{CLAIMS}/givenname"] == ["Albert"]

    page.goto(f"{app_url}/{profile}")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/{profile}")
    expect(page.locator("#state")).to_have_text("signed out")
    page.goto(f"{app_url}/{profile}/user")
    expect(page.locator("#passwordInput")).to_be_visible()


def test_without_a_published_encryption_key(page, app_url):
    """The reauth profile keeps its key out of the metadata and doesn't accept AES-CBC."""
    _, response = sign_in(page, f"{app_url}/reauth/user")
    assert "EncryptedAssertion" not in response


def test_single_sign_on_and_reauthentication(page, app_url):
    sign_in(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    read_user(page, f"{app_url}/strict/user")
    page.goto(f"{app_url}/reauth/user")
    submit_credentials(page)
    read_user(page, f"{app_url}/reauth/user")


def test_logout_reaches_the_other_applications(page, app_url):
    sign_in(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    read_user(page, f"{app_url}/strict/user")
    page.goto(f"{app_url}/basic")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/basic")
    for profile in ("basic", "strict"):
        page.goto(f"{app_url}/{profile}")
        expect(page.locator("#state")).to_have_text("signed out")
