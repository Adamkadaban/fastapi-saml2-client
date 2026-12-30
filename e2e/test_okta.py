"""Okta, using an application that okta.py created. See README.md."""

import base64
import json
import os
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.skipif("OKTA_STATE" not in os.environ, reason="needs an Okta organization")


@pytest.fixture(scope="module")
def account() -> dict:
    return json.loads(Path(os.environ["OKTA_STATE"]).read_text())


def submit_credentials(page: Page, account: dict) -> None:
    page.locator("input[name=identifier]").fill(account["username"])
    page.get_by_role("button", name="Next").click()
    page.locator("input[name='credentials.passcode']").fill(account["password"])
    page.get_by_role("button", name="Verify").click()


def read_user(page: Page, url: str) -> dict:
    page.wait_for_url(url)
    return json.loads(page.locator("body").inner_text())


def sign_in(page: Page, url: str, account: dict) -> tuple[dict, str]:
    """Sign in and return the user and the response that Okta sent."""
    with page.expect_request("**/saml/acs") as delivery:
        page.goto(url)
        submit_credentials(page, account)
    response = base64.b64decode(delivery.value.post_data_json["SAMLResponse"]).decode()
    return read_user(page, url), response


def test_sign_in_and_out(page, app_url, account):
    user, response = sign_in(page, f"{app_url}/basic/user", account)
    assert "xmlenc11#aes256-gcm" in response
    assert user["email"] == user["name_id"]["value"] == account["username"]
    assert user["display_name"] == "Albert Gator"
    assert user["attributes"]["firstName"] == ["Albert"]

    page.goto(f"{app_url}/basic")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/basic")
    expect(page.locator("#state")).to_have_text("signed out")
    # Okta has to ask again, which shows that its own session is gone too.
    page.goto(f"{app_url}/basic/user")
    expect(page.locator("input[name=identifier]")).to_be_visible()


def test_single_sign_on(page, app_url, account):
    first, _ = sign_in(page, f"{app_url}/basic/user", account)
    page.context.clear_cookies(domain="localhost")
    page.goto(f"{app_url}/basic/user")
    assert read_user(page, f"{app_url}/basic/user")["name_id"] == first["name_id"]
