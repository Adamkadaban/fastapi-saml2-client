"""Microsoft Entra ID, using an application that entra.py created. See README.md."""

import json
import os
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.skipif("ENTRA_STATE" not in os.environ, reason="needs an Entra tenant")

CLAIMS = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims"


@pytest.fixture(scope="module")
def account() -> dict:
    return json.loads(Path(os.environ["ENTRA_STATE"]).read_text())


def sign_in(page: Page, url: str, account: dict) -> dict:
    page.goto(url)
    page.locator("input[name=loginfmt]").fill(account["username"])
    page.get_by_role("button", name="Next").click()
    submit_password(page, account)
    page.get_by_role("button", name="No", exact=True).click()
    return read_user(page, url)


def submit_password(page: Page, account: dict) -> None:
    page.locator("input[name=passwd]:visible").fill(account["password"])
    page.get_by_role("button", name="Sign in").click()


def read_user(page: Page, url: str) -> dict:
    page.wait_for_url(url)
    return json.loads(page.locator("body").inner_text())


def test_sign_in_and_out(page, app_url, account):
    user = sign_in(page, f"{app_url}/basic/user", account)
    assert re.fullmatch(r"https://sts\.windows\.net/[0-9a-f-]{36}/", user["idp_entity_id"])
    assert user["name_id"]["format"].endswith(":persistent")
    assert user["display_name"] == "Albert Gator"
    assert user["attributes"][f"{CLAIMS}/givenname"] == ["Albert"]
    assert user["attributes"][f"{CLAIMS}/name"] == [account["username"]]

    page.goto(f"{app_url}/basic")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/basic")
    expect(page.locator("#state")).to_have_text("signed out")
    # Entra remembers the name but has to ask for the password again.
    page.goto(f"{app_url}/basic/user")
    page.get_by_text(account["username"]).click()
    submit_password(page, account)
    page.get_by_role("button", name="No", exact=True).click()
    read_user(page, f"{app_url}/basic/user")


def test_single_sign_on(page, app_url, account):
    first = sign_in(page, f"{app_url}/basic/user", account)
    page.context.clear_cookies(domain="localhost")
    page.goto(f"{app_url}/basic/user")
    assert read_user(page, f"{app_url}/basic/user")["name_id"] == first["name_id"]
