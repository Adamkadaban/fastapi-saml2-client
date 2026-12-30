"""A Shibboleth IdP with its default security settings, as many universities run it.

There is no local setup for this one. The README describes the deployment.
"""

import json
import os

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.skipif("SHIBBOLETH" not in os.environ, reason="needs a Shibboleth IdP")

PASSWORD = "correct horse battery staple"


def submit_credentials(page: Page) -> None:
    page.locator("[name=j_username]").fill("albert")
    page.locator("[name=j_password]").fill(PASSWORD)
    page.locator("[name=_eventId_proceed]").click()


def read_user(page: Page, url: str) -> dict:
    page.wait_for_url(url)
    return json.loads(page.locator("body").inner_text())


@pytest.mark.parametrize("profile", ["basic", "strict", "artifact"])
def test_sign_in(page, app_url, profile):
    url = f"{app_url}/{profile}/user"
    page.goto(url)
    submit_credentials(page)
    user = read_user(page, url)
    assert user["name_id"]["format"].endswith(":transient")
    assert user["attributes"] == {
        "urn:oid:1.3.6.1.4.1.5923.1.1.1.6": ["albert@example.edu"],
        "urn:oid:1.3.6.1.4.1.5923.1.1.1.9": ["member@example.edu", "student@example.edu"],
        "urn:oid:0.9.2342.19200300.100.1.3": ["albert@example.edu"],
    }


def test_single_sign_on_and_reauthentication(page, app_url):
    page.goto(f"{app_url}/basic/user")
    submit_credentials(page)
    read_user(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    read_user(page, f"{app_url}/strict/user")
    page.goto(f"{app_url}/reauth/user")
    submit_credentials(page)
    read_user(page, f"{app_url}/reauth/user")


def test_logout_reaches_the_other_application(page, app_url):
    page.goto(f"{app_url}/basic/user")
    submit_credentials(page)
    read_user(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    read_user(page, f"{app_url}/strict/user")

    page.goto(f"{app_url}/basic")
    # Shibboleth contacts the other applications in iframes, without their cookies.
    with page.expect_response(lambda response: "/strict/saml/slo" in response.url) as answer:
        page.get_by_role("button", name="Sign out").click()
    assert answer.value.status == 303
    page.wait_for_load_state("networkidle")

    for profile in ("basic", "strict"):
        page.goto(f"{app_url}/{profile}")
        expect(page.locator("#state")).to_have_text("signed out")
    page.goto(f"{app_url}/basic/user")
    expect(page.locator("[name=j_username]")).to_be_visible()
