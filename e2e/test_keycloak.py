"""Real browser, real Keycloak. These cover what the unit tests cannot: cookies and redirects."""

import base64
import json
import os
from urllib.parse import parse_qs, urlsplit

import pytest
from keycloak import PASSWORD
from playwright.sync_api import Page, expect

pytestmark = [
    pytest.mark.usefixtures("keycloak"),
    pytest.mark.skipif(
        bool({"SHIBBOLETH", "ENTRA_STATE", "OKTA_STATE", "ADFS_ADDRESS"} & os.environ.keys()),
        reason="uses another provider",
    ),
]


def submit_credentials(page: Page, username: str = "albert") -> None:
    page.locator("#username").fill(username)
    page.locator("#password").fill(PASSWORD)
    page.locator("#kc-login").click()


def sign_in(page: Page, url: str, username: str = "albert") -> dict:
    page.goto(url)
    submit_credentials(page, username)
    page.wait_for_url(url)
    return json.loads(page.locator("body").inner_text())


def state(page: Page, url: str) -> str:
    page.goto(url)
    return page.locator("#state").inner_text()


@pytest.mark.parametrize("profile", ["basic", "strict", "post", "artifact"])
def test_sign_in_and_out(page, app_url, profile):
    home = f"{app_url}/{profile}"
    user = sign_in(page, f"{home}/user")
    assert user["email"] == "albert@example.edu"
    assert user["attributes"]["urn:oid:2.5.4.42"] == ["Albert"]
    assert state(page, home) == "signed in"

    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(home)
    expect(page.locator("#state")).to_have_text("signed out")
    # Keycloak has to ask again, which shows that its own session is gone too.
    page.goto(f"{home}/user")
    expect(page.locator("#username")).to_be_visible()


def test_return_path_survives(page, app_url):
    user = sign_in(page, f"{app_url}/basic/user?tab=2&next=%2Fx")
    assert user["idp_entity_id"].endswith("/realms/e2e")


def test_single_sign_on_and_reauthentication(page, app_url):
    sign_in(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    page.wait_for_url(f"{app_url}/strict/user")
    # The reauth profile sets ForceAuthn, so the existing session is not enough.
    page.goto(f"{app_url}/reauth/user")
    page.locator("#password").fill(PASSWORD)
    page.locator("#kc-login").click()
    page.wait_for_url(f"{app_url}/reauth/user")


def test_logout_reaches_the_other_applications(page, app_url):
    """Signing out of one application makes Keycloak send a LogoutRequest to the others."""
    sign_in(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/strict/user")
    page.goto(f"{app_url}/post/user")
    page.wait_for_url(f"{app_url}/post/user")
    page.goto(f"{app_url}/post")
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/post")
    for profile in ("basic", "strict", "post"):
        assert state(page, f"{app_url}/{profile}") == "signed out", profile


def test_other_browsers_stay_signed_in(new_page, app_url):
    first, second = new_page(), new_page()
    sign_in(first, f"{app_url}/basic/user")
    sign_in(second, f"{app_url}/basic/user")
    first.goto(f"{app_url}/basic")
    first.get_by_role("button", name="Sign out").click()
    first.wait_for_url(f"{app_url}/basic")
    assert state(first, f"{app_url}/basic") == "signed out"
    assert state(second, f"{app_url}/basic") == "signed in"


def capture_response(page: Page, app_url: str, username: str = "albert") -> str:
    """Sign in at Keycloak but intercept the response on its way to the application."""
    captured = []

    def intercept(route):
        captured.append(route.request.post_data_json["SAMLResponse"])
        route.fulfill(body="intercepted")

    page.route("**/basic/saml/acs", intercept)
    page.goto(f"{app_url}/basic/user")
    submit_credentials(page, username)
    expect(page.locator("body")).to_have_text("intercepted")
    page.unroute("**/basic/saml/acs")
    return captured[0]


def deliver(page: Page, app_url: str, response: str) -> tuple[int, str]:
    """Submit a response from another site, the way an attacker's page would."""
    page.goto("about:blank")
    page.set_content(
        f'<form method="post" action="{app_url}/basic/saml/acs">'
        f'<input name="SAMLResponse" value="{response}"></form>'
    )
    with page.expect_navigation() as navigation:
        page.evaluate("document.forms[0].submit()")
    return navigation.value.status, page.url


def test_login_csrf_and_replay(new_page, app_url):
    attacker, victim = new_page(), new_page()
    response = capture_response(attacker, app_url, "alberta")
    victim.goto(f"{app_url}/basic/user")
    assert deliver(victim, app_url, response)[0] == 400
    assert state(victim, f"{app_url}/basic") == "signed out"
    # The same response works once in the browser that asked for it.
    assert deliver(attacker, app_url, response) == (200, f"{app_url}/basic/user")
    assert deliver(attacker, app_url, response)[0] == 400


def test_tampering(page, app_url):
    """Keycloak encrypts the assertion, so the ciphertext is what an attacker could change."""
    response = capture_response(page, app_url, "alberta")
    xml = base64.b64decode(response)
    assert b"EncryptedAssertion" in xml
    assert b"alberta" not in xml
    at = xml.rindex(b"CipherValue>", 0, xml.rindex(b"</xenc:CipherValue>")) + 100
    forged = xml[:at] + (b"A" if xml[at : at + 1] != b"A" else b"B") + xml[at + 1 :]
    assert deliver(page, app_url, base64.b64encode(forged).decode())[0] == 400
    assert deliver(page, app_url, response)[0] == 200


def test_artifact_never_shows_the_assertion_to_the_browser(page, app_url):
    deliveries = []
    page.on(
        "request",
        lambda request: "/artifact/saml/acs" in request.url and deliveries.append(request),
    )
    sign_in(page, f"{app_url}/artifact/user")
    [delivery] = deliveries
    fields = delivery.post_data_json or parse_qs(urlsplit(delivery.url).query)
    assert "SAMLart" in fields
    assert "SAMLResponse" not in fields


def test_session_ended_by_an_administrator(page, app_url, keycloak):
    """Keycloak contacts the application itself, so the browser has nothing to do with it."""
    sign_in(page, f"{app_url}/artifact/user")
    assert state(page, f"{app_url}/artifact") == "signed in"
    keycloak.end_sessions("albert")
    assert state(page, f"{app_url}/artifact") == "signed out"


def test_logout_reaches_applications_directly(page, app_url):
    """The browser visits only one application, and Keycloak tells the other one by SOAP."""
    sign_in(page, f"{app_url}/basic/user")
    page.goto(f"{app_url}/artifact/user")
    page.wait_for_url(f"{app_url}/artifact/user")
    page.goto(f"{app_url}/basic")
    visited = []
    page.on("request", lambda request: visited.append(request.url))
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url(f"{app_url}/basic")
    assert not any("/artifact/" in url for url in visited)
    assert state(page, f"{app_url}/artifact") == "signed out"
