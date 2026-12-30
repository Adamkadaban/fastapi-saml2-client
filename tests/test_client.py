"""The FastAPI integration, driven through real HTTP requests."""

import asyncio
import json
import logging
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from conftest import NOW
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from idp import NS, POST, REDIRECT, SOAP, AssertionSpec, form, sign
from lxml import etree

from fastapi_saml2_client import (
    KeyPair,
    MemoryStore,
    MetadataError,
    RequestedAttribute,
    SAML2Client,
    SAML2Settings,
    SAMLUser,
    StoreError,
)
from fastapi_saml2_client.bindings import parse_redirect
from fastapi_saml2_client.constants import NAMEID_PERSISTENT, NAMEID_TRANSIENT
from fastapi_saml2_client.metadata import RemoteMetadata, parse_idp_metadata
from fastapi_saml2_client.xml import parse_datetime

BASE = "https://app.example.edu"
SESSION = "__Host-saml2_session"
BROWSER = "__Host-saml2_login"


STAFF = {
    "recipient": f"{BASE}/staff/saml/acs",
    "audiences": ((f"{BASE}/staff/saml/metadata",),),
}


class App:
    """An application, a browser that talks to it, and the identity provider."""

    def __init__(self, idp, sp_key, clock, *, metadata=None, store=None, hooks=None, **settings):
        self.idp, self.clock = idp, clock
        self.store = store or MemoryStore(clock=lambda: clock().timestamp())
        options = {"keys": (sp_key,), "idp_metadata_xml": metadata or idp.metadata()} | settings
        self.saml = SAML2Client(
            SAML2Settings(base_url=BASE, **options), store=self.store, clock=clock, **(hooks or {})
        )
        self.app = FastAPI()
        self.app.include_router(self.saml.router)
        self._add_routes()
        self.browser = self.new_browser()

    def _add_routes(self):
        saml = self.saml

        @self.app.get("/me")
        async def me(user: Annotated[SAMLUser, Depends(saml.require_user)]):
            return {"name": user.name_id and user.name_id.value}

        @self.app.post("/page")
        @self.app.get("/page")
        async def page(user: Annotated[SAMLUser, Depends(saml.require_login)]):
            return user.get("mail")

        @self.app.get("/files/{path:path}")
        async def files(user: Annotated[SAMLUser, Depends(saml.require_login)]):
            return "ok"

        @self.app.get("/maybe")
        async def maybe(user: Annotated[SAMLUser | None, Depends(saml.optional_user)]):
            return user is not None

        students = saml.require_attribute("eduPersonAffiliation", "student", "faculty")
        staff = saml.require_attribute("eduPersonAffiliation", "staff")
        anyone = saml.require_attribute("eduPersonAffiliation")
        nobody = saml.require_attribute("isMemberOf")
        for name, dependency in {
            "students": students,
            "staff": staff,
            "anyone": anyone,
            "nobody": nobody,
        }.items():
            self.app.get(f"/{name}", dependencies=[Depends(dependency)])(lambda: "ok")

    def new_browser(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(self.app), base_url=BASE)

    async def start(self, path="/saml/login", browser=None) -> str:
        """Start a login and return the request ID the identity provider sees."""
        response = await (browser or self.browser).get(path)
        assert response.status_code == 303, response.text
        query = urlsplit(response.headers["location"]).query
        message = parse_redirect(query.encode(), max_bytes=100_000)
        return etree.fromstring(message.xml).get("ID")

    def spec(self, request_id, **changes) -> AssertionSpec:
        return AssertionSpec(now=self.clock(), in_response_to=request_id, **changes)

    async def finish(self, request_id, browser=None, response=None, **changes) -> httpx.Response:
        acs = self.saml.settings.url("/acs")
        if response is None:
            response = self.idp.response(self.spec(request_id, **changes), destination=acs)
        return await (browser or self.browser).post(acs, data=form(response))

    async def login(self, browser=None, **changes) -> httpx.Response:
        result = await self.finish(await self.start(browser=browser), browser, **changes)
        assert result.status_code == 303, result.text
        return result

    async def signed_in(self, browser=None) -> bool:
        return (await (browser or self.browser).get("/maybe")).json()

    async def idp_logout(self, *, browser=None, relay_state=None, **options) -> httpx.Response:
        xml = self.idp.logout_request(**({"now": self.clock()} | options))
        query = self.idp.redirect_query("SAMLRequest", xml, relay_state=relay_state)
        return await (browser or self.new_browser()).get(f"/saml/slo?{query}")


@pytest.fixture
def make(idp, sp_key, clock):
    return lambda **options: App(idp, sp_key, clock, **options)


@pytest.fixture
def app(make) -> App:
    return make()


def cookies(response: httpx.Response) -> dict[str, str]:
    return {c.partition("=")[0]: c for c in response.headers.get_list("set-cookie")}


class TestLogin:
    async def test_whole_flow(self, app):
        assert (await app.browser.get("/me")).status_code == 401
        started = await app.browser.get("/page?a=1&b=/x")
        assert started.status_code == 303
        location = started.headers["location"]
        assert location == f"{BASE}/saml/login?return_to=/page%3Fa%3D1%26b%3D/x"

        finished = await app.finish(await app.start(location))
        assert finished.status_code == 303
        assert finished.headers["location"] == "/page?a=1&b=/x"
        assert (await app.browser.get("/page?a=1&b=/x")).json() == "albert@example.edu"
        assert (await app.browser.get("/me")).json() == {"name": "albert@example.edu"}

    async def test_cookies(self, app):
        started = await app.browser.get("/saml/login")
        browser = cookies(started)[BROWSER]
        for part in ("HttpOnly", "Secure", "SameSite=none", "Path=/", "Max-Age=900"):
            assert part in browser
        assert "no-store" in started.headers["cache-control"]
        session = cookies(await app.login())[SESSION]
        for part in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age=28800"):
            assert part in session

    async def test_scheme_is_not_case_sensitive(self, idp):
        saml = SAML2Client(
            SAML2Settings(base_url=BASE.replace("https", "HTTPS"), idp_metadata_xml=idp.metadata())
        )
        assert saml.settings.secure_cookies

    async def test_plain_http_works_on_localhost(self, idp, clock):
        settings = SAML2Settings(base_url="http://localhost:8000/", idp_metadata_xml=idp.metadata())
        saml = SAML2Client(settings, clock=clock)
        app = FastAPI()
        app.include_router(saml.router)
        transport = httpx.ASGITransport(app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as browser:
            response = await browser.get("/saml/login")
        assert "saml2_login=" in response.headers["set-cookie"]
        assert "__Host-" not in response.headers["set-cookie"]

    async def test_post_binding(self, make):
        app = make(authn_request_binding="post")
        response = await app.browser.get("/saml/login")
        assert response.status_code == 200
        assert 'name="SAMLRequest"' in response.text
        assert "script-src" in response.headers["content-security-policy"]
        unsigned = make(authn_request_binding="post", keys=())
        assert (await unsigned.browser.get("/saml/login")).status_code == 200

    async def test_post_binding_is_used_if_it_is_the_only_one(self, make, idp):
        app = make(metadata=idp.metadata(sso_bindings=(POST,)))
        assert (await app.browser.get("/saml/login")).status_code == 200

    async def test_unavailable_binding(self, make, idp):
        metadata = idp.metadata(sso_bindings=(REDIRECT,))
        app = make(metadata=metadata, authn_request_binding="post")
        assert (await app.browser.get("/saml/login")).status_code == 503

    async def test_provider_that_insists_on_signatures(self, make, idp):
        metadata = idp.metadata(role_attributes='WantAuthnRequestsSigned="true"')
        assert await make(metadata=metadata).start()
        response = await make(metadata=metadata, keys=()).browser.get("/saml/login")
        assert response.status_code == 503

    @pytest.mark.parametrize("target", ["https://evil.example", "//evil.example", "/\\evil"])
    async def test_open_redirect(self, app, target):
        request = httpx.URL("/saml/login", params={"return_to": target})
        finished = await app.finish(await app.start(str(request)))
        assert finished.headers["location"] == "/"

    async def test_tabs_finish_independently(self, app):
        first = await app.start("/saml/login?return_to=/first")
        second = await app.start("/saml/login?return_to=/second")
        done = await app.finish(second, assertion_id="_2")
        assert done.headers["location"] == "/second"
        assert (await app.finish(first)).headers["location"] == "/first"

    @pytest.mark.parametrize(
        "path",
        [
            "/files/My%20Report.pdf",
            "/files/a%2Fb",
            "/files/50%2525",
            "/files/caf%C3%A9?q=a%26b&r=%2F",
        ],
    )
    async def test_encoded_addresses_survive(self, app, path):
        started = await app.browser.get(path)
        finished = await app.finish(await app.start(started.headers["location"]))
        assert finished.headers["location"] == path
        assert (await app.browser.get(path)).status_code == 200

    @pytest.mark.parametrize("server_adds_prefix", [False, True])
    async def test_application_below_a_path(self, idp, sp_key, clock, server_adds_prefix):
        """Behind a proxy that removes /app, with servers that do and do not add it back."""
        base = f"{BASE}/app"
        saml = SAML2Client(
            SAML2Settings(base_url=base, idp_metadata_xml=idp.metadata(), keys=(sp_key,)),
            clock=clock,
        )
        inner = FastAPI()
        inner.include_router(saml.router)

        @inner.get("/page", dependencies=[Depends(saml.require_login)])
        async def page():
            return "ok"

        async def server(scope, receive, send):
            path = f"/app{scope['path']}" if server_adds_prefix else scope["path"]
            await inner(
                scope | {"root_path": "/app", "path": path, "raw_path": path.encode()},
                receive,
                send,
            )

        transport = httpx.ASGITransport(server)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as browser:
            response = await browser.get("/page?a=1")
            assert response.headers["location"] == (
                f"{base}/saml/login?return_to=/app/page%3Fa%3D1"
            )
            assert (await browser.post("/saml/logout")).headers["location"] == "/app/"

    async def test_server_without_a_raw_path(self, app):
        async def server(scope, receive, send):
            scope.pop("raw_path")
            await app.app(scope, receive, send)

        transport = httpx.ASGITransport(server)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as browser:
            location = (await browser.get("/files/a%20b")).headers["location"]
        assert location.endswith("?return_to=/files/a%2520b")

    async def test_request_says_what_was_configured(self, make):
        app = make(
            force_authn=True,
            authn_contexts=("urn:mfa",),
            name_id_format="urn:format",
            requested_attributes=(RequestedAttribute(name="urn:a"),),
        )
        request = await self.sent_request(app)
        wanted = {
            "Destination": app.idp.sso_url,
            "AssertionConsumerServiceURL": f"{BASE}/saml/acs",
            "ProtocolBinding": POST,
            "ForceAuthn": "true",
            "AttributeConsumingServiceIndex": "0",
        }
        assert wanted.items() <= dict(request.attrib).items()
        assert "IsPassive" not in request.attrib
        assert request.find("saml:Issuer", NS).text == f"{BASE}/saml/metadata"
        assert request.find("samlp:NameIDPolicy", NS).get("Format") == "urn:format"
        contexts = request.find("samlp:RequestedAuthnContext", NS)
        assert contexts.get("Comparison") == "exact"
        assert [context.text for context in contexts] == ["urn:mfa"]

    @pytest.mark.parametrize(
        ("name_id_format", "allow_create"),
        [(None, "true"), (NAMEID_PERSISTENT, "true"), (NAMEID_TRANSIENT, None)],
    )
    async def test_transient_names_are_not_created(self, make, name_id_format, allow_create):
        """Errata E14."""
        app = make(name_id_format=name_id_format)
        location = (await app.browser.get("/saml/login")).headers["location"]
        message = parse_redirect(urlsplit(location).query.encode(), max_bytes=100_000)
        policy = etree.fromstring(message.xml).find("samlp:NameIDPolicy", NS)
        assert policy.get("AllowCreate") == allow_create

    async def test_request_is_minimal_by_default(self, app):
        request = await self.sent_request(app)
        assert not {"ForceAuthn", "IsPassive", "AttributeConsumingServiceIndex"} & set(
            request.attrib
        )
        assert request.find("samlp:RequestedAuthnContext", NS) is None

    async def test_passive_request(self, app):
        @app.app.get("/quiet")
        async def quiet(request: Request):
            return await app.saml.start_login(request, is_passive=True)

        assert (await self.sent_request(app, "/quiet")).get("IsPassive") == "true"

    async def sent_request(self, app, path="/saml/login"):
        query = urlsplit((await app.browser.get(path)).headers["location"]).query
        return etree.fromstring(parse_redirect(query.encode(), max_bytes=100_000).xml)

    async def test_malformed_browser_cookie_is_replaced(self, app):
        app.browser.cookies.set(BROWSER, "short", domain="app.example.edu")
        response = await app.browser.get("/saml/login")
        assert "short" not in cookies(response)[BROWSER]

    async def test_custom_route_with_stricter_options(self, app, idp):
        @app.app.get("/step-up")
        async def step_up(request: Request):
            return await app.saml.start_login(
                request, return_path="/admin", force_authn=True, authn_contexts=("urn:mfa",)
            )

        assert (await app.finish(await app.start("/step-up"))).status_code == 400
        done = await app.finish(await app.start("/step-up"), authn_context="urn:mfa")
        assert done.headers["location"] == "/admin"
        app.clock.advance(minutes=5)
        options = {"authn_context": "urn:mfa", "authn_instant": NOW}
        stale = await app.finish(await app.start("/step-up"), assertion_id="_2", **options)
        assert stale.status_code == 400
        # The same assertion is good enough for a normal login.
        normal = await app.finish(await app.start(), assertion_id="_3", **options)
        assert normal.status_code == 303

    async def test_hook_can_refuse(self, make):
        seen = []

        async def on_login(request, user):
            seen.append((request.url.path, user.get("mail")))
            raise HTTPException(403, "No account")

        app = make(hooks={"on_login": on_login})
        response = await app.finish(await app.start())
        assert (response.status_code, response.json()) == (403, {"detail": "No account"})
        assert seen == [("/saml/acs", "albert@example.edu")]
        assert not await app.signed_in()

    async def test_attribute_authorization(self, app):
        assert (await app.browser.get("/students")).status_code == 401
        await app.login()
        statuses = {
            name: (await app.browser.get(f"/{name}")).status_code
            for name in ("students", "staff", "anyone", "nobody")
        }
        assert statuses == {"students": 200, "staff": 403, "anyone": 200, "nobody": 403}

    async def test_pages_do_not_redirect_unsafe_methods(self, app):
        assert (await app.browser.post("/page")).status_code == 401


class TestAttacksOnLogin:
    async def test_replay(self, app):
        request_id = await app.start()
        response = app.idp.response(app.spec(request_id))
        assert (await app.finish(request_id, response=response)).status_code == 303
        assert (await app.finish(request_id, response=response)).status_code == 400

    async def test_assertion_cannot_be_reused_for_an_unsolicited_login(self, make):
        app = make(allow_unsolicited=True, default_return_path="/home")
        response = app.idp.response(app.spec(None))
        first = await app.finish(None, response=response)
        assert (first.status_code, first.headers["location"]) == (303, "/home")
        assert (await app.finish(None, response=response)).status_code == 400

    async def test_concurrent_copies_create_one_session(self, app):
        request_id = await app.start()
        response = app.idp.response(app.spec(request_id))
        results = await asyncio.gather(
            *(app.finish(request_id, response=response) for _ in range(20))
        )
        assert sorted(r.status_code for r in results) == [303] + [400] * 19

    async def test_losing_a_race_for_the_login(self, make, clock):
        class RacingStore(MemoryStore):
            async def pop(self, key):
                await super().pop(key)
                return await super().pop(key)

        app = make(store=RacingStore(clock=lambda: clock().timestamp()))
        assert (await app.finish(await app.start())).status_code == 400

    async def test_replay_by_a_request_that_stalled(self, make, clock):
        """The formal model found this: the record of the first use expires during the stall."""

        class StallingStore(MemoryStore):
            stall = False

            async def add(self, key, value, ttl):
                if self.stall:
                    clock.advance(minutes=13)
                return await super().add(key, value, ttl)

        store = StallingStore(clock=lambda: clock().timestamp())
        app = make(store=store, allow_unsolicited=True)
        response = app.idp.response(app.spec(None))
        assert (await app.finish(None, response=response)).status_code == 303
        store.stall = True
        assert (await app.finish(None, response=response)).status_code == 400

    async def test_replay_at_a_worker_whose_clock_is_behind(self, make, clock):
        """Unsolicited logins have nothing but the record of the assertion to stop it."""
        app = make(allow_unsolicited=True)
        skew = app.saml.settings.clock_skew
        ends = clock() + timedelta(hours=1)
        spec = app.spec(None, confirmation_expires=ends, not_on_or_after=ends)
        data = form(app.idp.response(spec))
        app.saml._clock = lambda: clock() + skew
        assert (await app.browser.post("/saml/acs", data=data)).status_code == 303
        app.saml._clock = lambda: clock() - skew
        for _ in range(14):
            assert (await app.browser.post("/saml/acs", data=data)).status_code == 400
            clock.advance(minutes=1)

    async def test_login_csrf(self, app):
        """The attacker completes their own login in the victim's browser."""
        victim = app.new_browser()
        attack = await app.start()
        assert (await app.finish(attack, browser=victim)).status_code == 400
        await app.start(browser=victim)
        assert (await app.finish(attack, browser=victim)).status_code == 400
        # The failed attempts must not have used up the login.
        assert (await app.finish(attack)).status_code == 303

    async def test_forgery_does_not_use_up_the_login(self, app, other_key):
        request_id = await app.start()
        bad = app.idp.response(app.spec(request_id), key=other_key)
        assert (await app.finish(request_id, response=bad)).status_code == 400
        assert (await app.finish(request_id)).status_code == 303

    async def test_unsolicited_is_off_by_default(self, app):
        assert (await app.finish(None)).status_code == 400

    async def test_unsolicited_logins_must_meet_the_required_context(self, make):
        app = make(allow_unsolicited=True, authn_contexts=("urn:mfa",))
        assert (await app.finish(None)).status_code == 400
        assert (await app.finish(None, authn_context="urn:mfa")).status_code == 303

    async def test_flood_of_logins_does_not_affect_anything_else(self, make, clock):
        app = make(store=MemoryStore(max_entries=20, clock=lambda: clock().timestamp()))
        await app.login()
        stranger = app.new_browser()
        statuses = [(await stranger.get("/saml/login")).status_code for _ in range(30)]
        assert statuses == [303] * 20 + [503] * 10
        assert await app.signed_in()
        assert (await app.idp_logout()).status_code == 303
        assert not await app.signed_in()

    async def test_unknown_request(self, app):
        assert (await app.finish("_made-up")).status_code == 400

    async def test_login_attempt_expires(self, app):
        request_id = await app.start()
        app.clock.advance(minutes=15)
        assert (await app.finish(request_id)).status_code == 400

    async def test_response_from_another_provider(self, make, idp, clock, sp_key):
        """Two clients share a store. A login started at one must not finish at the other."""
        store = MemoryStore()
        first = make(store=store)
        second = make(store=store, prefix="/other", cookie_name="saml2")
        request_id = await first.start()
        second.browser.cookies = first.browser.cookies
        spec = first.spec(
            request_id,
            recipient=f"{BASE}/other/acs",
            audiences=((f"{BASE}/other/metadata",),),
        )
        response = idp.response(spec, destination=f"{BASE}/other/acs")
        result = await second.browser.post("/other/acs", data=form(response))
        assert result.status_code == 400

    @pytest.mark.parametrize("name", ["get", "set"])
    async def test_store_outage(self, make, name, caplog):
        app = make(hooks={"on_error": None})
        await app.login()

        async def fail(*_, **__):
            msg = "connection to 10.0.0.7 refused"
            raise StoreError(msg)

        setattr(app.store, name, fail)
        response = await app.browser.get("/maybe" if name == "get" else "/saml/login")
        assert response.status_code == 503
        assert "10.0.0.7" not in response.text
        assert "10.0.0.7" in caplog.text

    async def test_long_errors_are_cut_in_the_log(self, app, caplog):
        headers = {"content-type": "x" * 50_000}
        await app.browser.post("/saml/acs", content=b"", headers=headers)
        assert len(caplog.records[-1].getMessage()) < 1500

    async def test_error_details_stay_in_the_log(self, app, caplog):
        with caplog.at_level(logging.WARNING):
            response = await app.finish(await app.start(), issuer="https://evil&#10;.example")
        assert response.json() == {"detail": "The message was not accepted. Try signing in again."}
        assert "evil" in caplog.text
        assert "\n.example" not in caplog.text

    async def test_provider_failure(self, app):
        request_id = await app.start()
        status = '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/>'
        response = app.idp.response(app.spec(request_id), status=status, body="", signed="none")
        result = await app.finish(request_id, response=response)
        assert result.status_code == 403

    async def test_error_hook(self, make):
        async def on_error(request, exc):
            return JSONResponse({"kind": type(exc).__name__}, status_code=418)

        app = make(hooks={"on_error": on_error})
        response = await app.finish("_made-up")
        assert (response.status_code, response.json()) == (418, {"kind": "ReplayError"})

        @app.app.get("/custom")
        async def custom(request: Request):
            return await app.saml.start_login(request)

        app.saml._metadata = Unavailable()
        for path in ("/saml/login", "/custom"):
            response = await app.browser.get(path)
            assert (response.status_code, response.json()) == (418, {"kind": "MetadataError"})

    @pytest.mark.parametrize(
        ("content", "content_type"),
        [
            (b"{}", "application/json"),
            (b"", ""),
            (b"SAMLResponse=" + b"A" * 1_000_000, "application/x-www-form-urlencoded"),
            (b"SAMLRequest=AAAA", "application/x-www-form-urlencoded"),
            (b"SAMLResponse=AAAA", "application/x-www-form-urlencoded"),
        ],
    )
    async def test_unusable_bodies(self, app, content, content_type):
        headers = {"content-type": content_type}
        response = await app.browser.post("/saml/acs", content=content, headers=headers)
        assert response.status_code == 400


class TestSession:
    async def test_expires(self, make):
        app = make(session_lifetime=timedelta(hours=1))
        await app.login()
        app.clock.advance(minutes=59)
        assert await app.signed_in()
        app.clock.advance(minutes=1)
        assert not await app.signed_in()

    async def test_provider_that_never_ends_it(self, app):
        """.NET writes the last day it can represent, and nothing can be added to that."""
        never = datetime.max.replace(tzinfo=UTC)
        await app.login(
            session_not_on_or_after=never, not_on_or_after=never, confirmation_expires=never
        )
        assert await app.signed_in()

    async def test_provider_can_shorten_it(self, app):
        ends = app.clock() + timedelta(minutes=10)
        await app.login(session_not_on_or_after=ends)
        app.clock.advance(minutes=10)
        assert await app.signed_in()
        app.clock.advance(minutes=1)
        assert not await app.signed_in()

    @pytest.mark.parametrize(("delay", "status"), [(200, 303), (400, 400)])
    async def test_slow_hook_does_not_lengthen_it(self, make, clock, delay, status):
        async def on_login(request, user):
            clock.advance(seconds=delay)

        app = make(hooks={"on_login": on_login})
        end = clock() + timedelta(minutes=5)
        request_id = await app.start()
        assert (await app.finish(request_id, session_not_on_or_after=end)).status_code == status
        clock.now = end + app.saml.settings.clock_skew
        assert not await app.signed_in()

    async def test_ends_when_the_application_changes_providers(self, make, idp):
        old = make()
        await old.login()
        successor = replace(idp, entity_id="https://new-idp.example.edu")
        new = make(store=old.store, metadata=successor.metadata())
        new.browser.cookies = old.browser.cookies
        assert await old.signed_in()
        assert not await new.signed_in()

    async def test_every_login_gets_a_new_token(self, app):
        first = cookies(await app.login())[SESSION]
        second = cookies(await app.login(assertion_id="_2"))[SESSION]
        assert first != second

    async def test_store_holds_neither_tokens_nor_names_in_keys(self, app):
        await app.login()
        token = app.browser.cookies[SESSION]
        keys = [key for kind in app.store._kinds.values() for key in kind]
        assert keys
        assert not any(token in key or "albert" in key for key in keys)

    async def test_signing_in_again_replaces_it(self, app):
        await app.login()
        old = app.browser.cookies[SESSION]
        # Browsers send the session cookie when the login starts, and not with the response.
        request_id = await app.start()
        app.browser.cookies.delete(SESSION)
        await app.finish(request_id, assertion_id="_2")
        assert await app.signed_in()
        app.browser.cookies.set(SESSION, old, domain="app.example.edu")
        assert not await app.signed_in()

    async def test_unreadable_session_means_signed_out(self, app):
        await app.login()
        for key in app.store._kinds["session"]:
            await app.store.set(key, json.dumps({"old": 1}).encode(), 100)
        assert not await app.signed_in()


class TestLogout:
    async def answer(self, app, started, **status) -> httpx.Response:
        """Let the provider answer a logout that the application started."""
        query = urlsplit(started.headers["location"]).query
        request = etree.fromstring(parse_redirect(query.encode(), max_bytes=100_000).xml)
        answer = app.idp.logout_response(
            now=app.clock(), in_response_to=request.get("ID"), **status
        )
        return await app.browser.get(f"/saml/slo?{app.idp.redirect_query('SAMLResponse', answer)}")

    async def test_started_here(self, app, sp_key):
        await app.login(name_id_attributes='SPProvidedID="ours"')
        token = app.browser.cookies[SESSION]
        response = await app.browser.post("/saml/logout")
        assert response.status_code == 303
        query = urlsplit(response.headers["location"]).query
        message = parse_redirect(query.encode(), max_bytes=100_000)
        assert message.verify_detached([sp_key.certificate])
        request = etree.fromstring(message.xml)
        assert request.find("saml:NameID", NS).text == "albert@example.edu"
        assert request.find("saml:NameID", NS).get("SPProvidedID") == "ours"
        assert request.find("samlp:SessionIndex", NS).text == "session-1"
        assert request.find("saml:Issuer", NS).text == f"{BASE}/saml/metadata"
        assert request.get("Destination") == app.idp.slo_url
        assert parse_datetime(request.get("NotOnOrAfter")) > app.clock()
        # Browsers ignore a __Host- cookie, even its deletion, without these attributes.
        deleted = cookies(response)[SESSION]
        assert all(part in deleted for part in ("Max-Age=0", "Path=/", "Secure"))
        assert not await app.signed_in()
        app.browser.cookies.set(SESSION, token, domain="app.example.edu")
        assert not await app.signed_in(), "the old token must be dead on the server too"

        answer = app.idp.logout_response(now=app.clock(), in_response_to=request.get("ID"))
        url = f"/saml/slo?{app.idp.redirect_query('SAMLResponse', answer)}"
        done = await app.browser.get(url)
        assert (done.status_code, done.headers["location"]) == (303, "/")
        assert (await app.browser.get(url)).status_code == 400

    async def test_provider_whose_clock_is_ahead(self, app):
        other = app.new_browser()
        await app.login()
        app.clock.advance(seconds=30)
        await app.login(browser=other, assertion_id="_2")
        app.clock.advance(seconds=-20)
        await self.answer(app, await app.browser.post("/saml/logout"))
        assert not await app.signed_in(other)

    async def test_state_from_the_previous_version(self, app):
        """Logins and logouts that are in progress during an update have to finish."""
        request_id = await app.start()
        [login] = app.store._kinds["login"].items()
        old = json.loads(login[1][0])
        del old["previous_session"]
        await app.store.set(login[0], json.dumps(old).encode(), 900)
        assert (await app.finish(request_id)).status_code == 303

        started = await app.browser.post("/saml/logout")
        [key] = app.store._kinds["logout"]
        await app.store.set(key, b"1", 300)
        assert (await self.answer(app, started)).status_code == 303

    async def test_signing_in_again_right_away(self, app):
        """Without an index, the new session could not be told apart from the one that ended."""
        await app.login(session_index=None)
        await self.answer(app, await app.browser.post("/saml/logout"))
        await app.login(session_index=None, assertion_id="_2")
        assert await app.signed_in()

    async def test_incomplete_logout_is_logged(self, app, caplog):
        await app.login()
        started = await app.browser.post("/saml/logout")
        assert (await self.answer(app, started, status="urn:partial")).status_code == 303
        assert "urn:partial" in caplog.text

    async def test_post_only_provider(self, make, idp):
        slo = f'<md:SingleLogoutService Binding="{POST}" Location="{idp.slo_url}"/>'
        app = make(metadata=idp.metadata(slo=slo))
        await app.login()
        response = await app.browser.post("/saml/logout")
        assert response.status_code == 200
        assert 'name="SAMLRequest"' in response.text

    @pytest.mark.parametrize("case", ["no session", "no endpoint", "no name", "no key"])
    async def test_local_only(self, make, idp, case):
        options = {
            "no endpoint": {"metadata": idp.metadata(slo=" ")},
            "no key": {"keys": ()},
        }.get(case, {})
        app = make(**options)
        if case != "no session":
            await app.login(**({"name_id": None} if case == "no name" else {}))
            assert await app.signed_in()
        response = await app.browser.post("/saml/logout")
        assert (response.status_code, response.headers["location"]) == (303, "/")
        assert not await app.signed_in()

    async def test_works_while_metadata_is_unavailable(self, app):
        await app.login()
        app.saml._metadata = Unavailable()
        assert (await app.browser.post("/saml/logout")).headers["location"] == "/"
        assert not await app.signed_in()

    async def test_store_failure_is_reported(self, make, clock):
        app = make()
        await app.login()
        app.store._max_entries = 0
        assert (await app.browser.get("/saml/login")).status_code == 503
        assert (await app.browser.post("/saml/logout")).status_code == 503
        assert not await app.signed_in()

    async def test_other_sites_cannot_sign_out(self, app):
        """The browser holds the cookie back, so the request looks like this one."""
        response = await app.new_browser().post("/saml/logout")
        assert "set-cookie" not in response.headers

    @pytest.mark.parametrize(
        ("status", "ended"),
        [
            ({}, True),
            # Core 3.7.3.2: another application failed, but the provider's session is over.
            ({"detail": "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"}, True),
            ({"status": "urn:oasis:names:tc:SAML:2.0:status:Responder"}, False),
        ],
        ids=["complete", "partial", "failed"],
    )
    async def test_nothing_from_the_ended_session_goes_on(self, app, status, ended):
        """Two of our sessions, and one assertion on its way, came from the provider's session."""
        other, late = app.new_browser(), app.new_browser()
        await app.login()
        await app.login(browser=other, assertion_id="_2")
        request_id = await app.start(browser=late)
        response = app.idp.response(app.spec(request_id, assertion_id="_3"))
        unrelated = app.new_browser()
        await app.login(browser=unrelated, session_index="session-2", assertion_id="_4")

        await self.answer(app, await app.browser.post("/saml/logout"), **status)
        assert await app.signed_in(other) is not ended
        assert (await app.finish(request_id, late, response)).status_code == (400 if ended else 303)
        assert await app.signed_in(unrelated)

    async def test_get_does_not_log_out(self, app):
        assert (await app.browser.get("/saml/logout")).status_code == 405


class TestProviderKeyChange:
    @pytest.fixture
    async def changed(self, idp, sp_key, clock, other_key):
        """An application whose cached metadata still has the provider's previous key."""
        served = [idp]
        transport = httpx.MockTransport(lambda _: httpx.Response(200, text=served[0].metadata()))
        client = httpx.AsyncClient(transport=transport)
        source = RemoteMetadata("https://idp.example.edu/metadata", clock=clock, http_client=client)
        app = App(idp, sp_key, clock, hooks={"metadata_source": source})
        await app.login()
        app.idp = served[0] = replace(idp, key=other_key)
        clock.advance(minutes=1)
        return app

    async def test_login(self, changed):
        await changed.login(assertion_id="_2")

    async def test_logout(self, changed):
        assert (await changed.idp_logout()).status_code == 303
        assert not await changed.signed_in()

    async def test_provider_that_changed_its_name(self, changed):
        """The login was started with the old one."""
        request_id = await changed.start()
        changed.idp = replace(changed.idp, entity_id="https://other.example.edu")
        after = parse_idp_metadata(changed.idp.metadata().encode())
        changed.saml._metadata = Renamed(changed.saml._metadata, after)
        result = await changed.finish(request_id, issuer=changed.idp.entity_id)
        assert result.status_code == 400

    async def test_forgery_still_fails(self, changed):
        stranger = KeyPair.generate("stranger", bits=2048)
        request_id = await changed.start()
        bad = changed.idp.response(changed.spec(request_id), key=stranger)
        assert (await changed.finish(request_id, response=bad)).status_code == 400


class Renamed:
    """A source that turns to another provider once the keys fail."""

    def __init__(self, before, after) -> None:
        self.before, self.after = before, after

    async def get(self, *, keys_failed=False):
        return self.after if keys_failed else await self.before.get()


class Unavailable:
    async def get(self, *, keys_failed=False):
        msg = "down"
        raise MetadataError(msg)


class TestLogoutFromProvider:
    async def test_ends_the_session_and_answers(self, app, sp_key):
        await app.login()
        response = await app.idp_logout(relay_state="state & more")
        assert response.status_code == 303
        location = urlsplit(response.headers["location"])
        assert location.geturl().startswith(app.idp.slo_url)
        assert parse_qs(location.query)["RelayState"] == ["state & more"]
        answer = parse_redirect(location.query.encode(), max_bytes=100_000)
        assert answer.verify_detached([sp_key.certificate])
        root = etree.fromstring(answer.xml)
        assert root.get("InResponseTo") == "_logout"
        assert root.get("Destination") == app.idp.slo_url
        assert root.find("saml:Issuer", NS).text == f"{BASE}/saml/metadata"
        assert not await app.signed_in()

    async def test_answer_goes_to_the_response_location(self, make, idp):
        slo = (
            f'<md:SingleLogoutService Binding="{REDIRECT}" Location="{idp.slo_url}" '
            'ResponseLocation="https://idp.example.edu/done"/>'
        )
        app = make(metadata=idp.metadata(slo=slo))
        response = await app.idp_logout()
        assert response.headers["location"].startswith("https://idp.example.edu/done?")

    async def test_by_post(self, app, idp):
        await app.login()
        request = sign(etree.fromstring(idp.logout_request(now=app.clock())), idp.key)
        data = form(request, "SAMLRequest") | {"RelayState": "state"}
        response = await app.browser.post("/saml/slo", data=data)
        assert 'name="SAMLResponse"' in response.text
        assert 'name="RelayState" value="state"' in response.text
        assert "Max-Age=0" in cookies(response)[SESSION]
        assert not await app.signed_in()

    async def test_provider_without_an_endpoint(self, make, idp):
        app = make(metadata=idp.metadata(slo=" "))
        await app.login()
        assert (await app.idp_logout()).headers["location"] == "/"
        assert not await app.signed_in()

    async def test_session_stays_ended_for_as_long_as_it_could_have_lasted(self, app):
        """The session is still in the store, so the record of the logout has to outlive it."""
        await app.login()
        await app.idp_logout()
        for _ in range(8):
            assert not await app.signed_in()
            app.clock.advance(minutes=59, seconds=59)
        assert not await app.signed_in()

    async def test_other_browsers_keep_their_cookie(self, app):
        await app.login()
        response = await app.idp_logout(browser=app.browser, name_id="someone@example.edu")
        assert "set-cookie" not in response.headers
        assert await app.signed_in()

    async def test_session_without_an_index_ends_with_any_logout(self, app):
        await app.login(session_index=None)
        await app.idp_logout(session_indexes=("whatever",))
        assert not await app.signed_in()

    async def test_only_the_named_session_ends(self, app):
        other = app.new_browser()
        await app.login()
        await app.login(browser=other, session_index="session-2", assertion_id="_2")
        await app.idp_logout(session_indexes=("session-2",))
        assert await app.signed_in()
        assert not await app.signed_in(other)

    async def test_all_sessions_end_without_an_index(self, app):
        other = app.new_browser()
        await app.login()
        await app.login(browser=other, session_index=None, assertion_id="_2")
        await app.idp_logout(session_indexes=())
        assert not await app.signed_in()
        assert not await app.signed_in(other)

    async def test_other_users_are_not_affected(self, app):
        await app.login()
        await app.idp_logout(name_id="someone@example.edu", session_indexes=())
        assert await app.signed_in()

    async def test_later_logins_are_not_affected(self, app):
        await app.idp_logout(session_indexes=())
        app.clock.advance(seconds=1)
        await app.login()
        assert await app.signed_in()

    async def test_assertion_that_arrives_after_the_logout(self, app):
        """Core 3.7.3.1 requires refusing it."""
        request_id = await app.start()
        late = app.idp.response(app.spec(request_id))
        app.clock.advance(seconds=5)
        await app.idp_logout()
        assert (await app.finish(request_id, response=late)).status_code == 400

    async def test_an_older_logout_does_not_undo_a_newer_one(self, app):
        early = app.clock()
        app.clock.advance(seconds=10)
        await app.login()
        app.clock.advance(seconds=10)
        await app.idp_logout()
        assert not await app.signed_in()
        await app.idp_logout(now=early, request_id="_early")
        assert not await app.signed_in()

    async def test_forgeries(self, app, other_key):
        await app.login()
        xml = app.idp.logout_request(now=app.clock())
        unsigned = app.idp.redirect_query("SAMLRequest", xml, signed=False)
        untrusted = app.idp.redirect_query("SAMLRequest", xml, key=other_key)
        for query in (unsigned, untrusted):
            assert (await app.new_browser().get(f"/saml/slo?{query}")).status_code == 400
        assert await app.signed_in()

    @pytest.mark.parametrize(
        "options",
        [
            {"destination": "https://other.example/slo"},
            {"issuer": "https://evil.example"},
            {"now": NOW - timedelta(minutes=11)},
            {"expires": NOW - timedelta(minutes=1)},
            {"subject": ""},
        ],
    )
    async def test_invalid_requests(self, app, options):
        await app.login()
        assert (await app.idp_logout(**options)).status_code == 400
        assert await app.signed_in()

    async def test_without_a_key(self, make):
        app = make(keys=())
        assert (await app.idp_logout()).status_code == 503


class TestSeveralProviders:
    @pytest.fixture
    def staff_and_partners(self, idp, sp_key, clock):
        """Two clients with different providers in one application, sharing a store."""
        app = App(idp, sp_key, clock, prefix="/staff/saml")
        partner_idp = replace(idp, entity_id="https://partner.example.com")
        partner = App(partner_idp, sp_key, clock, store=app.store, prefix="/partner/saml")
        app.app.include_router(partner.saml.router)

        @app.app.get("/partner")
        async def partners(user: Annotated[SAMLUser, Depends(partner.saml.require_user)]):
            return user.idp_entity_id

        app.partner = partner
        return app

    async def sign_in_as_partner(self, app) -> str:
        """Sign in with the partner's provider and return the session token."""
        request_id = await app.start("/partner/saml/login")
        urls = {
            "recipient": f"{BASE}/partner/saml/acs",
            "audiences": ((f"{BASE}/partner/saml/metadata",),),
            "issuer": app.partner.idp.entity_id,
        }
        response = app.partner.idp.response(
            app.spec(request_id, **urls), destination=f"{BASE}/partner/saml/acs"
        )
        result = await app.browser.post("/partner/saml/acs", data=form(response))
        assert result.status_code == 303
        assert (await app.browser.get("/partner")).json() == app.partner.idp.entity_id
        return app.browser.cookies["__Host-saml2_partner_saml_session"]

    async def test_sessions_are_not_interchangeable(self, staff_and_partners):
        app = staff_and_partners
        token = await self.sign_in_as_partner(app)
        assert (await app.browser.get("/me")).status_code == 401
        app.browser.cookies.set("__Host-saml2_staff_saml_session", token, domain="app.example.edu")
        assert (await app.browser.get("/me")).status_code == 401

    async def test_same_identifiers_at_both_providers(self, staff_and_partners):
        """Assertion IDs and names are only unique within one provider."""
        app = staff_and_partners
        await app.finish(await app.start("/staff/saml/login"), **STAFF)
        await self.sign_in_as_partner(app)
        xml = app.partner.idp.logout_request(
            now=app.clock(), destination=f"{BASE}/partner/saml/slo", session_indexes=()
        )
        query = app.partner.idp.redirect_query("SAMLRequest", xml)
        assert (await app.browser.get(f"/partner/saml/slo?{query}")).status_code == 303
        assert (await app.browser.get("/partner")).status_code == 401
        assert (await app.browser.get("/me")).status_code == 200

    async def test_short_sessions_do_not_shorten_a_logout_elsewhere(self, idp, sp_key, clock):
        """Both clients use the same provider and store, and record the same logout."""
        long = App(idp, sp_key, clock)
        short = App(
            idp,
            sp_key,
            clock,
            store=long.store,
            prefix="/short/saml",
            session_lifetime=timedelta(minutes=5),
        )
        await long.login()
        await long.idp_logout()
        clock.advance(seconds=1)
        xml = idp.logout_request(now=clock(), destination=f"{BASE}/short/saml/slo")
        query = idp.redirect_query("SAMLRequest", xml)
        assert (await short.browser.get(f"/short/saml/slo?{query}")).status_code == 303
        clock.advance(hours=1)
        assert not await long.signed_in()

    def test_similar_prefixes_get_their_own_cookies(self):
        names = {
            SAML2Settings(base_url=BASE, prefix=prefix, idp_metadata_xml="x").effective_cookie_name
            for prefix in ("/campus/a", "/campus-a", "/campus_a")
        }
        assert len(names) == 3

    def test_openapi_tells_them_apart(self, staff_and_partners):
        schema = staff_and_partners.app.openapi()
        assert set(schema["components"]["securitySchemes"]) == {
            "saml2_staff_saml_session",
            "saml2_partner_saml_session",
        }
        security = {path: schema["paths"][path]["get"]["security"] for path in ("/me", "/partner")}
        assert security == {
            "/me": [{"saml2_staff_saml_session": []}],
            "/partner": [{"saml2_partner_saml_session": []}],
        }


def test_openapi_describes_the_cookie(app):
    schema = app.app.openapi()
    assert schema["components"]["securitySchemes"]["saml2_session"]["name"] == SESSION
    assert schema["paths"]["/me"]["get"]["security"] == [{"saml2_session": []}]
    assert "303" in schema["paths"]["/saml/login"]["get"]["responses"]
    assert "/saml/acs" not in schema["paths"]


async def test_metadata_endpoint(make, sp_key):
    app = make(
        sign_metadata=True,
        requested_attributes=(RequestedAttribute(name="urn:oid:0.9.2342.19200300.100.1.3"),),
    )
    response = await app.browser.get("/saml/metadata")
    assert response.headers["content-type"] == "application/samlmetadata+xml"
    root = etree.fromstring(response.content)
    assert root.get("entityID") == f"{BASE}/saml/metadata"
    assert root.get("cacheDuration") == "P1D"
    assert root.find("ds:Signature", NS) is not None
    role = root.find("md:SPSSODescriptor", NS)
    assert role.get("AuthnRequestsSigned") == role.get("WantAssertionsSigned") == "true"
    [consumer] = role.findall("md:AssertionConsumerService", NS)
    assert (consumer.get("Binding"), consumer.get("Location")) == (POST, f"{BASE}/saml/acs")
    logout = role.findall("md:SingleLogoutService", NS)
    assert {service.get("Binding"): service.get("Location") for service in logout} == {
        REDIRECT: f"{BASE}/saml/slo",
        POST: f"{BASE}/saml/slo",
        SOAP: f"{BASE}/saml/slo/soap",
    }
    assert await app.start()


async def test_custom_metadata_source(idp, clock):
    metadata = parse_idp_metadata(idp.metadata().encode())

    class Source:
        async def get(self, *, keys_failed=False):
            return metadata

    settings = SAML2Settings(base_url=BASE, idp_metadata_url="https://unused.example")
    saml = SAML2Client(settings, metadata_source=Source(), clock=clock)
    app = FastAPI()
    app.include_router(saml.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=BASE) as browser:
        assert (await browser.get("/saml/login")).status_code == 303


async def test_metadata_from_a_url(idp, clock):
    transport = httpx.MockTransport(lambda _: httpx.Response(200, text=idp.metadata()))
    settings = SAML2Settings(base_url=BASE, idp_metadata_url="https://idp.example.edu/metadata")
    saml = SAML2Client(settings, http_client=httpx.AsyncClient(transport=transport), clock=clock)
    app = FastAPI()
    app.include_router(saml.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=BASE) as browser:
        response = await browser.get("/saml/login")
    assert response.headers["location"].startswith(idp.sso_url)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"base_url": "http://app.example.edu"}, "must use https"),
        ({"base_url": "https://"}, "must use https"),
        ({"base_url": "https://app.example.edu?x=1"}, "must not contain"),
        ({"base_url": "https://user@app.example.edu"}, "must not contain"),
        ({"prefix": "saml"}, "must look like"),
        ({"prefix": "/saml/"}, "must look like"),
        ({"prefix": "/{x}"}, "must look like"),
        ({"default_return_path": "https://evil.example"}, "path on this site"),
        ({"post_logout_path": "//evil.example"}, "path on this site"),
        ({"idp_metadata_url": "https://a", "idp_metadata_xml": "<x/>"}, "exactly one"),
        ({"idp_metadata_url": None}, "exactly one"),
        ({"idp_metadata_url": "http://idp.example.edu"}, "must use https"),
        ({"entity_id": "x" * 1025}, "must not exceed"),
        ({"prefix": "/" + "x" * 1024}, "must not exceed"),
        ({"sign_authn_requests": True}, "at least one key"),
        ({"sign_metadata": True}, "at least one key"),
        ({"response_binding": "artifact"}, "at least one key"),
        ({"require_encrypted_assertions": True}, "RSA key"),
        ({"force_authn": True, "allow_unsolicited": True}, "cannot be combined"),
        ({"cookie_name": "a b"}, "pattern"),
        ({"unknown": 1}, "Extra inputs"),
    ],
)
def test_settings_are_checked(changes, error):
    valid = {"base_url": BASE, "idp_metadata_url": "https://idp.example.edu/metadata"}
    SAML2Settings(**valid)
    with pytest.raises(ValueError, match=error):
        SAML2Settings(**(valid | changes))


def test_private_key_is_not_in_the_repr(sp_key: KeyPair):
    settings = SAML2Settings(base_url=BASE, idp_metadata_url="https://i", keys=(sp_key,))
    assert "private" not in repr(settings).lower()
