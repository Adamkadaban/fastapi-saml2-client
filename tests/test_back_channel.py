"""Messages that travel between the servers: artifacts and logout over SOAP."""

import base64
import hashlib
from dataclasses import dataclass, field, replace
from datetime import timedelta
from urllib.parse import urlencode

import httpx
import pytest
import xmlsec
from conftest import NOW
from cryptography.hazmat.primitives.serialization import Encoding
from idp import (
    ARTIFACT,
    NS,
    SOAP,
    SUCCESS,
    XMLNS,
    form,
    sign,
    stamp,
)
from lxml import etree
from test_client import BASE, App

from fastapi_saml2_client import soap
from fastapi_saml2_client.bindings import parse_artifact
from fastapi_saml2_client.errors import MalformedMessageError, ValidationError
from fastapi_saml2_client.metadata import parse_idp_metadata

ENVELOPE = "http://schemas.xmlsoap.org/soap/envelope/"
RESOLVER = "https://idp.example.edu/resolve"
SERVICE = f'<md:ArtifactResolutionService Binding="{SOAP}" Location="{RESOLVER}" index="7"/>'


def envelope(body: str, header: str = "") -> bytes:
    return (
        f'<s:Envelope xmlns:s="{ENVELOPE}">{header}<s:Body>{body}</s:Body></s:Envelope>'
    ).encode()


def artifact(entity_id="https://idp.example.edu", index=7, handle=b"h" * 20) -> str:
    source = hashlib.sha1(entity_id.encode(), usedforsecurity=False).digest()
    return base64.b64encode(b"\0\x04" + index.to_bytes(2, "big") + source + handle).decode()


@dataclass
class Resolver:
    """The provider's artifact resolution service, with an answer for each request."""

    app: App = None
    response: etree._Element | None = None
    signed: bool = False
    changes: dict = field(default_factory=dict)
    requests: list = field(default_factory=list)
    raw: httpx.Response | None = None
    delay: object = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay is not None:
            delay, self.delay = self.delay, None
            return delay(self, request)
        if self.raw is not None:
            return self.raw
        resolve = etree.fromstring(request.content).find(f"{{{ENVELOPE}}}Body")[0]
        values = {
            "InResponseTo": resolve.get("ID"),
            "issuer": self.app.idp.entity_id,
            "status": SUCCESS,
            "issued": self.app.clock(),
        } | self.changes
        issuer = f"<saml:Issuer>{values['issuer']}</saml:Issuer>" if values["issuer"] else ""
        root = etree.fromstring(
            f'<samlp:ArtifactResponse {XMLNS} ID="_ar" Version="2.0" '
            f'IssueInstant="{stamp(values["issued"])}" InResponseTo="{values["InResponseTo"]}">'
            f"{issuer}<samlp:Status>"
            f'<samlp:StatusCode Value="{values["status"]}"/></samlp:Status>'
            "</samlp:ArtifactResponse>"
        )
        if self.response is not None:
            root.append(self.response)
        if self.signed:
            root = sign(root, self.app.idp.key)
        return httpx.Response(200, content=envelope(etree.tostring(root).decode()))


@pytest.fixture
def make(idp, sp_key, clock):
    def create(**settings):
        resolver = Resolver()
        client = httpx.AsyncClient(transport=httpx.MockTransport(resolver))
        metadata = {"metadata": idp.metadata(artifact=SERVICE)}
        options = metadata | {"response_binding": "artifact"} | settings
        app = App(
            idp,
            sp_key,
            clock,
            hooks={"http_client": client},
            **options,
        )
        resolver.app = app
        app.resolver = resolver
        return app

    return create


@pytest.fixture
def app(make):
    return make()


async def deliver(app, relay_state, *, browser=None, value=None, method="GET"):
    fields = {"SAMLart": value or artifact()}
    if relay_state is not None:
        fields["RelayState"] = relay_state
    browser = browser or app.browser
    if method == "GET":
        return await browser.get("/saml/acs", params=fields)
    return await browser.post("/saml/acs", data=fields)


async def log_in(app, *, method="GET", signed="assertion", destination=None, **changes):
    request_id = await app.start()
    app.resolver.response = app.idp.response(
        app.spec(request_id, **changes), signed=signed, destination=destination
    )
    return await deliver(app, request_id, method=method)


class TestArtifact:
    @pytest.mark.parametrize("method", ["GET", "POST"])
    async def test_login(self, app, sp_key, method):
        response = await log_in(app, method=method)
        assert (response.status_code, response.headers["location"]) == (303, "/")
        assert await app.signed_in()

        [request] = app.resolver.requests
        assert (request.method, str(request.url)) == ("POST", RESOLVER)
        assert request.headers["content-type"].startswith("text/xml")
        resolve = etree.fromstring(soap.unwrap(request.content, max_bytes=100_000))
        assert resolve.find("samlp:Artifact", NS).text == artifact()
        assert resolve.find("saml:Issuer", NS).text == f"{BASE}/saml/metadata"
        assert resolve.get("Destination") == RESOLVER
        context = xmlsec.SignatureContext()
        pem = sp_key.certificate.public_bytes(Encoding.PEM)
        context.key = xmlsec.Key.from_memory(pem, xmlsec.KeyFormat.CERT_PEM)
        context.register_id(resolve, "ID")
        context.verify(resolve.find("ds:Signature", NS))

    async def test_request_asks_for_it(self, app):
        response = await app.browser.get("/saml/login")
        location = httpx.URL(response.headers["location"])
        assert location.params["RelayState"].startswith("_")
        metadata = etree.fromstring(app.saml.metadata())
        consumers = metadata.findall(".//md:AssertionConsumerService", NS)
        assert (consumers[0].get("Binding"), consumers[0].get("isDefault")) == (ARTIFACT, "true")
        assert len(consumers) == 2

    async def test_providers_may_still_use_post(self, app):
        assert (await app.finish(await app.start())).status_code == 303

    async def test_only_artifacts_may_come_in_a_url(self, app):
        request_id = await app.start()
        fields = form(app.idp.response(app.spec(request_id)))
        assert (await app.browser.get("/saml/acs", params=fields)).status_code == 400
        assert (await app.browser.post("/saml/acs", data=fields)).status_code == 303

    async def test_each_login_resolves_one_artifact(self, app):
        """Artifacts are easy to make up, so one login must not buy unlimited requests."""
        request_id = await app.start()
        values = [artifact(handle=bytes([n]) * 20) for n in range(10)]
        for value in (*values, *values):
            assert (await deliver(app, request_id, value=value)).status_code == 400
        assert len(app.resolver.requests) == 1

    async def test_without_any_clock_skew(self, make, clock):
        """The answer is newer than the request, which must not look like the future."""
        app = make(clock_skew=timedelta(0))
        respond = app.resolver.__class__.__call__

        def slow(resolver, request):
            clock.advance(seconds=1)
            return respond(resolver, request)

        app.resolver.delay = slow
        assert (await log_in(app)).status_code == 303

    async def test_nothing_is_sent_for_a_login_from_elsewhere(self, app):
        """Otherwise, anyone could make this server send requests to the provider."""
        request_id = await app.start()
        for relay_state, browser in (
            (None, None),
            ("_made-up", None),
            (request_id, app.new_browser()),
        ):
            result = await deliver(app, relay_state, browser=browser)
            assert result.status_code == 400
        assert app.resolver.requests == []

    @pytest.mark.parametrize(
        "value", [artifact(entity_id="https://evil.example"), artifact(index=1), "AAAA", "!"]
    )
    async def test_nothing_is_sent_for_an_artifact_from_elsewhere(self, app, value):
        assert (await deliver(app, await app.start(), value=value)).status_code == 400
        assert app.resolver.requests == []

    async def test_replay(self, app):
        request_id = await app.start()
        app.resolver.response = app.idp.response(app.spec(request_id), destination=None)
        assert (await deliver(app, request_id)).status_code == 303
        assert (await deliver(app, request_id)).status_code == 400
        assert len(app.resolver.requests) == 1

    async def test_response_to_another_login(self, app):
        """An attacker's artifact is delivered together with the victim's own RelayState."""
        attacker = app.new_browser()
        attack = await app.start(browser=attacker)
        app.resolver.response = app.idp.response(app.spec(attack), destination=None)
        assert (await deliver(app, await app.start())).status_code == 400
        assert not await app.signed_in()

    async def test_unsolicited(self, make):
        app = make(allow_unsolicited=True)
        app.resolver.response = app.idp.response(app.spec(None), destination=None)
        assert (await deliver(app, "https://portal.example.edu/")).status_code == 303

    @pytest.mark.parametrize(
        ("settings", "around", "inside", "status"),
        [
            ({}, False, "assertion", 303),
            ({}, False, "none", 400),
            ({}, True, "none", 400),
            ({"require_signed_assertions": False}, False, "none", 400),
            ({"require_signed_assertions": False}, True, "none", 303),
            ({"require_signed_assertions": False}, False, "response", 303),
            ({"require_signed_responses": True}, False, "assertion", 400),
            ({"require_signed_responses": True}, True, "assertion", 303),
        ],
    )
    async def test_which_signatures_count(self, make, settings, around, inside, status):
        app = make(**settings)
        app.resolver.signed = around
        assert (await log_in(app, signed=inside)).status_code == status

    async def test_untrusted_signature_around_it(self, app, other_key, monkeypatch):
        app.resolver.signed = True
        monkeypatch.setattr(app.idp, "key", other_key)
        request_id = await app.start()
        assert (await deliver(app, request_id)).status_code == 400

    async def test_wrong_destination_is_still_noticed(self, app):
        response = await log_in(app, destination="https://other.example/acs")
        assert response.status_code == 400

    @pytest.mark.parametrize(
        "changes",
        [
            {"InResponseTo": "_other"},
            {"issuer": "https://evil.example"},
            {"status": "urn:oasis:names:tc:SAML:2.0:status:Requester"},
            {"issued": NOW - timedelta(minutes=11)},
        ],
    )
    async def test_invalid_artifact_response(self, app, changes):
        app.resolver.changes = changes
        assert (await log_in(app)).status_code == 400

    async def test_used_artifact(self, app, caplog):
        assert (await deliver(app, await app.start())).status_code == 400
        assert "no response for the artifact" in caplog.text

    @pytest.mark.parametrize(
        ("raw", "status"),
        [
            (httpx.Response(500), 503),
            (httpx.Response(302, headers={"location": "https://evil.example"}), 503),
            (httpx.Response(200, content=b"x" * 300_000), 503),
            (httpx.Response(200, content=b"<html/>"), 400),
            (httpx.Response(200, content=soap.fault("no")), 400),
        ],
    )
    async def test_unusable_answers(self, app, raw, status):
        app.resolver.raw = raw
        assert (await deliver(app, await app.start())).status_code == status
        assert len(app.resolver.requests) == 1

    async def test_off_by_default(self, idp, sp_key, clock):
        app = App(idp, sp_key, clock, metadata=idp.metadata(artifact=SERVICE))
        request_id = await app.start()
        assert (await deliver(app, request_id)).status_code == 405
        assert (await deliver(app, request_id, method="POST")).status_code == 400

    @pytest.mark.parametrize(
        "service",
        [
            SERVICE.replace("https:", "http:"),
            SERVICE.replace("https:", "file:"),
            SERVICE.replace(RESOLVER, "http://[bad"),
            SERVICE.replace('index="7"', ""),
            SERVICE.replace('"7"', '"-1"'),
            SERVICE.replace(SOAP, "urn:x"),
        ],
    )
    async def test_unusable_services_only_matter_when_they_are_needed(
        self, idp, sp_key, clock, service
    ):
        assert parse_idp_metadata(idp.metadata(artifact=service).encode()).artifact_services == ()
        app = App(idp, sp_key, clock, metadata=idp.metadata(artifact=service))
        await app.login()

    @pytest.mark.parametrize("address", ["https://idp.example.edu:abc/x", "https://xn--/x"])
    async def test_unreadable_address(self, make, idp, address):
        service = SERVICE.replace(RESOLVER, address)
        app = make(metadata=idp.metadata(artifact=service))
        assert (await log_in(app)).status_code == 503

    @pytest.mark.parametrize("outer_signature", [False, True])
    async def test_provider_cannot_speak_for_another(self, app, outer_signature):
        """CVE-2026-49283 in SimpleSAMLphp, where the outer signature vouched for any issuer."""
        app.resolver.signed = outer_signature
        other = replace(app.idp, entity_id="https://other.example.edu")
        app.idp, resolver_idp = other, app.idp
        app.resolver.changes["issuer"] = resolver_idp.entity_id
        response = await log_in(app, signed="none", issuer=other.entity_id)
        assert response.status_code == 400
        assert app.resolver.requests

    async def test_metadata_cannot_point_at_this_machine(self, make, idp):
        service = SERVICE.replace(RESOLVER, "http://127.0.0.1:8080/internal")
        app = make(metadata=idp.metadata(artifact=service))
        assert (await log_in(app)).status_code == 400
        assert not app.resolver.requests

    def test_reading_an_artifact(self):
        value = artifact(index=0x0102)
        read = parse_artifact(urlencode({"SAMLart": value, "RelayState": "r"}).encode())
        assert (read.value, read.endpoint_index, read.relay_state) == (value, 0x0102, "r")
        raw = base64.b64decode(value)
        for other in (raw[:-1], raw + b"x", b"\0\x03" + raw[2:]):
            field = urlencode({"SAMLart": base64.b64encode(other)}).encode()
            with pytest.raises(MalformedMessageError, match="type 4"):
                parse_artifact(field)

    async def test_signed_answer_must_name_its_issuer(self, app):
        app.resolver.signed = True
        app.resolver.changes = {"issuer": None}
        assert (await log_in(app)).status_code == 400
        app.resolver.signed = False
        assert (await log_in(app)).status_code == 303

    def test_no_artifact(self):
        assert parse_artifact(b"SAMLResponse=AAAA") is None


class TestSoapLogout:
    @pytest.fixture
    def app(self, idp, sp_key, clock):
        return App(idp, sp_key, clock)

    async def send(self, app, *, key=None, body=None, content_type="text/xml", **options):
        if body is None:
            xml = app.idp.logout_request(
                **{"now": app.clock(), "destination": f"{BASE}/saml/slo/soap"} | options
            )
            body = envelope(
                etree.tostring(sign(etree.fromstring(xml), key or app.idp.key)).decode()
            )
        headers = {"content-type": content_type}
        async with app.new_browser() as server:
            return await server.post("/saml/slo/soap", content=body, headers=headers)

    async def test_ends_the_session(self, app, sp_key):
        await app.login()
        response = await self.send(app)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/xml")
        answer = etree.fromstring(soap.unwrap(response.content, max_bytes=100_000))
        assert answer.tag == f"{{{NS['samlp']}}}LogoutResponse"
        assert answer.get("InResponseTo") == "_logout"
        assert answer.find("samlp:Status/samlp:StatusCode", NS).get("Value") == SUCCESS
        assert answer.find("ds:Signature", NS) is not None
        assert not await app.signed_in()

    async def test_destination_is_optional(self, app, idp):
        await app.login()
        xml = idp.logout_request(now=NOW, destination="gone").replace(' Destination="gone"', "")
        body = envelope(etree.tostring(sign(etree.fromstring(xml), idp.key)).decode())
        assert (await self.send(app, body=body)).status_code == 200

    async def test_request_for_another_application(self, app):
        """Someone who runs another application could pass on a request that was meant for it."""
        await app.login()
        subject = '<saml:NameID SPNameQualifier="{}">albert@example.edu</saml:NameID>'
        other = await self.send(app, subject=subject.format("https://other.example.edu"))
        assert other.status_code == 500
        assert await app.signed_in()
        ours = await self.send(app, subject=subject.format(f"{BASE}/saml/metadata"))
        assert ours.status_code == 200
        assert not await app.signed_in()

    async def test_request_without_an_issuer(self, app, idp):
        await app.login()
        root = etree.fromstring(idp.logout_request(now=NOW, destination=f"{BASE}/saml/slo/soap"))
        root.remove(root.find("saml:Issuer", NS))
        body = envelope(etree.tostring(sign(root, idp.key)).decode())
        assert (await self.send(app, body=body)).status_code == 500
        assert await app.signed_in()

    async def test_refusals(self, app, idp, other_key):
        await app.login()
        unsigned = envelope(idp.logout_request(now=NOW, destination=f"{BASE}/saml/slo/soap"))
        for options in (
            {"key": other_key},
            {"body": unsigned},
            {"destination": f"{BASE}/saml/slo"},
            {"issuer": "https://evil.example"},
            {"now": NOW - timedelta(minutes=11)},
            {"content_type": "application/xml"},
            {"body": b"<html/>"},
            {"body": b"x" * 600_000},
        ):
            response = await self.send(app, **options)
            assert response.status_code == 500, options
            with pytest.raises(ValidationError, match="fault: The request was not accepted"):
                soap.unwrap(response.content, max_bytes=100_000)
        assert await app.signed_in()

    @pytest.mark.parametrize("settings", [{"keys": ()}, {"back_channel_logout": False}])
    async def test_can_be_unavailable(self, idp, sp_key, clock, settings):
        app = App(idp, sp_key, clock, **settings)
        assert (await self.send(app)).status_code == 404
        assert b"/slo/soap" not in app.saml.metadata()


class TestEnvelope:
    def test_round_trip(self):
        message = etree.fromstring('<a xmlns="urn:x">text</a>')
        result = etree.fromstring(soap.unwrap(soap.wrap(message), max_bytes=1000))
        assert (result.tag, result.text) == ("{urn:x}a", "text")

    def test_namespaces_from_the_envelope_are_kept(self):
        data = (
            f'<s:Envelope xmlns:s="{ENVELOPE}" xmlns:p="urn:p"><s:Body><p:a/></s:Body></s:Envelope>'
        )
        assert etree.fromstring(soap.unwrap(data.encode(), max_bytes=1000)).tag == "{urn:p}a"

    def test_fault(self):
        root = etree.fromstring(soap.fault("because"))
        element = root.find(f"{{{ENVELOPE}}}Body/{{{ENVELOPE}}}Fault")
        assert element.findtext("faultstring") == "because"
        prefix, _, code = element.findtext("faultcode").partition(":")
        assert (element.nsmap[prefix], code) == (ENVELOPE, "Client")

    def test_headers(self):
        header = '<s:Header><x xmlns="urn:x" {}/></s:Header>'
        assert soap.unwrap(envelope("<a/>", header.format("")), max_bytes=1000)
        with pytest.raises(ValidationError, match="header x is not supported"):
            soap.unwrap(envelope("<a/>", header.format('s:mustUnderstand="1"')), max_bytes=1000)

    @pytest.mark.parametrize("data", [envelope(""), envelope("<a/><b/>"), b"<a/>"])
    def test_malformed(self, data):
        with pytest.raises(MalformedMessageError):
            soap.unwrap(data, max_bytes=1000)
