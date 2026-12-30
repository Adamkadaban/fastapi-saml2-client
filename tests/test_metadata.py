import asyncio
import copy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from conftest import NOW
from cryptography.hazmat.primitives.asymmetric import ec
from idp import ACS_URL, ARTIFACT, NS, POST, SLO_URL, SP_ENTITY_ID, sign
from lxml import etree
from test_keys import certificate

from fastapi_saml2_client import (
    ConfigurationError,
    ContactPerson,
    KeyPair,
    MetadataError,
    Organization,
    RequestedAttribute,
    parse_idp_metadata,
)
from fastapi_saml2_client.constants import NAMEID_PERSISTENT
from fastapi_saml2_client.keys import RSA_SHA256
from fastapi_saml2_client.messages import (
    build_artifact_resolve,
    build_authn_request,
    build_logout_request,
    build_logout_response,
)
from fastapi_saml2_client.metadata import (
    RemoteMetadata,
    SPDescription,
    StaticMetadata,
    build_sp_metadata,
)
from fastapi_saml2_client.models import NameID
from fastapi_saml2_client.signature import sign_element

URL = "https://idp.example.edu/metadata"
SCHEMAS = Path(__file__).parent / "schemas"


def parse(xml: str, **options):
    return parse_idp_metadata(xml.encode(), **options)


def group(*entities: str, attributes: str = "") -> str:
    return (
        f'<md:EntitiesDescriptor xmlns:md="{NS["md"]}" ID="_group" {attributes}>'
        f"{''.join(entities)}</md:EntitiesDescriptor>"
    )


class TestParsing:
    def test_basics(self, idp):
        metadata = parse(idp.metadata(role_attributes='WantAuthnRequestsSigned="1"'))
        assert metadata.entity_id == idp.entity_id
        assert metadata.certificates == (idp.key.certificate,)
        assert metadata.want_authn_requests_signed
        assert {e.location for e in metadata.sso_endpoints} == {idp.sso_url}

    def test_comments_are_fine_in_metadata(self, idp):
        assert parse("<!-- licence -->" + idp.metadata().replace("><md:Key", "><!--x--><md:Key"))

    def test_encryption_only_keys_do_not_verify_signatures(self, idp):
        assert parse(idp.metadata(key_use="")).certificates
        with pytest.raises(MetadataError, match="signing certificate"):
            parse(idp.metadata(key_use='use="encryption"'))

    def test_entity_is_chosen_from_a_group(self, idp):
        other = idp.metadata().replace(idp.entity_id, "https://other.example.edu")
        document = group(idp.metadata(), other)
        assert parse(document, entity_id="https://other.example.edu").entity_id.startswith(
            "https://other"
        )
        with pytest.raises(MetadataError, match=r"a single identity provider .* found 2"):
            parse(document)
        with pytest.raises(MetadataError, match=r"missing\.example in the metadata but found 0"):
            parse(document, entity_id="https://missing.example")

    def test_shortest_validity_wins(self, idp):
        inner = idp.metadata(
            entity_attributes='validUntil="2026-03-03T00:00:00Z" cacheDuration="PT2H"',
            role_attributes='validUntil="2026-03-02T00:00:00Z"',
        )
        outer = 'validUntil="2026-03-04T00:00:00Z" cacheDuration="PT1H"'
        metadata = parse(group(inner, attributes=outer))
        assert metadata.valid_until.day == 2
        assert metadata.cache_duration == timedelta(hours=1)

    @pytest.mark.parametrize(
        "url",
        [
            "javascript:alert(1)",
            "data:text/html,x",
            "/relative",
            "https:",
            "https://x/#fragment",
            "https://[bad",
            "https://x:abc/",
            "https://x/\u0142",
        ],
    )
    def test_dangerous_urls(self, idp, url):
        with pytest.raises(MetadataError, match="unacceptable endpoint"):
            parse(idp.metadata().replace(idp.sso_url, url))

    def test_other_documents(self, idp):
        with pytest.raises(MetadataError, match="expected SAML metadata but found html"):
            parse("<html/>")
        with pytest.raises(MetadataError, match="was rejected"):
            parse("not xml")
        with pytest.raises(MetadataError, match="usable SSO URL"):
            parse(idp.metadata(sso_bindings=("urn:x",)))

    def test_unreadable_certificate(self, idp):
        document = etree.fromstring(idp.metadata())
        document.find(".//ds:X509Certificate", NS).text = "AAAA"
        with pytest.raises(MetadataError, match="unreadable certificate"):
            parse(etree.tostring(document).decode())

    def test_signature(self, idp, other_key):
        trusted = [idp.key.certificate]
        document = etree.fromstring(group(idp.metadata()))
        # Signatures go first in metadata, and there is no Issuer to look for.
        signed = etree.tostring(sign(document, idp.key)).decode()
        assert parse(signed, signing_certificates=trusted).entity_id == idp.entity_id
        for bad in (
            idp.metadata(),
            etree.tostring(sign(etree.fromstring(idp.metadata()), other_key)).decode(),
            signed.replace(idp.sso_url, "https://evil.example"),
        ):
            with pytest.raises(MetadataError):
                parse(bad, signing_certificates=trusted)

    @pytest.mark.parametrize("root_id", ["_md", "_other"])
    @pytest.mark.parametrize("with_signature", [False, True])
    def test_genuine_metadata_inside_a_forged_one(self, idp, root_id, with_signature):
        """CVE-2026-152871 in python3-saml."""
        genuine = sign(etree.fromstring(idp.metadata()), idp.key)
        forged = etree.fromstring(replace(idp, entity_id="https://evil.example").metadata())
        forged.set("ID", root_id)
        if with_signature:
            forged.insert(0, copy.deepcopy(genuine.find("ds:Signature", NS)))
        forged.append(genuine)
        with pytest.raises(MetadataError, match="sign"):
            parse(
                etree.tostring(forged).decode(),
                entity_id="https://evil.example",
                signing_certificates=(idp.key.certificate,),
            )


class Server:
    def __init__(self, idp, clock) -> None:
        self.body, self.status, self.requests = idp.metadata(), 200, 0
        self.clock, self.takes = clock, {}

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        await asyncio.sleep(0)
        self.clock.advance(**self.takes)
        if self.status == 0:
            msg = ""
            raise httpx.ConnectTimeout(msg)
        if request.url.host == "elsewhere.example":
            return httpx.Response(200, text=self.body)
        headers = {"location": "https://elsewhere.example"}
        return httpx.Response(self.status, text=self.body, headers=headers)


async def test_static_metadata_expires(idp, clock):
    data = idp.metadata(entity_attributes='validUntil="2026-03-01T12:30:00Z"')
    source = StaticMetadata(parse(data), clock=clock)
    assert await source.get()
    clock.advance(minutes=30)
    with pytest.raises(MetadataError, match="expired at"):
        await source.get()


class TestRemote:
    @pytest.fixture
    def server(self, idp, clock):
        return Server(idp, clock)

    @pytest.fixture
    def source(self, server, clock):
        client = httpx.AsyncClient(transport=httpx.MockTransport(server))
        return RemoteMetadata(URL, clock=clock, http_client=client)

    async def test_is_cached_and_refreshed(self, server, source, clock):
        for _ in range(3):
            await source.get()
        assert server.requests == 1
        clock.advance(hours=1)
        await source.get()
        assert server.requests == 2

    async def test_cache_duration_is_honoured_within_reason(self, server, source, clock, idp):
        server.body = idp.metadata(entity_attributes='cacheDuration="PT10M"')
        await source.get()
        clock.advance(minutes=10)
        server.body = idp.metadata(entity_attributes='cacheDuration="PT0S"')
        await source.get()
        await source.get()
        assert server.requests == 2

    async def test_outage_does_not_stop_logins(self, server, source, clock):
        first = await source.get()
        for server.status in (0, 500, 302):
            clock.advance(hours=1)
            assert await source.get() is first
            assert source.last_error is not None
        server.status = 200
        clock.advance(minutes=1)
        await source.get()
        assert source.last_error is None

    async def test_failed_refresh_is_logged(self, server, source, clock, caplog):
        await source.get()
        assert not caplog.records
        server.status = 500
        clock.advance(hours=1)
        await source.get()
        assert "could not refresh metadata" in caplog.text
        server.status = 200
        server.body = f"<{'x' * 5000}/>"
        clock.advance(minutes=1)
        await source.get()
        assert len(caplog.records[-1].getMessage()) < 1500

    async def test_provider_cannot_take_another_name(self, server, source, clock, idp):
        """Applications with several providers tell their users apart by the entity ID."""
        first = await source.get()
        server.body = idp.metadata().replace(idp.entity_id, "https://victim.example.edu")
        clock.advance(hours=1)
        assert await source.get() is first
        assert "entity ID changed" in str(source.last_error)

    async def test_copy_that_expired_during_the_download_is_not_used(
        self, server, source, clock, idp
    ):
        first = await source.get()
        clock.advance(hours=1)
        server.body = idp.metadata(entity_attributes='validUntil="2026-03-01T13:00:01Z"')
        server.takes = {"seconds": 2}
        assert await source.get() is first

    @pytest.mark.parametrize("duration", ["PT0S", "PT0.5S"])
    async def test_shortest_cache_duration(self, server, source, clock, idp, duration):
        server.body = idp.metadata(entity_attributes=f'cacheDuration="{duration}"')
        await source.get()
        clock.advance(minutes=1)
        await source.get()
        assert server.requests == 2

    async def test_outage_is_not_retried_on_every_request(self, server, source, clock):
        server.status = 0
        for _ in range(3):
            with pytest.raises(MetadataError, match=r"could not refresh .*: ConnectTimeout"):
                await source.get()
        assert server.requests == 1
        clock.advance(minutes=1)
        server.status = 200
        assert await source.get()

    async def test_failed_keys_cause_an_early_refresh_at_most_once_a_minute(
        self, server, source, clock
    ):
        await source.get()
        clock.advance(seconds=59)
        await source.get(keys_failed=True)
        assert server.requests == 1
        clock.advance(seconds=1)
        for _ in range(5):
            await source.get(keys_failed=True)
        assert server.requests == 2
        clock.advance(minutes=30)
        await source.get()
        assert server.requests == 2

    async def test_metadata_is_refreshed_before_it_expires(self, server, source, clock, idp):
        server.body = idp.metadata(entity_attributes='validUntil="2026-03-01T12:30:00Z"')
        await source.get()
        clock.advance(minutes=24, seconds=59)
        await source.get()
        assert server.requests == 1
        server.body = idp.metadata()
        clock.advance(seconds=1)
        assert (await source.get()).valid_until is None
        assert server.requests == 2

    async def test_expired_metadata_is_not_used(self, server, source, clock, idp):
        server.body = idp.metadata(entity_attributes='validUntil="2026-03-01T12:30:00Z"')
        await source.get()
        clock.advance(minutes=30)
        for _ in range(3):
            with pytest.raises(MetadataError, match="expired at"):
                await source.get()
        assert server.requests == 2
        server.body = idp.metadata()
        clock.advance(minutes=1)
        assert await source.get()

    @pytest.mark.parametrize("reason", ["expired", "keys failed"])
    async def test_requests_wait_if_the_cached_copy_is_useless(
        self, server, source, clock, idp, reason
    ):
        server.body = idp.metadata(entity_attributes='validUntil="2026-03-01T12:02:00Z"')
        old = await source.get()
        server.body = idp.metadata()
        clock.advance(minutes=2 if reason == "expired" else 1)
        calls = (source.get(keys_failed=reason == "keys failed") for _ in range(10))
        assert old not in await asyncio.gather(*calls)
        assert server.requests == 2

    async def test_requests_do_not_wait_for_a_routine_refresh(self, server, source, clock):
        old = await source.get()
        clock.advance(hours=1)
        results = await asyncio.gather(*(source.get() for _ in range(3)))
        assert [result is old for result in results] == [False, True, True]

    async def test_concurrent_requests_share_one_download(self, server, source, clock):
        assert len({id(m) for m in await asyncio.gather(*(source.get() for _ in range(10)))}) == 1
        assert server.requests == 1
        clock.advance(hours=1)
        await asyncio.gather(*(source.get() for _ in range(10)))
        assert server.requests == 2

    async def test_size_limit(self, server, clock):
        client = httpx.AsyncClient(transport=httpx.MockTransport(server))
        source = RemoteMetadata(URL, clock=clock, http_client=client, max_bytes=100)
        with pytest.raises(MetadataError, match="larger than 100"):
            await source.get()

    async def test_default_client(self, clock, monkeypatch, server):
        original = httpx.AsyncClient
        monkeypatch.setattr(
            httpx,
            "AsyncClient",
            lambda **options: original(transport=httpx.MockTransport(server), **options),
        )
        assert await RemoteMetadata(URL, clock=clock).get()


class Resolver(etree.Resolver):
    def resolve(self, url, _public_id, context):
        path = SCHEMAS / url.rsplit("/", 1)[-1]
        # The W3C schemas start with a DTD that only matters to DTD-based editors.
        return (
            self.resolve_filename(str(path), context)
            if path.exists()
            else self.resolve_empty(context)
        )


def schema(name: str) -> etree.XMLSchema:
    parser = etree.XMLParser(load_dtd=False, no_network=True)
    parser.resolvers.add(Resolver())
    return etree.XMLSchema(etree.parse(SCHEMAS / f"saml-schema-{name}-2.0.xsd", parser))


@pytest.fixture(scope="module")
def protocol():
    return schema("protocol")


class TestSchemaConformance:
    """Everything we send has to validate against the schemas published by OASIS."""

    @pytest.mark.parametrize("signed", [False, True])
    @pytest.mark.parametrize("full", [False, True])
    def test_authn_request(self, protocol, sp_key, signed, full):
        options = {
            "name_id_format": NAMEID_PERSISTENT,
            "authn_contexts": ("urn:a", "urn:b"),
            "force_authn": True,
            "is_passive": True,
            "request_attributes": True,
        }
        message = build_authn_request(
            request_id="_1",
            now=NOW,
            destination=URL,
            issuer=SP_ENTITY_ID,
            acs_url=ACS_URL,
            response_binding=ARTIFACT if full else POST,
            **(options if full else {}),
        )
        protocol.assertValid(sign_element(message, sp_key, RSA_SHA256) if signed else message)

    @pytest.mark.parametrize("signed", [False, True])
    def test_logout_messages(self, protocol, sp_key, signed):
        name_id = NameID(value="a", format="urn:f", name_qualifier="q", sp_name_qualifier="s")
        common = {"now": NOW, "destination": URL, "issuer": SP_ENTITY_ID}
        for message in (
            build_logout_request(
                request_id="_1",
                not_on_or_after=NOW,
                name_id=name_id,
                session_index="1",
                **common,
            ),
            build_logout_request(
                request_id="_1",
                not_on_or_after=NOW,
                name_id=NameID(value="a"),
                session_index=None,
                **common,
            ),
            build_logout_response(response_id="_1", in_response_to="_2", **common),
            build_logout_response(
                response_id="_1", in_response_to="_2", **(common | {"destination": None})
            ),
            build_artifact_resolve(request_id="_1", artifact="AAQ=", **common),
        ):
            protocol.assertValid(sign_element(message, sp_key, RSA_SHA256) if signed else message)

    @pytest.mark.parametrize("signed", [False, True])
    @pytest.mark.parametrize("full", [False, True])
    def test_metadata(self, sp_key, signed, full):
        options = {
            "name_id_format": NAMEID_PERSISTENT,
            "display_name": "App",
            "organization": Organization(name="o", display_name="O", url="https://o"),
            "contacts": (
                ContactPerson(contact_type="technical", given_name="A", email="a@b.c"),
                ContactPerson(contact_type="support"),
            ),
            "requested_attributes": (
                RequestedAttribute(name="urn:a", friendly_name="a", required=True),
                RequestedAttribute(name="urn:b"),
            ),
        }
        data = build_sp_metadata(
            SPDescription(
                entity_id=SP_ENTITY_ID,
                acs_url=ACS_URL,
                slo_url=SLO_URL,
                keys=(sp_key,) if full else (),
                authn_requests_signed=full,
                want_assertions_signed=True,
                allow_cbc_encryption=full,
                slo_soap_url=f"{SLO_URL}/soap" if full else None,
                accept_artifacts=full,
                **(options if full else {}),
            ),
            sign_with=sp_key if signed else None,
        )
        schema("metadata").assertValid(etree.fromstring(data))
        assert (b"SingleLogoutService" in data) == full

    def test_ecdsa_keys_are_not_offered_for_encryption(self):
        key = ec.generate_private_key(ec.SECP256R1())
        data = build_sp_metadata(
            SPDescription(
                entity_id=SP_ENTITY_ID,
                acs_url=ACS_URL,
                slo_url=SLO_URL,
                keys=(KeyPair(key, certificate(key)),),
                authn_requests_signed=True,
                want_assertions_signed=True,
                allow_cbc_encryption=False,
            )
        )
        assert b'use="signing"' in data
        assert b'use="encryption"' not in data

    def test_encryption_keys_can_be_kept_out(self, sp_key):
        data = build_sp_metadata(
            SPDescription(
                entity_id=SP_ENTITY_ID,
                acs_url=ACS_URL,
                slo_url=SLO_URL,
                keys=(sp_key,),
                authn_requests_signed=True,
                want_assertions_signed=True,
                allow_cbc_encryption=False,
                publish_encryption_keys=False,
            )
        )
        assert b'use="signing"' in data
        assert b'use="encryption"' not in data

    def test_the_fake_provider_follows_the_schema_too(self, protocol, idp, spec, sp_key):
        for options in ({}, {"signed": "both"}, {"encrypt_for": sp_key}):
            protocol.assertValid(idp.response(spec, **options))
        schema("metadata").assertValid(etree.fromstring(idp.metadata()))

    def test_text_that_xml_cannot_hold(self, sp_key):
        description = SPDescription(
            entity_id=SP_ENTITY_ID,
            acs_url=ACS_URL,
            slo_url=SLO_URL,
            keys=(),
            authn_requests_signed=False,
            want_assertions_signed=True,
            allow_cbc_encryption=False,
            organization=Organization(name="\0", display_name="x", url="https://o"),
        )
        with pytest.raises(ConfigurationError, match="does not allow"):
            build_sp_metadata(description)
