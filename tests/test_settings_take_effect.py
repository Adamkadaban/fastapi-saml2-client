"""Every setting has to reach the code that acts on it.

Mutation testing showed that the rules were tested, but not that the client passes them on.
"""

from dataclasses import replace
from datetime import timedelta

import httpx
import pytest
import xmlsec
from conftest import NOW
from fastapi import Depends
from idp import NS, encrypt, sign
from lxml import etree
from test_client import App

from fastapi_saml2_client import (
    ContactPerson,
    MetadataError,
    Organization,
    RequestedAttribute,
    SAML2Client,
    SAML2Settings,
)

BASE = "https://app.example.edu"


@pytest.fixture
def status(idp, sp_key, clock):
    """Sign in with the given settings and return the HTTP status of the result."""

    async def run(settings, response_options=None, *, wait=timedelta(0), **changes):
        app = App(idp, sp_key, clock, **settings)
        request_id = await app.start()
        response = idp.response(app.spec(request_id, **changes), **(response_options or {}))
        clock.now += wait
        return (await app.finish(request_id, response=response)).status_code

    return run


CBC = {"method": xmlsec.Transform.AES256}


@pytest.mark.parametrize(
    ("settings", "options", "expected"),
    [
        ({}, {"signed": "response"}, 400),
        ({"require_signed_assertions": False}, {"signed": "response"}, 303),
        ({}, {"signed": "assertion"}, 303),
        ({"require_signed_responses": True}, {"signed": "assertion"}, 400),
        ({"require_signed_responses": True}, {"signed": "both"}, 303),
        ({}, {"encrypt": True}, 303),
        ({"require_encrypted_assertions": True}, {}, 400),
        ({"require_encrypted_assertions": True}, {"encrypt": True}, 303),
        ({}, {"encrypt": True, "encryption": CBC}, 400),
        ({"allow_cbc_encryption": True}, {"encrypt": True, "encryption": CBC}, 303),
        ({"max_message_bytes": 1000}, {}, 400),
    ],
)
async def test_response_policy(status, sp_key, settings, options, expected):
    options = dict(options)
    if options.pop("encrypt", False):
        options["encrypt_for"] = sp_key
    assert await status(settings, options) == expected


@pytest.mark.parametrize(
    ("settings", "seconds", "expected"),
    [
        ({}, 659, 303),
        ({}, 660, 400),
        ({"clock_skew": timedelta(0)}, 599, 303),
        ({"clock_skew": timedelta(0)}, 600, 400),
        ({"max_message_age": timedelta(minutes=1)}, 119, 303),
        ({"max_message_age": timedelta(minutes=1)}, 120, 400),
    ],
)
async def test_time_limits(status, settings, seconds, expected):
    late = NOW + timedelta(hours=1)
    limits = {"confirmation_expires": late, "not_on_or_after": late}
    assert await status(settings, wait=timedelta(seconds=seconds), **limits) == expected


class TestProviderMetadata:
    def group(self, idp) -> str:
        """Metadata of a federation with two providers."""
        other = idp.metadata().replace(idp.entity_id, "https://other.example.edu")
        return (
            f'<md:EntitiesDescriptor xmlns:md="{NS["md"]}" ID="_group">'
            f"{idp.metadata()}{other.replace('_md', '_md2')}</md:EntitiesDescriptor>"
        )

    @pytest.fixture(params=["xml", "url"])
    def load(self, request, clock):
        """Load metadata both ways and return the entity ID that is in use."""

        async def run(document: str | bytes, **settings):
            if request.param == "xml":
                settings["idp_metadata_xml"] = document
            else:
                settings["idp_metadata_url"] = "https://idp.example.edu/metadata"
            transport = httpx.MockTransport(lambda _: httpx.Response(200, content=document))
            async with httpx.AsyncClient(transport=transport) as client:
                saml = SAML2Client(
                    SAML2Settings(base_url=BASE, **settings), http_client=client, clock=clock
                )
                return (await saml._metadata.get()).entity_id

        return run

    async def test_text_and_bytes(self, load, idp):
        assert await load(idp.metadata()) == await load(idp.metadata().encode()) == idp.entity_id

    async def test_entity_is_selected(self, load, idp):
        document = self.group(idp)
        assert await load(document, idp_entity_id=idp.entity_id) == idp.entity_id
        with pytest.raises(MetadataError, match="found 2"):
            await load(document)

    async def test_signature_is_checked(self, load, idp, other_key):
        trusted = {"idp_metadata_certificates": (idp.key.certificate,)}
        document = etree.fromstring(idp.metadata())
        assert await load(etree.tostring(sign(document, idp.key)), **trusted) == idp.entity_id
        forged = etree.tostring(sign(etree.fromstring(idp.metadata()), other_key))
        for bad in (idp.metadata(), forged):
            with pytest.raises(MetadataError):
                await load(bad, **trusted)

    async def test_size_is_limited(self, load, idp):
        size = len(idp.metadata())
        assert await load(idp.metadata(), max_metadata_bytes=size)
        with pytest.raises(MetadataError, match="larger than"):
            await load(idp.metadata(), max_metadata_bytes=size - 1)

    async def test_document_in_many_pieces(self, idp, clock):
        async def pieces():
            for byte in idp.metadata().encode():
                yield bytes([byte])

        transport = httpx.MockTransport(lambda _: httpx.Response(200, content=pieces()))
        settings = SAML2Settings(base_url=BASE, idp_metadata_url="https://idp.example.edu/m")
        async with httpx.AsyncClient(transport=transport) as client:
            saml = SAML2Client(settings, http_client=client, clock=clock)
            assert (await saml._metadata.get()).entity_id == idp.entity_id

    async def test_refresh_interval(self, idp, clock):
        requests = []

        def serve(request):
            requests.append(request)
            return httpx.Response(200, text=idp.metadata())

        settings = SAML2Settings(
            base_url=BASE,
            idp_metadata_url="https://idp.example.edu/metadata",
            metadata_refresh_interval=timedelta(minutes=10),
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
            saml = SAML2Client(settings, http_client=client, clock=clock)
            await saml._metadata.get()
            clock.advance(minutes=10)
            await saml._metadata.get()
        assert len(requests) == 2


def test_published_metadata(idp, sp_key):
    def publish(**settings):
        saml = SAML2Client(
            SAML2Settings(
                base_url=BASE, idp_metadata_xml=idp.metadata(), keys=(sp_key,), **settings
            )
        )
        return etree.fromstring(saml.metadata())

    def texts(root, path):
        return [element.text for element in root.iterfind(path, NS)]

    def encryption_methods(root):
        return [method.get("Algorithm") for method in root.iterfind(".//md:EncryptionMethod", NS)]

    plain = publish()
    assert plain.find("ds:Signature", NS) is None
    assert not any("cbc" in method for method in encryption_methods(plain))
    assert len(plain.findall(".//md:KeyDescriptor", NS)) == 2
    [certificate, _] = texts(plain, ".//ds:X509Certificate")
    assert certificate

    root = publish(
        entity_id="urn:app",
        allow_cbc_encryption=True,
        publish_encryption_keys=True,
        require_signed_assertions=False,
        sign_authn_requests=False,
        name_id_format="urn:format",
        display_name="App",
        organization=Organization(name="o", display_name="O", url="https://o", lang="de"),
        contacts=(ContactPerson(contact_type="support", given_name="A", email="mailto:a@b.c"),),
        requested_attributes=(
            RequestedAttribute(name="urn:a", friendly_name="a", required=True),
            RequestedAttribute(name="urn:b"),
        ),
    )
    role = root.find("md:SPSSODescriptor", NS)
    assert root.get("entityID") == "urn:app"
    assert role.get("AuthnRequestsSigned") == role.get("WantAssertionsSigned") == "false"
    assert any("aes256-cbc" in method for method in encryption_methods(root))
    assert texts(role, "md:NameIDFormat") == ["urn:format"]
    assert texts(root, ".//md:ServiceName") == ["App"]
    assert texts(root, ".//md:OrganizationDisplayName") == ["O"]
    assert texts(root, ".//md:GivenName") == ["A"]
    assert texts(root, ".//md:EmailAddress") == ["mailto:a@b.c"]
    assert [
        (attribute.get("Name"), attribute.get("isRequired"))
        for attribute in root.iterfind(".//md:RequestedAttribute", NS)
    ] == [("urn:a", "true"), ("urn:b", "false")]
    assert len(publish(publish_encryption_keys=False).findall(".//md:KeyDescriptor", NS)) == 1


async def test_logout_request_with_an_encrypted_name(idp, sp_key, clock):
    app = App(idp, sp_key, clock)
    await app.login()
    name = etree.fromstring(
        f'<saml:NameID xmlns:saml="{NS["saml"]}">albert@example.edu</saml:NameID>'
    )
    subject = etree.tostring(encrypt(name, sp_key, wrapper="EncryptedID")).decode()
    assert (await app.idp_logout(subject=subject)).status_code == 303
    assert not await app.signed_in()


async def test_logout_request_must_name_its_destination(idp, sp_key, clock):
    app = App(idp, sp_key, clock)
    xml = idp.logout_request(now=NOW).replace(' Destination="https://app.example.edu/saml/slo"', "")
    query = idp.redirect_query("SAMLRequest", xml)
    assert (await app.browser.get(f"/saml/slo?{query}")).status_code == 400


async def test_response_with_a_decoy_id(idp, sp_key, clock):
    """``Id`` is not ``ID``. Resolving the reference to the wrong element must not happen."""
    app = App(idp, sp_key, clock)
    decoy = '<x:y xmlns:x="urn:x" Id="_assertion"/>'
    spec = replace(
        app.spec(await app.start()),
        attribute_statement=(
            '<saml:AttributeStatement><saml:Attribute Name="a"><saml:AttributeValue>'
            f"{decoy}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"
        ),
    )
    response = idp.response(spec)
    assert (await app.finish(None, response=response)).status_code == 303


async def test_head_requests_for_pages_lead_to_the_login(idp, sp_key, clock):
    app = App(idp, sp_key, clock)
    needs_login = [Depends(app.saml.require_login)]
    app.app.head("/document", dependencies=needs_login)(lambda: None)
    assert (await app.browser.head("/document")).status_code == 303
