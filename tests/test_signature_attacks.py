"""Attacks on XML signatures. Most have worked against real SAML libraries."""

import base64
import copy
from dataclasses import replace
from hashlib import sha256

import pytest
import xmlsec
from conftest import NOW, REQUEST_ID
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding
from hypothesis import given, settings
from hypothesis import strategies as st
from idp import NS, AssertionSpec, FakeIdP, sign
from lxml import etree

from fastapi_saml2_client import KeyPair, signature
from fastapi_saml2_client.bindings import InboundMessage, parse_redirect
from fastapi_saml2_client.errors import (
    ConfigurationError,
    MalformedMessageError,
    SAMLError,
    SignatureError,
)
from fastapi_saml2_client.keys import RSA_SHA256
from fastapi_saml2_client.metadata import parse_idp_metadata
from fastapi_saml2_client.signature import sign_element, verify_element
from fastapi_saml2_client.validation import ExpectedLogin, ReceiverPolicy, validate_response

EVIL = "admin@example.edu"
DS = f"{{{NS['ds']}}}"
SAML = f"{{{NS['saml']}}}"


@pytest.fixture
def accept(idp_metadata, policy, expected):
    """Validate a response and return the user name, or raise."""

    def run(response, **changes):
        data = response if isinstance(response, bytes) else etree.tostring(response)
        result = validate_response(
            InboundMessage("SAMLResponse", data),
            idp=idp_metadata,
            policy=replace(policy, **changes),
            expected=expected,
            now=NOW,
        )
        return result.user.name_id.value

    return run


def forged(spec: AssertionSpec, assertion_id: str) -> etree._Element:
    return etree.fromstring(replace(spec, name_id=EVIL, assertion_id=assertion_id).xml())


def wrap_before(response, original, evil):
    response.insert(response.index(original), evil)


def wrap_after(response, original, evil):
    response.append(evil)


def wrap_evil_around_original(response, original, evil):
    response.replace(original, evil)
    evil.append(original)


def wrap_evil_carries_signature(response, original, evil):
    """The forged assertion takes over the signature and hides the signed one inside it."""
    ds_signature = original.find("ds:Signature", NS)
    response.replace(original, evil)
    evil.insert(1, ds_signature)
    ds_signature.append(original)


def wrap_original_in_object(response, original, evil):
    ds_signature = original.find("ds:Signature", NS)
    response.replace(original, evil)
    evil.insert(1, ds_signature)
    etree.SubElement(ds_signature, f"{DS}Object").append(original)


def wrap_original_in_extensions(response, original, evil):
    ds_signature = original.find("ds:Signature", NS)
    response.replace(original, evil)
    evil.insert(1, copy.deepcopy(ds_signature))
    extensions = etree.Element(f"{{{NS['samlp']}}}Extensions")
    extensions.append(original)
    response.insert(1, extensions)


def wrap_original_in_status(response, original, evil):
    """CVE-2024-45409 in ruby-saml, which looked for the signed ID anywhere in the document."""
    response.replace(original, evil)
    evil.insert(1, copy.deepcopy(original.find("ds:Signature", NS)))
    status = response.find("samlp:Status", NS)
    etree.SubElement(status, f"{{{NS['samlp']}}}StatusDetail").append(original)


def wrap_original_in_key_info(response, original, evil):
    ds_signature = copy.deepcopy(original.find("ds:Signature", NS))
    response.replace(original, evil)
    evil.insert(1, ds_signature)
    etree.SubElement(ds_signature, f"{DS}KeyInfo").append(original)


@pytest.mark.parametrize("evil_id", ["_evil", "_assertion"])
@pytest.mark.parametrize(
    "wrap",
    [
        wrap_original_in_status,
        wrap_original_in_key_info,
        wrap_before,
        wrap_after,
        wrap_evil_around_original,
        wrap_evil_carries_signature,
        wrap_original_in_object,
        wrap_original_in_extensions,
    ],
)
def test_signature_wrapping(idp, spec, accept, wrap, evil_id):
    response = idp.response(spec)
    wrap(response, response.find("saml:Assertion", NS), forged(spec, evil_id))
    with pytest.raises(SAMLError):
        accept(response)


@pytest.mark.parametrize("evil_id", ["_evil", "_response"])
def test_wrapping_a_signed_response(idp, spec, accept, evil_id):
    original = idp.response(spec, signed="response")
    evil = idp.response(replace(spec, name_id=EVIL), signed="none", response_id=evil_id)
    ds_signature = original.find("ds:Signature", NS)
    evil.insert(1, ds_signature)
    extensions = etree.Element(f"{{{NS['samlp']}}}Extensions")
    extensions.append(original)
    evil.insert(2, extensions)
    with pytest.raises(SAMLError):
        accept(evil, require_signed_assertions=False)


@pytest.mark.parametrize(
    "path", ["saml:Subject/saml:NameID", "saml:Conditions", "saml:AttributeStatement//*", "."]
)
def test_any_change_to_signed_content_is_detected(idp, spec, accept, path):
    response = idp.response(spec)
    element = response.find("saml:Assertion", NS).find(path, NS)
    element.set("Added", "x")
    with pytest.raises(SignatureError, match="Digest mismatch"):
        accept(response)


def test_two_descriptions_of_what_is_signed(idp, spec, accept):
    """CVE-2025-29774 in xml-crypto, which verified one and read the digest from the other."""
    response = idp.response(spec)
    ds_signature = response.find(".//ds:Signature", NS)
    ds_signature.insert(0, copy.deepcopy(ds_signature.find("ds:SignedInfo", NS)))
    with pytest.raises(MalformedMessageError, match="more than one SignedInfo"):
        accept(response)


@pytest.mark.parametrize("void", ["", 'xmlns:v="1" v:a=""'])
def test_canonicalization_that_fails(idp, spec, accept, void):
    """CVE-2025-66568 in ruby-saml, which took a failure for an empty document.

    One genuine signature over nothing was then good for every forged document that libxml2
    refuses to canonicalize.
    """
    nothing = etree.fromstring(spec.xml())
    info = sign(nothing, idp.key).find("ds:Signature/ds:SignedInfo", NS)
    info.find(".//ds:DigestValue", NS).text = base64.b64encode(sha256(b"").digest()).decode()
    value = idp.key.private_key.sign(
        etree.tostring(info, method="c14n", exclusive=True), padding.PKCS1v15(), hashes.SHA256()
    )
    evil = forged(spec, "_assertion")
    ds_signature = etree.SubElement(evil, f"{DS}Signature")
    evil.insert(1, ds_signature)
    ds_signature.append(info)
    etree.SubElement(ds_signature, f"{DS}SignatureValue").text = base64.b64encode(value).decode()
    response = etree.tostring(idp.response(spec, signed="none", body=" "))
    body = etree.tostring(evil).replace(b"<saml:Subject>", f"<saml:Subject {void}>".encode())
    # Without the trick, only the digest is wrong, so the signature itself is genuine.
    with pytest.raises(SignatureError, match="C14N failed" if void else "Digest mismatch"):
        accept(response.replace(b"</samlp:Response>", body + b"</samlp:Response>"))


def test_text_split_by_a_comment(idp, spec, accept):
    """CVE-2017-11427: ``admin@example.edu<!---->.evil.com`` read as ``admin@example.edu``.

    Exclusive canonicalization drops comments, so the signature stays valid.
    """
    response = idp.response(replace(spec, name_id=f"{EVIL}.evil.com"))
    data = etree.tostring(response).replace(b"edu.evil.com", b"edu<!---->.evil.com")
    with pytest.raises(MalformedMessageError, match="comments"):
        accept(data)


def test_processing_instruction(idp, spec, accept):
    data = etree.tostring(idp.response(spec)).replace(b"albert@", b"albert<?x y?>@")
    with pytest.raises(MalformedMessageError, match="processing instructions"):
        accept(data)


@pytest.mark.parametrize("prefix", ["<!DOCTYPE x>", '<!DOCTYPE x [<!ENTITY e "v">]>'])
def test_document_type(idp, spec, accept, prefix):
    with pytest.raises(MalformedMessageError, match="document type"):
        accept(prefix.encode() + etree.tostring(idp.response(spec)))


class TestAlgorithms:
    """A trusted key does not make a weak signature acceptable."""

    def assertion(self, spec, key, **options):
        return sign(etree.fromstring(spec.xml()), key, **options)

    @pytest.mark.parametrize(
        ("options", "error"),
        [
            ({"method": xmlsec.Transform.RSA_SHA1}, "RSA_SHA1"),
            ({"digest": xmlsec.Transform.SHA1}, "SHA1"),
            ({"c14n": xmlsec.Transform.C14N}, "canonicalization"),
            ({"reference_c14n": xmlsec.Transform.C14N}, "transforms"),
            ({"reference_c14n": None}, "exclusive canonicalization"),
            ({"enveloped": False}, "transforms"),
        ],
    )
    def test_unacceptable(self, idp, spec, idp_metadata, options, error):
        element = self.assertion(spec, idp.key, **options)
        with pytest.raises(SignatureError, match=error):
            verify_element(element, idp_metadata.certificates)

    @pytest.mark.parametrize(
        "method",
        [
            xmlsec.Transform.RSA_SHA384,
            xmlsec.Transform.RSA_SHA512,
        ],
    )
    def test_acceptable(self, idp, spec, idp_metadata, method):
        element = self.assertion(spec, idp.key, method=method)
        assert verify_element(element, idp_metadata.certificates).get("ID") == "_assertion"

    def test_hmac_with_the_public_key(self, idp, spec, idp_metadata):
        element = self.assertion(spec, idp.key)
        method = element.find(".//ds:SignatureMethod", NS)
        method.set("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
        with pytest.raises(SignatureError, match="HMAC_SHA256 forbidden"):
            verify_element(element, idp_metadata.certificates)

    def test_empty_reference(self, idp, spec, idp_metadata):
        element = self.assertion(spec, idp.key, uri="")
        with pytest.raises(SignatureError, match="must reference the element"):
            verify_element(element, idp_metadata.certificates)

    def test_object_inside_the_signature(self, idp, spec, idp_metadata):
        element = self.assertion(spec, idp.key)
        etree.SubElement(element.find("ds:Signature", NS), f"{DS}Object")
        with pytest.raises(SignatureError, match="Object"):
            verify_element(element, idp_metadata.certificates)

    def test_two_references(self, idp, spec, idp_metadata):
        element = self.assertion(spec, idp.key)
        info = element.find(".//ds:SignedInfo", NS)
        info.append(copy.deepcopy(info.find("ds:Reference", NS)))
        with pytest.raises(MalformedMessageError, match="more than one Reference"):
            verify_element(element, idp_metadata.certificates)

    def test_two_signatures(self, idp, spec, idp_metadata):
        element = self.assertion(spec, idp.key)
        element.append(copy.deepcopy(element.find("ds:Signature", NS)))
        with pytest.raises(MalformedMessageError, match="more than one Signature"):
            verify_element(element, idp_metadata.certificates)


def test_embedded_certificate_is_not_trusted(spec, other_key, idp_metadata):
    """The attacker's own certificate travels in KeyInfo. Only metadata may supply keys."""
    signed = sign_element(etree.fromstring(spec.xml()), other_key, RSA_SHA256)
    assert signed.find(".//ds:X509Certificate", NS) is not None
    with pytest.raises(SignatureError, match="could not be verified"):
        verify_element(signed, idp_metadata.certificates)


@pytest.mark.parametrize("name", ["SignatureValue", "DigestValue"])
def test_empty_values(idp, spec, idp_metadata, name):
    signed = sign(etree.fromstring(spec.xml()), idp.key)
    signed.find(f".//ds:{name}", NS).text = None
    with pytest.raises(SignatureError):
        verify_element(signed, idp_metadata.certificates)


def test_result_must_be_the_element_itself(idp, spec, idp_metadata, monkeypatch):
    """A second line of defence, in case the signature library ever resolves a reference wrongly."""
    signed = sign(etree.fromstring(spec.xml()), idp.key)
    for wrong in (None, etree.fromstring("<x/>"), forged(spec, "_evil")):
        monkeypatch.setattr(signature, "_verify_with", lambda *_, wrong=wrong: wrong)
        with pytest.raises(SignatureError, match="does not cover"):
            verify_element(signed, idp_metadata.certificates)


def test_unsigned_and_untrusted_elements(spec, idp_metadata):
    element = etree.fromstring(spec.xml())
    with pytest.raises(SignatureError, match="is not signed"):
        verify_element(element, idp_metadata.certificates)
    with pytest.raises(SignatureError, match="no trusted certificates"):
        verify_element(sign(element, KeyPair.generate("x", bits=2048)), ())


def test_result_comes_from_the_signed_bytes(idp, spec, idp_metadata):
    """The signature isn't part of what it covers, so the result can't contain it."""
    signed = sign(etree.fromstring(spec.xml()), idp.key)
    result = verify_element(signed, idp_metadata.certificates)
    assert result.find("ds:Signature", NS) is None
    assert result.find("saml:Subject", NS) is not None


def test_key_of_an_unknown_kind_is_skipped(idp, spec):
    class Unsupported:
        def public_key(self):
            msg = "unknown curve"
            raise UnsupportedAlgorithm(msg)

    certificates = [Unsupported(), idp.key.certificate]
    signed = sign(etree.fromstring(spec.xml()), idp.key)
    assert verify_element(signed, certificates).get("ID") == "_assertion"
    message = parse_redirect(
        idp.redirect_query("SAMLRequest", idp.logout_request(now=NOW)).encode(), max_bytes=100_000
    )
    assert message.verify_detached(certificates)


def test_either_key_works_during_rotation(idp, spec, other_key):
    signed = sign(etree.fromstring(spec.xml()), idp.key)
    certificates = [other_key.certificate, idp.key.certificate]
    assert verify_element(signed, certificates).get("ID") == "_assertion"


def test_libxmlsec_accepts_our_signatures(sp_key, idp):
    """An independent implementation has to agree with what we send."""
    message = etree.fromstring(idp.logout_request(now=NOW))
    signed = sign_element(message, sp_key, RSA_SHA256)
    assert [etree.QName(child).localname for child in signed][:2] == ["Issuer", "Signature"]
    context = xmlsec.SignatureContext()
    context.key = xmlsec.Key.from_memory(
        sp_key.certificate.public_bytes(Encoding.PEM), xmlsec.KeyFormat.CERT_PEM
    )
    context.register_id(signed, "ID")
    context.verify(signed.find("ds:Signature", NS))


def test_algorithm_must_match_the_key(sp_key, spec):
    ecdsa = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
    with pytest.raises(ConfigurationError, match="could not sign"):
        sign_element(etree.fromstring(spec.xml()), sp_key, ecdsa)


KEY = KeyPair.generate("idp", bits=2048)
IDP = FakeIdP(KEY)
METADATA = parse_idp_metadata(IDP.metadata().encode())
SPEC = AssertionSpec(now=NOW, in_response_to=REQUEST_ID)
SIGNED = {kind: etree.tostring(IDP.response(SPEC, signed=kind)) for kind in ("assertion", "both")}
SIGNED_RESPONSE = etree.tostring(IDP.response(SPEC, signed="response"))


@st.composite
def mangled(draw) -> bytes:
    """Move, copy, delete and forge elements of a signed response at random."""
    root = etree.fromstring(
        draw(st.sampled_from([SIGNED["assertion"], SIGNED["both"], SIGNED_RESPONSE]))
    )
    for _ in range(draw(st.integers(1, 5))):
        nodes = list(root.iter())
        source = nodes[draw(st.integers(0, len(nodes) - 1))]
        target = nodes[draw(st.integers(0, len(nodes) - 1))]
        action = draw(
            st.sampled_from(["copy", "move", "delete", "forge", "rename", "steal-id", "empty"])
        )
        if action == "copy":
            target.insert(draw(st.integers(0, len(target))), copy.deepcopy(source))
        elif action == "move" and target not in source.iter() and source is not root:
            target.insert(draw(st.integers(0, len(target))), source)
        elif action == "delete" and source is not root:
            source.getparent().remove(source)
        elif action == "forge":
            evil = forged(SPEC, draw(st.sampled_from(["_assertion", "_response", "_evil"])))
            target.insert(draw(st.integers(0, len(target))), evil)
        elif action == "rename":
            for name in root.iter(f"{SAML}NameID"):
                name.text = EVIL
                break
        elif action == "empty":
            source.text = None
        elif action == "steal-id":
            source.set("ID", draw(st.sampled_from(["_assertion", "_response"])))
    return etree.tostring(root)


@settings(max_examples=1500, deadline=None)
@given(data=mangled(), strict=st.booleans())
def test_whatever_is_accepted_names_the_user_the_provider_signed(data, strict):
    try:
        result = validate_response(
            InboundMessage("SAMLResponse", data),
            idp=METADATA,
            policy=ReceiverPolicy(
                entity_id="https://app.example.edu/saml/metadata",
                acs_url="https://app.example.edu/saml/acs",
                slo_url="https://app.example.edu/saml/slo",
                require_signed_assertions=strict,
            ),
            expected=ExpectedLogin(request_id=REQUEST_ID, issued_at=NOW),
            now=NOW,
        )
    except SAMLError:
        return
    assert result.user.name_id.value == "albert@example.edu"
    assert result.assertion_id == "_assertion"
    assert result.user.get_all("eduPersonAffiliation") == ("member", "student")
