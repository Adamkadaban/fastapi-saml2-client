"""An identity provider for tests that can also be told to misbehave.

It builds XML from templates and shares no code with the package, so a mistake in the package
cannot cancel itself out here. XML signatures and encryption come from libxmlsec1 for that reason.
"""

import base64
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

import xmlsec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from lxml import etree

from fastapi_saml2_client import KeyPair

NS = {
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "xenc": "http://www.w3.org/2001/04/xmlenc#",
}
XMLNS = " ".join(f'xmlns:{prefix}="{uri}"' for prefix, uri in NS.items() if prefix != "md")
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
ARTIFACT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
SOAP = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

SP_ENTITY_ID = "https://app.example.edu/saml/metadata"
ACS_URL = "https://app.example.edu/saml/acs"
SLO_URL = "https://app.example.edu/saml/slo"


def stamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def attributes_xml(attributes: dict[str, list[str]]) -> str:
    return "".join(
        f"<saml:Attribute Name={quoteattr(name)}>"
        + "".join(f"<saml:AttributeValue>{escape(v)}</saml:AttributeValue>" for v in values)
        + "</saml:Attribute>"
        for name, values in attributes.items()
    )


@dataclass
class AssertionSpec:
    """Every value of an assertion that a test may want to get wrong. None omits it."""

    now: datetime
    in_response_to: str | None
    assertion_id: str = "_assertion"
    version: str = "2.0"
    issuer: str = "https://idp.example.edu"
    issuer_attributes: str = ""
    issue_instant: datetime | None = None
    name_id: str | None = "albert@example.edu"
    name_id_attributes: str = 'Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"'
    subject_extra: str = ""
    method: str = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
    recipient: str | None = ACS_URL
    confirmation_extra: str = ""
    confirmation_expires: datetime | None = None
    confirmations: str | None = None
    not_before: datetime | None = None
    not_on_or_after: datetime | None = None
    audiences: tuple[tuple[str, ...], ...] = ((SP_ENTITY_ID,),)
    conditions_extra: str = ""
    conditions: str | None = None
    authn_instant: datetime | None = None
    session_index: str | None = "session-1"
    session_not_on_or_after: datetime | None = None
    authn_context: str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    authn_statement: str | None = None
    attributes: dict[str, list[str]] = field(
        default_factory=lambda: {
            "urn:oid:0.9.2342.19200300.100.1.3": ["albert@example.edu"],
            "urn:oid:1.3.6.1.4.1.5923.1.1.1.1": ["member", "student"],
        }
    )
    attribute_statement: str | None = None

    def xml(self) -> str:
        now, minutes = self.now, timedelta(minutes=5)
        irt = f' InResponseTo="{self.in_response_to}"' if self.in_response_to else ""
        recipient = f' Recipient="{self.recipient}"' if self.recipient else ""
        confirmations = self.confirmations
        if confirmations is None:
            expires = stamp(self.confirmation_expires or now + minutes)
            confirmations = (
                f'<saml:SubjectConfirmation Method="{self.method}"><saml:SubjectConfirmationData'
                f'{irt}{recipient} NotOnOrAfter="{expires}"'
                f"{self.confirmation_extra}/></saml:SubjectConfirmation>"
            )
        name_id = (
            ""
            if self.name_id is None
            else f"<saml:NameID {self.name_id_attributes}>{escape(self.name_id)}</saml:NameID>"
        )
        conditions = self.conditions
        if conditions is None:
            restrictions = "".join(
                "<saml:AudienceRestriction>"
                + "".join(f"<saml:Audience>{a}</saml:Audience>" for a in group)
                + "</saml:AudienceRestriction>"
                for group in self.audiences
            )
            conditions = (
                f'<saml:Conditions NotBefore="{stamp(self.not_before or now)}" '
                f'NotOnOrAfter="{stamp(self.not_on_or_after or now + minutes)}">'
                f"{restrictions}{self.conditions_extra}</saml:Conditions>"
            )
        statement = self.authn_statement
        if statement is None:
            index = f' SessionIndex="{self.session_index}"' if self.session_index else ""
            ends = self.session_not_on_or_after
            ends_attribute = f' SessionNotOnOrAfter="{stamp(ends)}"' if ends else ""
            statement = (
                f'<saml:AuthnStatement AuthnInstant="{stamp(self.authn_instant or now)}"'
                f"{index}{ends_attribute}><saml:AuthnContext><saml:AuthnContextClassRef>"
                f"{self.authn_context}</saml:AuthnContextClassRef></saml:AuthnContext>"
                "</saml:AuthnStatement>"
            )
        attributes = self.attribute_statement
        if attributes is None:
            attributes = (
                f"<saml:AttributeStatement>{attributes_xml(self.attributes)}"
                "</saml:AttributeStatement>"
                if self.attributes
                else ""
            )
        return (
            f'<saml:Assertion {XMLNS} ID="{self.assertion_id}" Version="{self.version}" '
            f'IssueInstant="{stamp(self.issue_instant or now)}">'
            f"<saml:Issuer{self.issuer_attributes}>{self.issuer}</saml:Issuer>"
            f"<saml:Subject>{name_id}{self.subject_extra}{confirmations}</saml:Subject>"
            f"{conditions}{statement}{attributes}</saml:Assertion>"
        )


def xmlsec_key(pair: KeyPair) -> xmlsec.Key:
    pem = pair.private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return xmlsec.Key.from_memory(pem, xmlsec.KeyFormat.PEM)


def sign(
    element: etree._Element,
    pair: KeyPair,
    *,
    c14n=xmlsec.Transform.EXCL_C14N,
    reference_c14n=xmlsec.Transform.EXCL_C14N,
    method=xmlsec.Transform.RSA_SHA256,
    digest=xmlsec.Transform.SHA256,
    enveloped: bool = True,
    uri: str | None = None,
    prefixes: list[str] | None = None,
) -> etree._Element:
    """Sign an element in place with libxmlsec1 and return a copy that is safe to search.

    lxml cannot find nodes that libxmlsec1 created, because their names are not in its dictionary.
    """
    signature = xmlsec.template.create(element, c14n, method, ns="ds")
    issuer = element.find("saml:Issuer", NS)
    element.insert(0 if issuer is None else element.index(issuer) + 1, signature)
    reference = xmlsec.template.add_reference(
        signature, digest, uri=f"#{element.get('ID')}" if uri is None else uri
    )
    if enveloped:
        xmlsec.template.add_transform(reference, xmlsec.Transform.ENVELOPED)
    if reference_c14n is not None:
        transform = xmlsec.template.add_transform(reference, reference_c14n)
        if prefixes:
            xmlsec.template.transform_add_c14n_inclusive_namespaces(transform, prefixes)
    context = xmlsec.SignatureContext()
    context.key = xmlsec_key(pair)
    context.register_id(element, "ID")
    context.sign(signature)
    return etree.fromstring(etree.tostring(element))


def encrypt(
    element: etree._Element,
    recipient: KeyPair,
    *,
    wrapper: str = "EncryptedAssertion",
    method=xmlsec.Transform.AES256_GCM,
    key_bits: int = 256,
    transport=xmlsec.Transform.RSA_OAEP,
    sibling_key: bool = False,
    in_place: bool = False,
) -> etree._Element:
    """Encrypt an element with libxmlsec1 and return the wrapper around the ciphertext."""
    manager = xmlsec.KeysManager()
    manager.add_key(
        xmlsec.Key.from_memory(
            recipient.certificate.public_bytes(Encoding.PEM), xmlsec.KeyFormat.CERT_PEM
        )
    )
    holder = etree.Element(f"{{{NS['saml']}}}{wrapper}", nsmap={"saml": NS["saml"]})
    template = xmlsec.template.encrypted_data_create(
        holder, method, type=xmlsec.EncryptionType.ELEMENT, ns="xenc"
    )
    xmlsec.template.encrypted_data_ensure_cipher_value(template)
    key_info = xmlsec.template.encrypted_data_ensure_key_info(template, ns="ds")
    encrypted_key = xmlsec.template.add_encrypted_key(key_info, transport)
    xmlsec.template.encrypted_data_ensure_cipher_value(encrypted_key)
    context = xmlsec.EncryptionContext(manager)
    key_type = xmlsec.KeyData.DES if method == xmlsec.Transform.DES3 else xmlsec.KeyData.AES
    context.key = xmlsec.Key.generate(key_type, key_bits, xmlsec.KeyDataType.SESSION)
    if in_place:
        # The ciphertext then relies on the namespaces that the parent declares.
        element.getparent().replace(element, holder)
        holder.append(element)
        document = element
    else:
        document = etree.fromstring(etree.tostring(element))
        parent = etree.Element("parent")
        parent.append(document)
    encrypted = context.encrypt_xml(template, document)
    holder.append(encrypted)
    if sibling_key:
        info = encrypted.find("ds:KeyInfo", NS)
        holder.append(info.find("xenc:EncryptedKey", NS))
        encrypted.remove(info)
    return holder


@dataclass
class FakeIdP:
    key: KeyPair
    entity_id: str = "https://idp.example.edu"
    sso_url: str = "https://idp.example.edu/sso"
    slo_url: str = "https://idp.example.edu/slo"

    def metadata(
        self,
        *,
        entity_attributes: str = "",
        role_attributes: str = "",
        certificates: list[KeyPair] | None = None,
        sso_bindings: tuple[str, ...] = (REDIRECT, POST),
        slo: str | None = None,
        key_use: str = 'use="signing"',
        artifact: str = "",
    ) -> str:
        keys = "".join(
            f"<md:KeyDescriptor {key_use}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
            f"{base64.b64encode(k.certificate.public_bytes(Encoding.DER)).decode()}"
            "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
            for k in ([self.key] if certificates is None else certificates)
        )
        if slo is None:
            slo = "".join(
                f'<md:SingleLogoutService Binding="{b}" Location="{self.slo_url}"/>'
                for b in (REDIRECT, POST)
            )
        sso = "".join(
            f'<md:SingleSignOnService Binding="{b}" Location="{self.sso_url}"/>'
            for b in sso_bindings
        )
        return (
            f'<md:EntityDescriptor xmlns:md="{NS["md"]}" xmlns:ds="{NS["ds"]}" ID="_md" '
            f'entityID="{self.entity_id}" {entity_attributes}>'
            f'<md:IDPSSODescriptor protocolSupportEnumeration="{NS["samlp"]}" {role_attributes}>'
            f"{keys}{artifact}{slo}{sso}</md:IDPSSODescriptor></md:EntityDescriptor>"
        )

    def response(
        self,
        spec: AssertionSpec,
        *,
        signed: str = "assertion",
        key: KeyPair | None = None,
        encrypt_for: KeyPair | None = None,
        encryption: dict | None = None,
        response_id: str = "_response",
        version: str = "2.0",
        destination: str | None = ACS_URL,
        issuer: str | None = None,
        in_response_to: str | None = "",
        status: str | None = None,
        body: str | None = None,
    ) -> etree._Element:
        """Build a response. ``signed`` names what to sign: assertion, response, both or none."""
        key = key or self.key
        irt = spec.in_response_to if in_response_to == "" else in_response_to
        irt_attribute = f' InResponseTo="{irt}"' if irt else ""
        destination_attribute = f' Destination="{destination}"' if destination else ""
        status = status or f'<samlp:StatusCode Value="{SUCCESS}"/>'
        root = etree.fromstring(
            f'<samlp:Response {XMLNS} ID="{response_id}" Version="{version}" '
            f'IssueInstant="{stamp(spec.now)}"{destination_attribute}{irt_attribute}>'
            f"<saml:Issuer>{self.entity_id if issuer is None else issuer}</saml:Issuer>"
            f"<samlp:Status>{status}</samlp:Status>{body or ''}</samlp:Response>"
        )
        if body is None:
            assertion = etree.fromstring(spec.xml())
            if signed in {"assertion", "both"}:
                assertion = sign(assertion, key)
            if encrypt_for is not None:
                assertion = encrypt(assertion, encrypt_for, **(encryption or {}))
            root.append(assertion)
        if signed in {"response", "both"}:
            root = sign(root, key)
        return root

    def logout_request(
        self,
        *,
        now: datetime,
        name_id: str = "albert@example.edu",
        session_indexes: tuple[str, ...] = ("session-1",),
        request_id: str = "_logout",
        destination: str = SLO_URL,
        issuer: str | None = None,
        expires: datetime | None = None,
        subject: str | None = None,
    ) -> str:
        expiry = f' NotOnOrAfter="{stamp(expires)}"' if expires else ""
        subject = subject if subject is not None else f"<saml:NameID>{name_id}</saml:NameID>"
        indexes = "".join(f"<samlp:SessionIndex>{i}</samlp:SessionIndex>" for i in session_indexes)
        return (
            f'<samlp:LogoutRequest {XMLNS} ID="{request_id}" Version="2.0" '
            f'IssueInstant="{stamp(now)}" Destination="{destination}"{expiry}>'
            f"<saml:Issuer>{issuer or self.entity_id}</saml:Issuer>{subject}{indexes}"
            "</samlp:LogoutRequest>"
        )

    def logout_response(
        self,
        *,
        now: datetime,
        in_response_to: str,
        status: str = SUCCESS,
        detail: str | None = None,
    ) -> str:
        nested = f'<samlp:StatusCode Value="{detail}"/>' if detail else ""
        return (
            f'<samlp:LogoutResponse {XMLNS} ID="_answer" Version="2.0" '
            f'IssueInstant="{stamp(now)}" Destination="{SLO_URL}" InResponseTo="{in_response_to}">'
            f"<saml:Issuer>{self.entity_id}</saml:Issuer><samlp:Status>"
            f'<samlp:StatusCode Value="{status}">{nested}</samlp:StatusCode></samlp:Status>'
            "</samlp:LogoutResponse>"
        )

    def redirect_query(
        self,
        kind: str,
        xml: str,
        *,
        relay_state: str | None = None,
        key: KeyPair | None = None,
        signed: bool = True,
    ) -> str:
        """Encode a message for HTTP-Redirect, signing the query string by hand."""
        deflated = zlib.compress(xml.encode())[2:-4]
        query = f"{kind}={quote(base64.b64encode(deflated).decode(), safe='')}"
        if relay_state is not None:
            query += f"&RelayState={quote(relay_state, safe='')}"
        if not signed:
            return query
        query += f"&SigAlg={quote(RSA_SHA256, safe='')}"
        signature = (key or self.key).private_key.sign(
            query.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{query}&Signature={quote(base64.b64encode(signature).decode(), safe='')}"


def form(element: etree._Element, kind: str = "SAMLResponse") -> dict[str, str]:
    return {kind: base64.b64encode(etree.tostring(element)).decode()}
