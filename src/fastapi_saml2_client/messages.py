"""Building the messages a service provider sends."""

from collections.abc import Sequence
from datetime import datetime

from lxml import etree

from .constants import (
    LOGOUT_REASON_USER,
    NAMEID_ENTITY,
    NAMEID_TRANSIENT,
    NSMAP,
    STATUS_SUCCESS,
)
from .models import NameID
from .xml import Element, format_datetime, qname


def _message(
    name: str, *, message_id: str, now: datetime, destination: str | None, issuer: str
) -> Element:
    root = etree.Element(
        qname("samlp", name),
        {
            "ID": message_id,
            "Version": "2.0",
            "IssueInstant": format_datetime(now),
        },
        {"samlp": NSMAP["samlp"], "saml": NSMAP["saml"]},
    )
    if destination is not None:
        root.set("Destination", destination)
    etree.SubElement(root, qname("saml", "Issuer")).text = issuer
    return root


def build_authn_request(
    *,
    request_id: str,
    now: datetime,
    destination: str,
    issuer: str,
    acs_url: str,
    response_binding: str,
    name_id_format: str | None = None,
    authn_contexts: Sequence[str] = (),
    force_authn: bool = False,
    is_passive: bool = False,
    request_attributes: bool = False,
) -> Element:
    """Build an AuthnRequest (Core 3.4.1)."""
    root = _message(
        "AuthnRequest", message_id=request_id, now=now, destination=destination, issuer=issuer
    )
    root.set("AssertionConsumerServiceURL", acs_url)
    root.set("ProtocolBinding", response_binding)
    if force_authn:
        root.set("ForceAuthn", "true")
    if is_passive:
        root.set("IsPassive", "true")
    if request_attributes:
        root.set("AttributeConsumingServiceIndex", "0")
    policy = etree.SubElement(root, qname("samlp", "NameIDPolicy"))
    if name_id_format != NAMEID_TRANSIENT:
        # Transient identifiers are always new, and errata E14 forbids it for them.
        policy.set("AllowCreate", "true")
    if name_id_format:
        policy.set("Format", name_id_format)
    if authn_contexts:
        requested = etree.SubElement(
            root, qname("samlp", "RequestedAuthnContext"), {"Comparison": "exact"}
        )
        for context in authn_contexts:
            etree.SubElement(requested, qname("saml", "AuthnContextClassRef")).text = context
    return root


def build_logout_request(
    *,
    request_id: str,
    now: datetime,
    not_on_or_after: datetime,
    destination: str,
    issuer: str,
    name_id: NameID,
    session_index: str | None,
) -> Element:
    """Build a LogoutRequest for one user (Core 3.7.1)."""
    root = _message(
        "LogoutRequest", message_id=request_id, now=now, destination=destination, issuer=issuer
    )
    root.set("NotOnOrAfter", format_datetime(not_on_or_after))
    root.set("Reason", LOGOUT_REASON_USER)
    element = etree.SubElement(root, qname("saml", "NameID"))
    element.text = name_id.value
    for attribute, value in (
        ("Format", name_id.format),
        ("NameQualifier", name_id.name_qualifier),
        ("SPNameQualifier", name_id.sp_name_qualifier),
        ("SPProvidedID", name_id.sp_provided_id),
    ):
        if value is not None:
            element.set(attribute, value)
    if session_index is not None:
        etree.SubElement(root, qname("samlp", "SessionIndex")).text = session_index
    return root


def build_logout_response(
    *,
    response_id: str,
    now: datetime,
    destination: str | None,
    issuer: str,
    in_response_to: str,
) -> Element:
    """Build a successful LogoutResponse (Core 3.7.2)."""
    root = _message(
        "LogoutResponse", message_id=response_id, now=now, destination=destination, issuer=issuer
    )
    root.set("InResponseTo", in_response_to)
    root[0].set("Format", NAMEID_ENTITY)
    status = etree.SubElement(root, qname("samlp", "Status"))
    etree.SubElement(status, qname("samlp", "StatusCode"), {"Value": STATUS_SUCCESS})
    return root


def build_artifact_resolve(
    *, request_id: str, now: datetime, destination: str, issuer: str, artifact: str
) -> Element:
    """Build the request that exchanges an artifact for a message (Core 3.5.1)."""
    root = _message(
        "ArtifactResolve", message_id=request_id, now=now, destination=destination, issuer=issuer
    )
    etree.SubElement(root, qname("samlp", "Artifact")).text = artifact
    return root
