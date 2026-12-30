"""The SOAP binding, which carries messages between the two servers (Bindings 3.2)."""

from typing import Final

from lxml import etree

from .constants import NS_SOAP
from .errors import MalformedMessageError, ValidationError
from .xml import Element, local_name, optional_child, parse_xml, required_child, serialize

CONTENT_TYPE: Final = "text/xml; charset=utf-8"
REQUEST_HEADERS: Final = {
    "Content-Type": CONTENT_TYPE,
    "SOAPAction": '"http://www.oasis-open.org/committees/security"',
    "Cache-Control": "no-cache, no-store",
}

_MUST_UNDERSTAND: Final = f"{{{NS_SOAP}}}mustUnderstand"


def wrap(message: Element) -> bytes:
    """Put a message into an envelope."""
    envelope = etree.Element(f"{{{NS_SOAP}}}Envelope", nsmap={"soap": NS_SOAP})
    etree.SubElement(envelope, f"{{{NS_SOAP}}}Body").append(message)
    return etree.tostring(envelope, xml_declaration=True, encoding="UTF-8")


def unwrap(data: bytes, *, max_bytes: int) -> bytes:
    """Return the message in an envelope as a document of its own."""
    envelope = parse_xml(data, max_bytes=max_bytes)
    if envelope.tag != f"{{{NS_SOAP}}}Envelope":
        msg = f"expected a SOAP envelope but received {local_name(envelope)}"
        raise MalformedMessageError(msg)
    header = optional_child(envelope, "soap", "Header")
    for entry in () if header is None else header:
        if entry.get(_MUST_UNDERSTAND) in {"1", "true"}:
            msg = f"the SOAP header {local_name(entry)} is not supported"
            raise ValidationError(msg)
    body = required_child(envelope, "soap", "Body")
    if len(body) != 1:
        msg = f"expected one message in the SOAP body but found {len(body)}"
        raise MalformedMessageError(msg)
    if body[0].tag == f"{{{NS_SOAP}}}Fault":
        reason = body[0].findtext("faultstring") or "no reason given"
        msg = f"the identity provider answered with a SOAP fault: {reason}"
        raise ValidationError(msg)
    return serialize(body[0])


def fault(reason: str) -> bytes:
    """Build the answer to a request that was not accepted."""
    element = etree.Element(f"{{{NS_SOAP}}}Fault", nsmap={"soap": NS_SOAP})
    etree.SubElement(element, "faultcode").text = "soap:Client"
    etree.SubElement(element, "faultstring").text = reason
    return wrap(element)
