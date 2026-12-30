"""Hardened XML parsing and the small set of schema types SAML relies on."""

import base64
import binascii
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Final

from lxml import etree

from .constants import NSMAP
from .errors import MalformedMessageError

Element = etree._Element  # noqa: SLF001 - lxml has no public name for its element type

_DATETIME: Final = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,12}))?(?:Z|\+00:00)", re.ASCII
)
_DURATION: Final = re.compile(
    r"P(?=.)(?:(\d{1,9})Y)?(?:(\d{1,9})M)?(?:(\d{1,9})D)?"
    r"(?:T(?=.)(?:(\d{1,9})H)?(?:(\d{1,9})M)?(?:(\d{1,9})(?:\.\d+)?S)?)?",
    re.ASCII,
)
_XML_SPACE: Final = " \t\r\n"
_MAX_NAMESPACES: Final = 100
_MAX_NAMESPACE_LENGTH: Final = 256
_MAX_ATTRIBUTES: Final = 100


def parse_xml(data: bytes, *, max_bytes: int, allow_comments: bool = False) -> Element:
    """Parse untrusted XML with DTDs, entities and network access disabled.

    Comments and processing instructions are rejected in protocol messages. No identity provider
    emits them, and they have been used to split text nodes so that signature validation and
    identity extraction disagree. Metadata legitimately contains comments, so there they are
    dropped instead.
    """
    if len(data) > max_bytes:
        msg = f"XML document is larger than {max_bytes} bytes"
        raise MalformedMessageError(msg)
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        remove_comments=allow_comments,
        remove_pis=allow_comments,
    )
    try:
        root = etree.fromstring(data, parser)
    except (etree.XMLSyntaxError, ValueError) as exc:
        msg = f"document is not well-formed XML: {exc}"
        raise MalformedMessageError(msg) from exc
    docinfo = root.getroottree().docinfo
    if docinfo.doctype or docinfo.internalDTD is not None:
        msg = "document type declarations are not allowed"
        raise MalformedMessageError(msg)
    # iter() stays inside the root element, so its siblings need a separate check.
    outside = root.getprevious() is not None or root.getnext() is not None
    if outside or any(not isinstance(node.tag, str) for node in root.iter()):
        msg = "comments, processing instructions and entities are not allowed"
        raise MalformedMessageError(msg)
    if any(len(node.attrib) > _MAX_ATTRIBUTES for node in root.iter()):
        msg = f"an element has more than {_MAX_ATTRIBUTES} attributes"
        raise MalformedMessageError(msg)
    _limit_namespaces(root)
    return root


def _limit_namespaces(root: Element) -> None:
    """Refuse documents that would take quadratic time or memory to copy or canonicalize.

    Canonicalization repeats a namespace on every sibling that uses it, so one long name and many
    short elements would grow a thousandfold.
    """
    in_scope = 0
    for event, declared in etree.iterwalk(root, events=("start-ns", "end-ns")):
        if declared is not None and len(declared[1]) > _MAX_NAMESPACE_LENGTH:
            msg = f"a namespace is longer than {_MAX_NAMESPACE_LENGTH} characters"
            raise MalformedMessageError(msg)
        in_scope += 1 if event == "start-ns" else -1
        if in_scope > _MAX_NAMESPACES:
            msg = f"more than {_MAX_NAMESPACES} namespaces are declared at once"
            raise MalformedMessageError(msg)


def qname(prefix: str, name: str) -> str:
    """Return the Clark-notation name for ``prefix:name`` using the standard SAML prefixes."""
    return f"{{{NSMAP[prefix]}}}{name}"


def children(element: Element, prefix: str, name: str) -> list[Element]:
    """Return the direct children called ``prefix:name``."""
    return element.findall(qname(prefix, name))


def optional_child(element: Element, prefix: str, name: str) -> Element | None:
    """Return the only direct child called ``prefix:name``, or None if there is none."""
    found = children(element, prefix, name)
    if len(found) > 1:
        msg = f"{local_name(element)} contains more than one {name}"
        raise MalformedMessageError(msg)
    return found[0] if found else None


def required_child(element: Element, prefix: str, name: str) -> Element:
    """Return the only direct child called ``prefix:name``."""
    found = optional_child(element, prefix, name)
    if found is None:
        msg = f"{local_name(element)} does not contain {name}"
        raise MalformedMessageError(msg)
    return found


def local_name(element: Element) -> str:
    """Return an element's name without its namespace."""
    return etree.QName(element).localname


def text_of(element: Element) -> str:
    """Return the text of an element that must contain nothing but text."""
    if len(element):
        msg = f"{local_name(element)} must contain only text"
        raise MalformedMessageError(msg)
    return (element.text or "").strip(_XML_SPACE)


def required_text(element: Element) -> str:
    """Return the text of an element that must not be empty."""
    value = text_of(element)
    if not value:
        msg = f"{local_name(element)} is empty"
        raise MalformedMessageError(msg)
    return value


def required_attribute(element: Element, name: str) -> str:
    """Return an attribute that must be present and not empty."""
    value = element.get(name)
    if not value:
        msg = f"{local_name(element)} is missing the {name} attribute"
        raise MalformedMessageError(msg)
    return value


def decode_base64(value: str | bytes, what: str) -> bytes:
    """Decode standard base64, ignoring the line breaks that many senders insert."""
    raw = value.encode("ascii", "replace") if isinstance(value, str) else value
    try:
        return base64.b64decode(b"".join(raw.split()), validate=True)
    except binascii.Error as exc:
        msg = f"{what} is not valid base64"
        raise MalformedMessageError(msg) from exc


def parse_datetime(value: str) -> datetime:
    """Parse an ``xs:dateTime``, which SAML requires to be in UTC (Core 1.3.3)."""
    match = _DATETIME.fullmatch(value.strip(_XML_SPACE))
    if match is None:
        msg = f"{value!r} is not a UTC timestamp"
        raise MalformedMessageError(msg)
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    microsecond = int((match[7] or "").ljust(6, "0")[:6])
    try:
        return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=UTC)
    except ValueError as exc:
        msg = f"{value!r} is not a valid timestamp"
        raise MalformedMessageError(msg) from exc


def datetime_attribute(element: Element, name: str) -> datetime | None:
    """Parse an optional timestamp attribute."""
    value = element.get(name)
    return None if value is None else parse_datetime(value)


def format_datetime(value: datetime) -> str:
    """Format an aware datetime as a UTC ``xs:dateTime`` with whole seconds."""
    return value.astimezone(UTC).replace(microsecond=0, tzinfo=None).isoformat() + "Z"


def parse_duration(value: str) -> timedelta:
    """Parse a non-negative ``xs:duration``. Years and months are approximated."""
    match = _DURATION.fullmatch(value.strip(_XML_SPACE))
    if match is None:
        msg = f"{value!r} is not a valid duration"
        raise MalformedMessageError(msg)
    years, months, days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    try:
        return timedelta(
            days=years * 365 + months * 30 + days, hours=hours, minutes=minutes, seconds=seconds
        )
    except OverflowError:
        return timedelta.max


def new_id() -> str:
    """Return a message ID with 160 bits of randomness, as Core 1.3.4 recommends.

    The leading underscore makes it a valid ``xs:ID``, which must not start with a digit.
    """
    return f"_{secrets.token_hex(20)}"


def serialize(element: Element) -> bytes:
    """Serialize an element as UTF-8 without a declaration or trailing text."""
    return etree.tostring(element, encoding="UTF-8", xml_declaration=False, with_tail=False)
