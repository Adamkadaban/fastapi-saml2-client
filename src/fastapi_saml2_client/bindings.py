"""The HTTP-Redirect and HTTP-POST bindings (Bindings 3.4 and 3.5)."""

import base64
import html
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from hashlib import sha1, sha256
from typing import Final, Literal
from urllib.parse import parse_qsl, quote, unquote_plus

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from .errors import (
    ConfigurationError,
    MalformedMessageError,
    SignatureError,
    UntrustedSignatureError,
)
from .keys import KeyPair, check_public_key, sign_bytes, verify_bytes
from .xml import decode_base64

MessageField = Literal["SAMLRequest", "SAMLResponse"]

_MAX_FORM_FIELDS: Final = 10
_ARTIFACT_TYPE: Final = b"\x00\x04"
_ARTIFACT_BYTES: Final = 44
_REDIRECT_FIELDS: Final = ("SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature")
_DEFLATE_ENCODING: Final = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE"

_SUBMIT_SCRIPT: Final = "document.forms[0].submit()"
_SCRIPT_HASH: Final = base64.b64encode(sha256(_SUBMIT_SCRIPT.encode()).digest()).decode()

FORM_HEADERS: Final[Mapping[str, str]] = {
    # Two directives are left out on purpose. Chrome applies form-action to every redirect that
    # follows the submission, which breaks providers that redirect to their login page. And
    # frame-ancestors would stop Shibboleth, which collects logout responses in iframes.
    "Content-Security-Policy": (
        f"default-src 'none'; script-src 'sha256-{_SCRIPT_HASH}'; base-uri 'none'"
    ),
    "Referrer-Policy": "no-referrer",
}


@dataclass(frozen=True, slots=True)
class InboundMessage:
    """A decoded message together with what is needed to check a detached signature."""

    kind: MessageField
    xml: bytes
    relay_state: str | None = None
    signed_query: bytes | None = None
    signature: bytes | None = None
    signature_algorithm: str | None = None
    via_artifact: bool = False
    """Whether the message came straight from the provider's server and not from a browser."""
    authenticated: bool = False
    """Whether a verified signature around the message already covers it."""

    def verify_detached(self, certificates: Iterable[x509.Certificate]) -> bool:
        """Check the signature in a redirect URL. Returns False if the URL carries none."""
        if self.signature is None or self.signature_algorithm is None or self.signed_query is None:
            return False
        failures = []
        for certificate in certificates:
            try:
                key = check_public_key(certificate.public_key())
                verify_bytes(key, self.signature_algorithm, self.signed_query, self.signature)
            except (SignatureError, ConfigurationError, UnsupportedAlgorithm, ValueError) as exc:
                failures.append(str(exc))
            else:
                return True
        msg = f"redirect signature could not be verified ({'; '.join(failures)})"
        raise UntrustedSignatureError(msg)


@dataclass(frozen=True, slots=True)
class Artifact:
    """A reference to a message that is waiting at the provider's server (Bindings 3.6.4)."""

    value: str
    endpoint_index: int
    source_id: bytes
    relay_state: str | None

    def is_from(self, entity_id: str) -> bool:
        """Whether an entity issued the artifact, going by the hash of its ID."""
        # The specification fixes SHA-1 here. It only selects whom to ask, and proves nothing.
        return self.source_id == sha1(entity_id.encode(), usedforsecurity=False).digest()


def parse_artifact(data: bytes) -> Artifact | None:
    """Read an artifact from a query string or form, or return None if there is none."""
    fields = _fields(data)
    if "SAMLart" not in fields:
        return None
    raw = decode_base64(fields["SAMLart"], "SAMLart")
    if len(raw) != _ARTIFACT_BYTES or raw[:2] != _ARTIFACT_TYPE:
        msg = "SAMLart is not an artifact of type 4"
        raise MalformedMessageError(msg)
    return Artifact(
        value=base64.b64encode(raw).decode(),
        endpoint_index=int.from_bytes(raw[2:4], "big"),
        source_id=raw[4:24],
        relay_state=fields.get("RelayState"),
    )


def redirect_url(
    destination: str,
    kind: MessageField,
    xml: bytes,
    *,
    relay_state: str | None = None,
    sign_with: KeyPair | None = None,
    algorithm: str | None = None,
) -> str:
    """Encode a message into a URL, with a detached signature if a key is given.

    The XML itself must not be signed; this binding signs the query string instead.
    """
    compressor = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    deflated = compressor.compress(xml) + compressor.flush()
    fields = [(kind, base64.b64encode(deflated).decode())]
    if relay_state is not None:
        fields.append(("RelayState", relay_state))
    if sign_with is not None:
        fields.append(("SigAlg", algorithm or sign_with.signature_algorithm))
    query = "&".join(f"{name}={quote(value, safe='')}" for name, value in fields)
    if sign_with is not None:
        signature = sign_bytes(sign_with.private_key, dict(fields)["SigAlg"], query.encode())
        query += f"&Signature={quote(base64.b64encode(signature).decode(), safe='')}"
    return f"{destination}{'&' if '?' in destination else '?'}{query}"


def parse_redirect(query: bytes, *, max_bytes: int) -> InboundMessage:
    """Decode a message from a raw query string.

    The signature covers the exact octets the sender produced, so the still-encoded values are
    kept. Decoding and re-encoding them would break valid signatures.
    """
    if len(query) > 2 * max_bytes:
        msg = f"the query string is larger than {2 * max_bytes} bytes"
        raise MalformedMessageError(msg)
    raw: dict[str, str] = {}
    try:
        pairs = [pair.partition("=") for pair in query.decode("ascii").split("&")]
    except UnicodeDecodeError as exc:
        msg = "the query string is not ASCII"
        raise MalformedMessageError(msg) from exc
    for name, _, value in pairs:
        if name in raw:
            msg = f"the query string repeats {name}"
            raise MalformedMessageError(msg)
        if name in _REDIRECT_FIELDS:
            raw[name] = value
        elif name == "SAMLEncoding" and unquote_plus(value) != _DEFLATE_ENCODING:
            msg = "the redirect uses an unknown SAMLEncoding"
            raise MalformedMessageError(msg)
    kind = _message_kind(raw)
    signed_names = (kind, "RelayState", "SigAlg")
    has_signature = "Signature" in raw or "SigAlg" in raw
    if has_signature and not {"Signature", "SigAlg"} <= raw.keys():
        msg = "Signature and SigAlg must appear together"
        raise MalformedMessageError(msg)
    return InboundMessage(
        kind=kind,
        xml=_inflate(decode_base64(unquote_plus(raw[kind]), kind), max_bytes),
        relay_state=unquote_plus(raw["RelayState"]) if "RelayState" in raw else None,
        signed_query="&".join(f"{n}={raw[n]}" for n in signed_names if n in raw).encode()
        if has_signature
        else None,
        signature=decode_base64(unquote_plus(raw["Signature"]), "Signature")
        if has_signature
        else None,
        signature_algorithm=unquote_plus(raw["SigAlg"]) if has_signature else None,
    )


def _inflate(data: bytes, max_bytes: int) -> bytes:
    decompressor = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
    try:
        xml = decompressor.decompress(data, max_bytes)
    except zlib.error as exc:
        msg = "the message is not valid DEFLATE data"
        raise MalformedMessageError(msg) from exc
    if not decompressor.eof or decompressor.unused_data:
        msg = f"the message is truncated, has trailing data or exceeds {max_bytes} bytes"
        raise MalformedMessageError(msg)
    return xml


def parse_form(body: bytes) -> InboundMessage:
    """Decode a message from an ``application/x-www-form-urlencoded`` body."""
    fields = _fields(body)
    kind = _message_kind(fields)
    return InboundMessage(
        kind=kind, xml=decode_base64(fields[kind], kind), relay_state=fields.get("RelayState")
    )


def _fields(data: bytes) -> dict[str, str]:
    try:
        pairs = parse_qsl(
            data.decode("ascii"),
            keep_blank_values=True,
            max_num_fields=_MAX_FORM_FIELDS,
            errors="strict",
        )
    except ValueError as exc:
        msg = "the request body is not a valid form"
        raise MalformedMessageError(msg) from exc
    fields = dict(pairs)
    if len(fields) != len(pairs):
        msg = "the form repeats a field"
        raise MalformedMessageError(msg)
    return fields


def _message_kind(fields: Mapping[str, str]) -> MessageField:
    has_request, has_response = "SAMLRequest" in fields, "SAMLResponse" in fields
    if has_request == has_response:
        msg = "expected exactly one of SAMLRequest and SAMLResponse"
        raise MalformedMessageError(msg)
    return "SAMLRequest" if has_request else "SAMLResponse"


def post_form(
    destination: str, kind: MessageField, xml: bytes, *, relay_state: str | None = None
) -> str:
    """Render a page that submits a message to the identity provider.

    Send it with :data:`FORM_HEADERS`. Without JavaScript, the user sees a button instead.
    """
    fields = {kind: base64.b64encode(xml).decode()}
    if relay_state is not None:
        fields["RelayState"] = relay_state
    inputs = "".join(
        f'<input type="hidden" name="{name}" value="{html.escape(value)}">'
        for name, value in fields.items()
    )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Continue</title></head>'
        f'<body><form method="post" action="{html.escape(destination)}">{inputs}'
        '<noscript><p>Select Continue to go on.</p><button type="submit">Continue</button>'
        f"</noscript></form><script>{_SUBMIT_SCRIPT}</script></body></html>"
    )
