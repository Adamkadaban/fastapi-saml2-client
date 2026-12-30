"""Reading identity provider metadata and publishing service provider metadata."""

import asyncio
import base64
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Literal, Protocol, TypeVar
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree
from pydantic import BaseModel, ConfigDict

from .constants import (
    ATTRNAME_URI,
    BINDING_ARTIFACT,
    BINDING_POST,
    BINDING_REDIRECT,
    BINDING_SOAP,
    NS_SAMLP,
    NS_XML,
    NSMAP,
)
from .encryption import supported_encryption_methods
from .errors import BackChannelError, ConfigurationError, MetadataError, SAMLError, for_log
from .http import exchange
from .keys import KeyPair
from .signature import sign_element, verify_element
from .xml import (
    Element,
    children,
    datetime_attribute,
    decode_base64,
    local_name,
    new_id,
    parse_duration,
    parse_xml,
    qname,
    required_attribute,
    text_of,
)

T = TypeVar("T")

DEFAULT_MAX_METADATA_BYTES: Final = 5 * 1024 * 1024
_MIN_INTERVAL: Final = timedelta(minutes=1)

logger = logging.getLogger(__name__)
_REFRESH_BEFORE_EXPIRY: Final = timedelta(minutes=5)
_LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1"})


def is_loopback_http(url: str) -> bool:
    """Whether a URL uses plain HTTP to this machine, which is safe during development."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "http" and parts.hostname in _LOOPBACK


@dataclass(frozen=True, slots=True)
class Endpoint:
    """A protocol endpoint of the identity provider."""

    binding: str
    location: str
    response_location: str | None = None

    @property
    def response_url(self) -> str:
        """Where responses go, which can differ from where requests go (Metadata 2.2.2)."""
        return self.response_location or self.location


@dataclass(frozen=True, slots=True)
class IdPMetadata:
    """What a service provider needs to know about an identity provider."""

    entity_id: str
    certificates: tuple[x509.Certificate, ...]
    sso_endpoints: tuple[Endpoint, ...]
    slo_endpoints: tuple[Endpoint, ...] = ()
    artifact_services: tuple[tuple[int, str], ...] = ()
    """Index and URL of each service that exchanges artifacts for messages."""
    want_authn_requests_signed: bool = False
    valid_until: datetime | None = None
    cache_duration: timedelta | None = None

    def sso_endpoint(self, binding: str) -> Endpoint | None:
        """Return the first single sign-on endpoint that uses a binding."""
        return _first(self.sso_endpoints, binding)

    def slo_endpoint(self, *bindings: str) -> Endpoint | None:
        """Return a single logout endpoint, trying the bindings in order."""
        return next(filter(None, (_first(self.slo_endpoints, b) for b in bindings)), None)

    def artifact_service(self, index: int) -> str | None:
        """Return the URL of the artifact resolution service with an index."""
        return dict(self.artifact_services).get(index)

    def is_expired(self, now: datetime) -> bool:
        """Whether the metadata must no longer be used."""
        return self.valid_until is not None and now >= self.valid_until

    def check_valid(self, now: datetime) -> None:
        """Raise MetadataError if the metadata has expired."""
        if self.valid_until is not None and self.is_expired(now):
            msg = f"metadata for {self.entity_id} expired at {self.valid_until.isoformat()}"
            raise MetadataError(msg)


def _first(endpoints: Sequence[Endpoint], binding: str) -> Endpoint | None:
    return next((endpoint for endpoint in endpoints if endpoint.binding == binding), None)


def parse_idp_metadata(
    data: bytes,
    *,
    entity_id: str | None = None,
    signing_certificates: Sequence[x509.Certificate] = (),
    max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
) -> IdPMetadata:
    """Parse an EntityDescriptor, or pick one entity out of an EntitiesDescriptor.

    If ``signing_certificates`` are given, the document's root element must be signed by one of
    them. ``entity_id`` is required when the document describes more than one identity provider.
    """
    try:
        root = parse_xml(data, max_bytes=max_bytes, allow_comments=True)
        if signing_certificates:
            root = verify_element(root, signing_certificates)
        entity, role = _select_entity(root, entity_id)
        certificates = tuple(
            certificate
            for descriptor in children(role, "md", "KeyDescriptor")
            if descriptor.get("use", "signing") == "signing"
            for certificate in _certificates(descriptor)
        )
        chain = [*reversed(list(entity.iterancestors())), entity, role]
        return IdPMetadata(
            entity_id=required_attribute(entity, "entityID"),
            certificates=_require(certificates, "a signing certificate"),
            sso_endpoints=_require(_endpoints(role, "SingleSignOnService"), "a usable SSO URL"),
            slo_endpoints=_endpoints(role, "SingleLogoutService"),
            artifact_services=_artifact_services(role),
            want_authn_requests_signed=role.get("WantAuthnRequestsSigned") in {"true", "1"},
            valid_until=min(
                filter(None, (datetime_attribute(node, "validUntil") for node in chain)),
                default=None,
            ),
            cache_duration=min(
                (parse_duration(value) for node in chain if (value := node.get("cacheDuration"))),
                default=None,
            ),
        )
    except MetadataError:
        raise
    except SAMLError as exc:
        msg = f"identity provider metadata was rejected: {exc}"
        raise MetadataError(msg) from exc


def _require(found: tuple[T, ...], what: str) -> tuple[T, ...]:
    if not found:
        msg = f"identity provider metadata does not contain {what}"
        raise MetadataError(msg)
    return found


def _select_entity(root: Element, entity_id: str | None) -> tuple[Element, Element]:
    if root.tag not in {qname("md", "EntityDescriptor"), qname("md", "EntitiesDescriptor")}:
        msg = f"expected SAML metadata but found {local_name(root)}"
        raise MetadataError(msg)
    candidates = [
        (entity, role)
        for entity in root.iter(qname("md", "EntityDescriptor"))
        if entity_id in {None, entity.get("entityID")}
        for role in children(entity, "md", "IDPSSODescriptor")
        if NS_SAMLP in role.get("protocolSupportEnumeration", "").split()
    ]
    if len(candidates) != 1:
        wanted = f"identity provider {entity_id}" if entity_id else "a single identity provider"
        msg = f"expected {wanted} in the metadata but found {len(candidates)}"
        raise MetadataError(msg)
    return candidates[0]


def _certificates(descriptor: Element) -> list[x509.Certificate]:
    certificates = []
    for element in descriptor.iter(qname("ds", "X509Certificate")):
        try:
            der = decode_base64(text_of(element), "X509Certificate")
            certificates.append(x509.load_der_x509_certificate(der))
        except ValueError as exc:
            msg = f"the metadata contains an unreadable certificate: {exc}"
            raise MetadataError(msg) from exc
    return certificates


def _endpoints(role: Element, name: str) -> tuple[Endpoint, ...]:
    return tuple(
        Endpoint(
            binding,
            _checked_url(required_attribute(element, "Location")),
            _checked_url(response) if (response := element.get("ResponseLocation")) else None,
        )
        for element in children(role, "md", name)
        if (binding := required_attribute(element, "Binding")) in {BINDING_REDIRECT, BINDING_POST}
    )


def _artifact_services(role: Element) -> tuple[tuple[int, str], ...]:
    """Read the services that can be used, and leave out the others.

    Our server connects to them, and only TLS tells it that an answer is genuine.
    """
    return tuple(
        (int(index), url)
        for element in children(role, "md", "ArtifactResolutionService")
        if element.get("Binding") == BINDING_SOAP
        and re.fullmatch(r"[0-9]{1,5}", index := element.get("index", ""))
        and ((url := element.get("Location", "")).startswith("https://") or is_loopback_http(url))
    )


def _checked_url(url: str) -> str:
    """Refuse schemes such as ``javascript:``, since these URLs end up in redirects and forms."""
    msg = f"the metadata contains an unacceptable endpoint URL: {url!r}"
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises for anything but a number
    except ValueError as exc:
        raise MetadataError(msg) from exc
    if (
        parts.scheme not in {"https", "http"}
        or not parts.netloc
        or parts.fragment
        or not url.isascii()
    ):
        raise MetadataError(msg)
    return url


class MetadataSource(Protocol):
    """Provides current identity provider metadata."""

    async def get(self, *, keys_failed: bool = False) -> IdPMetadata:
        """Return metadata that has not expired, or raise MetadataError.

        ``keys_failed`` means that the current keys could not verify a message. A source that can
        refresh should then do so early, because the provider may have changed its keys. Anyone
        can cause this with a forged message, so it has to be rate limited.
        """
        ...


class StaticMetadata:
    """Metadata supplied once, at startup."""

    def __init__(self, metadata: IdPMetadata, *, clock: Callable[[], datetime]) -> None:
        """Use metadata that was already parsed."""
        self._metadata = metadata
        self._clock = clock

    async def get(self, *, keys_failed: bool = False) -> IdPMetadata:  # noqa: ARG002
        """Return the metadata unless it has expired."""
        self._metadata.check_valid(self._clock())
        return self._metadata


class RemoteMetadata:
    """Metadata fetched over HTTPS and refreshed in the background of normal requests.

    If a refresh fails, the previous copy stays in use until its ``validUntil``, so an outage of
    the metadata server does not stop logins.
    """

    def __init__(
        self,
        url: str,
        *,
        clock: Callable[[], datetime],
        entity_id: str | None = None,
        signing_certificates: Sequence[x509.Certificate] = (),
        refresh_interval: timedelta = timedelta(hours=1),
        max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        """Configure the source. Nothing is fetched until the first call to get()."""
        self._url = url
        self._clock = clock
        self._entity_id = entity_id
        self._signing_certificates = tuple(signing_certificates)
        self._refresh_interval = refresh_interval
        self._max_bytes = max_bytes
        self._http_client = http_client
        self._lock = asyncio.Lock()
        self._metadata: IdPMetadata | None = None
        self._attempted_at = self._refresh_at = datetime.min.replace(tzinfo=UTC)
        self.last_error: MetadataError | None = None
        """Why the most recent refresh failed, or None if it succeeded."""

    async def get(self, *, keys_failed: bool = False) -> IdPMetadata:
        """Return cached metadata, refreshing it first if it is due.

        Only one request performs a refresh. The others carry on with the cached copy if it is
        good enough for them, and wait for the new one otherwise. Nothing causes more than one
        attempt per minute.
        """
        cached = self._metadata
        good_enough = (
            cached is not None and not cached.is_expired(self._clock()) and not keys_failed
        )
        refreshing = self._lock.locked()
        if (refreshing and not good_enough) or (not refreshing and self._is_due(good_enough)):
            async with self._lock:
                if self._is_due(good_enough):
                    await self._refresh()
        if self._metadata is None:
            raise self.last_error or MetadataError("metadata has not been loaded")
        self._metadata.check_valid(self._clock())
        return self._metadata

    def _is_due(self, good_enough: bool) -> bool:  # noqa: FBT001
        due = self._refresh_at
        if not good_enough:
            due = min(due, self._attempted_at + _MIN_INTERVAL)
        return self._clock() >= due

    async def _refresh(self) -> None:
        now = self._attempted_at = self._clock()
        try:
            metadata = parse_idp_metadata(
                await exchange(self._http_client, "GET", self._url, max_bytes=self._max_bytes),
                entity_id=self._entity_id,
                signing_certificates=self._signing_certificates,
                max_bytes=self._max_bytes,
            )
            # The download took time, and the old copy is better than one that is no longer valid.
            metadata.check_valid(self._clock())
            self._check_same_provider(metadata)
        except (BackChannelError, MetadataError) as exc:
            error = MetadataError(f"could not refresh metadata from {self._url}: {exc}")
            error.__cause__ = exc
            logger.warning("%s", for_log(error))
            self.last_error = error
            self._refresh_at = now + _MIN_INTERVAL
            return
        self._metadata = metadata
        self.last_error = None
        interval = self._refresh_interval
        if metadata.cache_duration is not None:
            interval = min(interval, metadata.cache_duration)
        if metadata.valid_until is not None:
            interval = min(interval, metadata.valid_until - now - _REFRESH_BEFORE_EXPIRY)
        self._refresh_at = now + max(interval, _MIN_INTERVAL)

    def _check_same_provider(self, metadata: IdPMetadata) -> None:
        """Refuse a new entity ID, because applications tell providers apart by it."""
        if self._metadata is not None and metadata.entity_id != self._metadata.entity_id:
            msg = f"the entity ID changed from {self._metadata.entity_id} to {metadata.entity_id}"
            raise MetadataError(msg)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Organization(_Model):
    """The organization that runs the service, shown to users by some identity providers."""

    name: str
    display_name: str
    url: str
    lang: str = "en"


class ContactPerson(_Model):
    """A person or team that identity provider operators can contact."""

    contact_type: Literal["technical", "support", "administrative", "billing", "other"]
    given_name: str | None = None
    email: str | None = None


class RequestedAttribute(_Model):
    """An attribute the service would like the identity provider to release."""

    name: str
    friendly_name: str | None = None
    name_format: str = ATTRNAME_URI
    required: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class SPDescription:
    """Everything that goes into service provider metadata."""

    entity_id: str
    acs_url: str
    slo_url: str
    slo_soap_url: str | None = None
    accept_artifacts: bool = False
    keys: Sequence[KeyPair]
    authn_requests_signed: bool
    want_assertions_signed: bool
    allow_cbc_encryption: bool
    publish_encryption_keys: bool = True
    name_id_format: str | None = None
    display_name: str | None = None
    organization: Organization | None = None
    contacts: Sequence[ContactPerson] = ()
    requested_attributes: Sequence[RequestedAttribute] = ()


def build_sp_metadata(sp: SPDescription, *, sign_with: KeyPair | None = None) -> bytes:
    """Build the EntityDescriptor to register with an identity provider."""
    root = etree.Element(
        qname("md", "EntityDescriptor"),
        # Metadata 2.3.2 requires a lifetime.
        {"ID": new_id(), "entityID": sp.entity_id, "cacheDuration": "P1D"},
        {"md": NSMAP["md"], "ds": NSMAP["ds"]},
    )
    role = _add(
        root,
        "SPSSODescriptor",
        AuthnRequestsSigned=_bool(sp.authn_requests_signed),
        WantAssertionsSigned=_bool(sp.want_assertions_signed),
        protocolSupportEnumeration=NS_SAMLP,
    )
    for key in sp.keys:
        _add_key_descriptor(role, key, "signing")
        if key.can_decrypt and sp.publish_encryption_keys:
            descriptor = _add_key_descriptor(role, key, "encryption")
            for uri in supported_encryption_methods(allow_cbc=sp.allow_cbc_encryption):
                _add(descriptor, "EncryptionMethod", Algorithm=uri)
    if sp.keys:
        _add_logout_services(role, sp)
    if sp.name_id_format:
        _add(role, "NameIDFormat", sp.name_id_format)
    bindings = [BINDING_ARTIFACT, BINDING_POST] if sp.accept_artifacts else [BINDING_POST]
    for index, binding in enumerate(bindings):
        _add(
            role,
            "AssertionConsumerService",
            Binding=binding,
            Location=sp.acs_url,
            index=str(index),
            isDefault=_bool(index == 0),
        )
    if sp.requested_attributes:
        _add_requested_attributes(role, sp)
    _add_people(root, sp)
    if sign_with is not None:
        root = sign_element(root, sign_with, sign_with.signature_algorithm)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _add_logout_services(role: Element, sp: SPDescription) -> None:
    for binding in (BINDING_REDIRECT, BINDING_POST):
        _add(role, "SingleLogoutService", Binding=binding, Location=sp.slo_url)
    if sp.slo_soap_url is not None:
        _add(role, "SingleLogoutService", Binding=BINDING_SOAP, Location=sp.slo_soap_url)


def _add_people(root: Element, sp: SPDescription) -> None:
    if sp.organization is not None:
        organization = _add(root, "Organization")
        lang = sp.organization.lang
        for name, value in (
            ("OrganizationName", sp.organization.name),
            ("OrganizationDisplayName", sp.organization.display_name),
            ("OrganizationURL", sp.organization.url),
        ):
            _add(organization, name, value).set(f"{{{NS_XML}}}lang", lang)
    for contact in sp.contacts:
        person = _add(root, "ContactPerson", contactType=contact.contact_type)
        if contact.given_name:
            _add(person, "GivenName", contact.given_name)
        if contact.email:
            _add(person, "EmailAddress", f"mailto:{contact.email.removeprefix('mailto:')}")


def _add_requested_attributes(role: Element, sp: SPDescription) -> None:
    service = _add(role, "AttributeConsumingService", index="0", isDefault="true")
    name = _add(service, "ServiceName", sp.display_name or sp.entity_id)
    name.set(f"{{{NS_XML}}}lang", sp.organization.lang if sp.organization else "en")
    for attribute in sp.requested_attributes:
        element = _add(
            service,
            "RequestedAttribute",
            Name=attribute.name,
            NameFormat=attribute.name_format,
            isRequired=_bool(attribute.required),
        )
        if attribute.friendly_name:
            element.set("FriendlyName", attribute.friendly_name)


def _add_key_descriptor(role: Element, key: KeyPair, use: str) -> Element:
    descriptor = _add(role, "KeyDescriptor", use=use)
    key_info = etree.SubElement(descriptor, qname("ds", "KeyInfo"))
    data = etree.SubElement(key_info, qname("ds", "X509Data"))
    certificate = etree.SubElement(data, qname("ds", "X509Certificate"))
    certificate.text = base64.b64encode(key.certificate.public_bytes(Encoding.DER)).decode()
    return descriptor


def _add(parent: Element, name: str, text: str | None = None, **attributes: str) -> Element:
    element = etree.SubElement(parent, qname("md", name), attributes)
    try:
        element.text = text
    except ValueError as exc:
        msg = f"{name} contains characters that XML does not allow"
        raise ConfigurationError(msg) from exc
    return element


def _bool(value: bool) -> str:  # noqa: FBT001
    return "true" if value else "false"
