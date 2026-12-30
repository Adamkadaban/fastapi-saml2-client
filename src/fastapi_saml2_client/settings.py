"""Configuration of the service provider."""

import re
from datetime import timedelta
from hashlib import sha256
from typing import Literal, Self
from urllib.parse import urlsplit

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .keys import KeyPair
from .metadata import ContactPerson, Organization, RequestedAttribute, is_loopback_http

_MAX_RETURN_PATH = 2048
_MAX_ENTITY_ID = 1024


def is_safe_path(value: str) -> bool:
    """Whether a value is a path on this site that is safe to redirect to.

    Browsers treat ``//host`` as a link to another site. They also accept backslashes in place of
    slashes and ignore embedded control characters.
    """
    return (
        value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
        and value.isprintable()
        and " " not in value
        and len(value) <= _MAX_RETURN_PATH
    )


class SAML2Settings(BaseModel):
    """Settings for :class:`~fastapi_saml2_client.SAML2Client`.

    Only ``base_url`` and one of ``idp_metadata_url`` and ``idp_metadata_xml`` are required.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    base_url: str
    """Public URL of the application, for example ``https://app.example.edu``.

    Every SAML URL is derived from it. Request headers are never used for this, because a client
    can forge them.
    """

    prefix: str = "/saml"
    """Path under which the SAML endpoints are served."""

    entity_id: str = ""
    """Name of this service provider. Defaults to the URL of its metadata."""

    keys: tuple[KeyPair, ...] = ()
    """Key pairs. The first one signs; all are published, and all can decrypt.

    To rotate, append the new pair, wait until the identity provider has picked up the metadata,
    then move the new pair to the front, and later drop the old one.
    """

    idp_metadata_url: str | None = None
    idp_metadata_xml: str | bytes | None = None
    idp_entity_id: str | None = None
    """Which identity provider to use if the metadata describes several."""

    idp_metadata_certificates: tuple[x509.Certificate, ...] = ()
    """If set, metadata must be signed by one of these, as federations like InCommon do."""

    metadata_refresh_interval: timedelta = Field(default=timedelta(hours=1), gt=timedelta(0))
    max_metadata_bytes: int = Field(default=5 * 1024 * 1024, gt=0)

    require_signed_assertions: bool = True
    """Require a signature on the assertion itself, not only on the response around it."""

    require_signed_responses: bool = False
    require_encrypted_assertions: bool = False
    allow_cbc_encryption: bool = False
    """Accept AES-CBC, which some older providers use. AES-GCM is always accepted."""

    publish_encryption_keys: bool = True
    """Offer the RSA keys for encryption in the metadata.

    Providers such as AD FS encrypt as soon as they see such a key. Turn this off if a provider
    can only do so in a way that is not accepted here.
    """

    allow_unsolicited: bool = False
    """Accept logins started at the identity provider.

    These cannot be tied to the browser that delivers them, so an attacker can sign a victim into
    the attacker's account. They also cannot be combined with ``force_authn``.
    """

    sign_authn_requests: bool | None = None
    """Sign login requests. Defaults to doing so whenever there is a key."""

    sign_metadata: bool = False
    authn_request_binding: Literal["redirect", "post"] | None = None
    """How to send login requests. Defaults to redirect if the provider supports it."""

    response_binding: Literal["post", "artifact"] = "post"
    """How to receive login responses.

    With ``"artifact"``, the browser only delivers a reference, and this application fetches the
    response from the provider's server. It must be able to connect to it, and needs a key.
    """

    back_channel_logout: bool = True
    """Let the identity provider end sessions by contacting this application directly.

    Turn this off if its server cannot reach this application.
    """

    name_id_format: str | None = None
    authn_contexts: tuple[str, ...] = ()
    """Acceptable authentication methods, such as REFEDS MFA. The response is checked too."""

    force_authn: bool = False
    """Make users authenticate again even if they have a session at the identity provider."""

    clock_skew: timedelta = Field(
        default=timedelta(seconds=60), ge=timedelta(0), le=timedelta(minutes=5)
    )
    max_message_age: timedelta = Field(default=timedelta(minutes=10), gt=timedelta(0))
    max_message_bytes: int = Field(default=256 * 1024, gt=0)

    login_lifetime: timedelta = Field(default=timedelta(minutes=15), ge=timedelta(minutes=1))
    """How long a user may take to sign in at the identity provider."""

    session_lifetime: timedelta = Field(default=timedelta(hours=8), ge=timedelta(seconds=1))
    """Longest possible session. The identity provider can shorten it."""

    cookie_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]+$")
    """Start of the cookie names. Defaults to one that is derived from ``prefix``, so that several
    clients in one application do not overwrite each other's cookies."""

    default_return_path: str | None = None
    """Where users go after signing in if they did not ask for a page. Defaults to ``base_url``."""

    post_logout_path: str | None = None
    """Where users go after signing out. Defaults to ``base_url``."""

    display_name: str | None = None
    organization: Organization | None = None
    contacts: tuple[ContactPerson, ...] = ()
    requested_attributes: tuple[RequestedAttribute, ...] = ()

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if (parts.scheme != "https" and not is_loopback_http(value)) or not parts.hostname:
            msg = "base_url must use https, except for http://localhost during development"
            raise ValueError(msg)
        if parts.query or parts.fragment or parts.username is not None:
            msg = "base_url must not contain credentials, a query or a fragment"
            raise ValueError(msg)
        return value.rstrip("/")

    @field_validator("prefix")
    @classmethod
    def _check_prefix(cls, value: str) -> str:
        if not is_safe_path(value) or value.endswith("/") or set(value) & set("?#{}"):
            msg = "prefix must look like /saml"
            raise ValueError(msg)
        return value

    @field_validator("default_return_path", "post_logout_path")
    @classmethod
    def _check_path(cls, value: str | None) -> str | None:
        if value is not None and not is_safe_path(value):
            msg = "must be a path on this site, such as /dashboard"
            raise ValueError(msg)
        return value

    @field_validator("idp_metadata_url")
    @classmethod
    def _check_metadata_url(cls, value: str | None) -> str | None:
        if value is not None and urlsplit(value).scheme != "https" and not is_loopback_http(value):
            msg = "idp_metadata_url must use https, except for http://localhost"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _check_combination(self) -> Self:
        if (self.idp_metadata_url is None) == (self.idp_metadata_xml is None):
            msg = "set exactly one of idp_metadata_url and idp_metadata_xml"
            raise ValueError(msg)
        if len(self.effective_entity_id) > _MAX_ENTITY_ID:
            msg = f"entity_id must not exceed {_MAX_ENTITY_ID} characters"
            raise ValueError(msg)
        signs = self.sign_authn_requests or self.sign_metadata
        if (signs or self.response_binding == "artifact") and not self.keys:
            msg = "signing and the artifact binding require at least one key pair"
            raise ValueError(msg)
        if self.require_encrypted_assertions and not (
            self.publish_encryption_keys and any(key.can_decrypt for key in self.keys)
        ):
            msg = "encrypted assertions require a published RSA key pair"
            raise ValueError(msg)
        if self.force_authn and self.allow_unsolicited:
            msg = "force_authn has no effect on unsolicited logins, so they cannot be combined"
            raise ValueError(msg)
        return self

    def url(self, path: str) -> str:
        """Return the public URL of one of the SAML endpoints."""
        return f"{self.base_url}{self.prefix}{path}"

    @property
    def effective_entity_id(self) -> str:
        """The configured entity ID or the metadata URL."""
        return self.entity_id or self.url("/metadata")

    @property
    def home_path(self) -> str:
        """Path of the application's front page, which is not ``/`` if it is served below one."""
        return f"{urlsplit(self.base_url).path}/"

    @property
    def effective_cookie_name(self) -> str:
        """The configured cookie name or one derived from the prefix."""
        if self.cookie_name is not None:
            return self.cookie_name
        name = re.sub(r"[^A-Za-z0-9]+", "_", self.prefix).strip("_")
        if not re.fullmatch(r"(/[A-Za-z0-9]+)+", self.prefix):
            # /a/b, /a-b and /a_b would share a name otherwise.
            name += f"_{sha256(self.prefix.encode()).hexdigest()[:8]}"
        return "saml2" if name == "saml" else f"saml2_{name}"

    @property
    def secure_cookies(self) -> bool:
        """Whether the application is served over HTTPS."""
        return urlsplit(self.base_url).scheme == "https"
