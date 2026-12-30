"""The authenticated user and the attributes an identity provider asserted about them."""

from collections.abc import Mapping
from datetime import datetime
from typing import Final

from pydantic import BaseModel, ConfigDict

from .constants import NAMEID_EMAIL

ATTRIBUTE_ALIASES: Final[Mapping[str, tuple[str, ...]]] = {
    "uid": ("urn:oid:0.9.2342.19200300.100.1.1",),
    "mail": (
        "urn:oid:0.9.2342.19200300.100.1.3",
        "urn:oid:1.2.840.113549.1.9.1",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        "email",
    ),
    "cn": ("urn:oid:2.5.4.3",),
    "sn": (
        "urn:oid:2.5.4.4",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
        "lastName",
    ),
    "givenName": (
        "urn:oid:2.5.4.42",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
        "firstName",
    ),
    "displayName": (
        "urn:oid:2.16.840.1.113730.3.1.241",
        "http://schemas.microsoft.com/identity/claims/displayname",
    ),
    "eduPersonAffiliation": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.1",),
    "eduPersonPrincipalName": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.6",),
    "eduPersonEntitlement": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.7",),
    "eduPersonScopedAffiliation": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.9",),
    "eduPersonTargetedID": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.10",),
    "eduPersonAssurance": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.11",),
    "eduPersonUniqueId": ("urn:oid:1.3.6.1.4.1.5923.1.1.1.13",),
    "isMemberOf": ("urn:oid:1.3.6.1.4.1.5923.1.5.1.1",),
    "schacHomeOrganization": ("urn:oid:1.3.6.1.4.1.25178.1.2.9",),
    "subject-id": ("urn:oasis:names:tc:SAML:attribute:subject-id",),
    "pairwise-id": ("urn:oasis:names:tc:SAML:attribute:pairwise-id",),
}
"""Names that eduPerson, InCommon, Keycloak, AD FS and Entra ID use for common attributes."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class NameID(_Model):
    """The identifier the identity provider uses for a user (Core 2.2.3)."""

    value: str
    format: str | None = None
    name_qualifier: str | None = None
    sp_name_qualifier: str | None = None
    sp_provided_id: str | None = None


class SAMLUser(_Model):
    """A user authenticated by a SAML assertion that passed every check."""

    name_id: NameID | None
    """Identifier of the user. None if the provider releases attributes only."""

    idp_entity_id: str
    """Entity ID of the identity provider that authenticated the user."""

    attributes: dict[str, tuple[str, ...]]
    """Attribute values, keyed by the exact SAML attribute ``Name``."""

    session_index: str | None = None
    authn_instant: datetime
    authn_context: str | None = None
    issued_at: datetime
    not_on_or_after: datetime | None = None
    """When the provider wants the local session to end, if it said so."""

    def get_all(self, name: str) -> tuple[str, ...]:
        """Return every value of an attribute, or an empty tuple.

        ``name`` is either the exact SAML attribute name or a key of :data:`ATTRIBUTE_ALIASES`
        such as ``"mail"``. The ``FriendlyName`` a provider sends is never used, because SAML
        forbids relying on it to identify an attribute (Core 2.7.3.1).
        """
        for candidate in (name, *ATTRIBUTE_ALIASES.get(name, ())):
            if values := self.attributes.get(candidate):
                return values
        return ()

    def get(self, name: str, default: str | None = None) -> str | None:
        """Return the first value of an attribute, with the same name lookup as get_all."""
        values = self.get_all(name)
        return values[0] if values else default

    @property
    def email(self) -> str | None:
        """The user's email address, from an attribute or an email-format NameID.

        Email addresses get reassigned. Use a stable identifier such as ``name_id`` with a
        persistent format, or ``subject-id``, as the key for local accounts.
        """
        if mail := self.get("mail"):
            return mail
        if self.name_id is not None and self.name_id.format == NAMEID_EMAIL:
            return self.name_id.value
        return None
