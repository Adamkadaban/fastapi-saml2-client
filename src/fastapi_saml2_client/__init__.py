"""SAML 2.0 single sign-on for FastAPI."""

from importlib.metadata import version

from .client import SAML2Client
from .errors import (
    AuthnFailedError,
    BackChannelError,
    ConfigurationError,
    DecryptionError,
    MalformedMessageError,
    MetadataError,
    ReplayError,
    SAMLError,
    SignatureError,
    StoreError,
    StoreFullError,
    UntrustedSignatureError,
    ValidationError,
)
from .keys import KeyPair
from .metadata import (
    ContactPerson,
    IdPMetadata,
    MetadataSource,
    Organization,
    RequestedAttribute,
    parse_idp_metadata,
)
from .models import ATTRIBUTE_ALIASES, NameID, SAMLUser
from .settings import SAML2Settings
from .store import MemoryStore, RedisStore, Store

__version__ = version("fastapi-saml2-client")

__all__ = [
    "ATTRIBUTE_ALIASES",
    "AuthnFailedError",
    "BackChannelError",
    "ConfigurationError",
    "ContactPerson",
    "DecryptionError",
    "IdPMetadata",
    "KeyPair",
    "MalformedMessageError",
    "MemoryStore",
    "MetadataError",
    "MetadataSource",
    "NameID",
    "Organization",
    "RedisStore",
    "ReplayError",
    "RequestedAttribute",
    "SAML2Client",
    "SAML2Settings",
    "SAMLError",
    "SAMLUser",
    "SignatureError",
    "Store",
    "StoreError",
    "StoreFullError",
    "UntrustedSignatureError",
    "ValidationError",
    "__version__",
    "parse_idp_metadata",
]
